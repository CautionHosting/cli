// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Descriptor-relative recovery storage. A generated handoff stays private and
//! retryable until registration is verified. User-supplied imports never enter
//! this lifecycle.

use std::fs::File;
use std::io::Read;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
#[cfg(any(target_os = "linux", test))]
use std::process::ExitStatus;

use dterror::ResultExt;
use rustix::fs::{self as fd, AtFlags, FlockOperation, Mode, OFlags};

use super::{SecretHandoff, SharedInitError, SharedInitErrorCtx, refused};

#[derive(Debug)]
pub(super) struct Recovery {
    directory: File,
    path: PathBuf,
    // Keep the nonblocking lock across Docker and the registration HTTP request.
    _lock: File,
}

#[derive(Debug)]
pub(super) struct GeneratedHandoff {
    pub(super) secret: SecretHandoff,
    source: File,
    pub(super) recovery: Recovery,
}

impl Recovery {
    /// Walk every component without following symlinks, then hold the directory
    /// capability so replacing an ancestor cannot redirect reads or deletion.
    pub(super) fn open(path: &Path) -> Result<Self, SharedInitError> {
        use SharedInitErrorCtx as Ctx;
        if !path.is_absolute() {
            return Err(refused(
                "The BYOC recovery directory must be an absolute path",
            ));
        }
        let mut directory =
            File::open("/").with_context(Ctx::operation("open recovery filesystem root"))?;
        for component in path.components() {
            let name = match component {
                Component::RootDir => continue,
                Component::Normal(name) => name,
                _ => return Err(refused("Unsafe BYOC recovery directory component")),
            };
            match fd::mkdirat(&directory, name, Mode::RUSR | Mode::WUSR | Mode::XUSR) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(error) => {
                    return Err(error).with_context(Ctx::operation(
                        "create private bootstrap recovery directory",
                    ));
                }
            }
            directory = fd::openat(
                &directory,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map(File::from)
            .with_context(Ctx::operation(
                "open bootstrap recovery directory without symlinks",
            ))?;
        }
        let metadata = directory
            .metadata()
            .with_context(Ctx::operation("inspect bootstrap recovery directory"))?;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err(refused(
                "The BYOC bootstrap recovery directory must be owned by the current user and private (mode 0700)",
            ));
        }
        let lock = fd::openat(
            &directory,
            ".registration.lock",
            OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )
        .map(File::from)
        .with_context(Ctx::operation("open bootstrap registration lock"))?;
        validate_file(&lock)?;
        fd::flock(&lock, FlockOperation::NonBlockingLockExclusive).with_context(Ctx::operation(
            "lock bootstrap recovery for this registration; another init may be running",
        ))?;
        Ok(Self {
            directory,
            path: path.to_path_buf(),
            _lock: lock,
        })
    }

    /// Linux Docker resolves this bind source in the host mount namespace. The
    /// held descriptor pins the directory even if a named ancestor is replaced.
    /// runc 1.5 refuses it (see [`runtime_refused_source`]).
    #[cfg(target_os = "linux")]
    pub(super) fn descriptor_source(&self) -> String {
        format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.directory.as_raw_fd()
        )
    }

    /// Docker Desktop, and Linux runtimes that refuse descriptor bind sources,
    /// need a host path. Only root/current-user-owned ancestors with no other
    /// writers are accepted. A root-owned sticky directory is safe because other
    /// users cannot replace our owned child there. Same-user processes share the
    /// caller's trust. The caller re-verifies the identity after the container.
    pub(super) fn named_source(&self) -> Result<String, SharedInitError> {
        self.verify_named_directory()?;
        let path = self
            .path
            .to_str()
            .ok_or_else(|| refused("The Docker bootstrap recovery path must be valid UTF-8"))?;
        if path.contains(':') || path.chars().any(char::is_control) {
            return Err(refused(
                "The Docker bootstrap recovery path contains an unsafe volume separator or control character",
            ));
        }
        Ok(path.to_owned())
    }

    pub(super) fn verify_named_directory(&self) -> Result<(), SharedInitError> {
        use SharedInitErrorCtx as Ctx;
        let mut directory =
            File::open("/").with_context(Ctx::operation("open Docker mount filesystem root"))?;
        for component in self.path.components() {
            let name = match component {
                Component::RootDir => continue,
                Component::Normal(name) => name,
                _ => return Err(refused("Unsafe Docker bootstrap mount component")),
            };
            directory = fd::openat(
                &directory,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map(File::from)
            .with_context(Ctx::operation(
                "verify Docker mount ancestors without symlinks",
            ))?;
            let metadata = directory
                .metadata()
                .with_context(Ctx::operation("verify Docker mount ancestor ownership"))?;
            let trusted_owner =
                metadata.uid() == 0 || metadata.uid() == rustix::process::geteuid().as_raw();
            let protected = metadata.mode() & 0o022 == 0
                || (metadata.uid() == 0 && metadata.mode() & 0o1000 != 0);
            if !trusted_owner || !protected {
                crate::output::warning(format!(
                    "Not private: a component of {} is owned by another user or writable by its group or others (for example ~/.config under umask 002). Make it private with chmod go-w, or use another configuration directory.",
                    self.path.display()
                ));
                return Err(refused(
                    "The Docker bootstrap mount has an untrusted or writable ancestor. Use a private configuration directory",
                ));
            }
        }
        let named = directory
            .metadata()
            .with_context(Ctx::operation("inspect named Docker mount identity"))?;
        let held = self
            .directory
            .metadata()
            .with_context(Ctx::operation("inspect held Docker mount identity"))?;
        if named.dev() != held.dev() || named.ino() != held.ino() {
            return Err(refused(
                "The Docker bootstrap recovery directory changed. Recovery files were retained, and no generated credentials were imported",
            ));
        }
        Ok(())
    }

    pub(super) fn read(self) -> Result<Result<GeneratedHandoff, Self>, SharedInitError> {
        use SharedInitErrorCtx as Ctx;
        let mut source = match fd::openat(
            &self.directory,
            "credentials.json",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(source) => File::from(source),
            Err(rustix::io::Errno::NOENT) => return Ok(Err(self)),
            Err(error) => {
                return Err(error).with_context(Ctx::operation(
                    "open retained generated handoff without symlinks",
                ));
            }
        };
        validate_file(&source)?;
        let mut secret = String::new();
        // Never attach invalid UTF-8 or parser errors containing credential bytes.
        const MAX_HANDOFF_BYTES: u64 = 1024 * 1024;
        source.by_ref().take(MAX_HANDOFF_BYTES + 1).read_to_string(&mut secret).map_err(|_| refused("Could not read the generated handoff; credential contents were redacted and recovery state was retained"))?;
        if secret.len() as u64 > MAX_HANDOFF_BYTES {
            return Err(refused(
                "The generated handoff exceeds the size limit; credential contents were redacted and recovery state was retained",
            ));
        }
        Ok(Ok(GeneratedHandoff {
            secret: SecretHandoff(secret),
            source,
            recovery: self,
        }))
    }
}

/// True only when Docker itself failed (exit status 125, so the image never
/// ran) and its error names this bind source, as runc 1.5 does for a
/// `/proc/<pid>/fd/<fd>` source. The output is inspected, never printed.
#[cfg(any(target_os = "linux", test))]
pub(super) fn runtime_refused_source(status: ExitStatus, stderr: &[u8], source: &str) -> bool {
    status.code() == Some(125) && String::from_utf8_lossy(stderr).contains(source)
}

fn validate_file(file: &File) -> Result<(), SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    let metadata = file
        .metadata()
        .with_context(Ctx::operation("inspect private bootstrap recovery file"))?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(refused(
            "Unsafe bootstrap recovery file: expected a private, singly linked regular file owned by the current user",
        ));
    }
    Ok(())
}

impl GeneratedHandoff {
    /// Quarantine the directory entry first, then verify it is the exact opened
    /// file before unlinking. A replacement is retained, never blindly deleted.
    pub(super) fn remove_registered(self) -> Result<(), SharedInitError> {
        use SharedInitErrorCtx as Ctx;
        let name = format!(".registered-{}.json", uuid::Uuid::new_v4());
        fd::renameat(
            &self.recovery.directory,
            "credentials.json",
            &self.recovery.directory,
            name.as_str(),
        )
        .with_context(Ctx::operation(
            "quarantine verified registered handoff for deletion",
        ))?;
        let opened = self
            .source
            .metadata()
            .with_context(Ctx::operation("inspect registered handoff identity"))?;
        let captured = fd::statat(
            &self.recovery.directory,
            name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .with_context(Ctx::operation(
            "verify registered handoff identity before deletion",
        ))?;
        if i128::from(opened.dev()) != i128::from(captured.st_dev)
            || i128::from(opened.ino()) != i128::from(captured.st_ino)
        {
            return Err(refused(
                "The generated handoff changed during registration. The replacement was retained privately for recovery, not deleted",
            ));
        }
        fd::unlinkat(&self.recovery.directory, name.as_str(), AtFlags::empty()).with_context(
            Ctx::operation("delete verified registered generated handoff"),
        )?;
        self.recovery
            .directory
            .sync_all()
            .with_context(Ctx::operation("sync registered handoff deletion"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn root() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let path = fs::canonicalize(directory.path()).unwrap();
        // Independent of the umask: under 002 the temp root is group-writable.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        (directory, path)
    }

    #[test]
    fn only_a_runtime_refusal_naming_the_source_falls_back() {
        use std::os::unix::process::ExitStatusExt;
        let source = "/proc/42/fd/9";
        let refused = b"docker: Error response from daemon: ... error mounting \"/proc/42/fd/9\" to rootfs at \"/out\": invalid argument";
        assert!(runtime_refused_source(
            ExitStatus::from_raw(125 << 8),
            refused,
            source
        ));
        assert!(!runtime_refused_source(
            ExitStatus::from_raw(125 << 8),
            b"daemon not running",
            source
        ));
        assert!(!runtime_refused_source(
            ExitStatus::from_raw(1 << 8),
            refused,
            source
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_descriptor_source_is_the_held_directory() {
        let (_directory, root) = root();
        let recovery = Recovery::open(&root.join("recovery")).unwrap();
        let source = recovery.descriptor_source();
        assert!(source.starts_with(&format!("/proc/{}/fd/", std::process::id())));
        assert_eq!(fs::canonicalize(&source).unwrap(), root.join("recovery"));
    }

    #[test]
    fn portable_mount_accepts_canonical_private_paths_with_spaces() {
        let (_directory, root) = root();
        let path = root.join("Application Support").join("recovery");
        let recovery = Recovery::open(&path).unwrap();
        assert_eq!(recovery.named_source().unwrap(), path.display().to_string());
        assert!(recovery.verify_named_directory().is_ok());
    }

    #[test]
    fn portable_mount_rejects_volume_injection_and_untrusted_writable_ancestors() {
        let (_directory, root) = root();
        for name in ["unsafe:ro", "unsafe\npath"] {
            let recovery = Recovery::open(&root.join(name)).unwrap();
            assert!(recovery.named_source().is_err());
        }
        let parent = root.join("public");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
        let recovery = Recovery::open(&parent.join("recovery")).unwrap();
        assert!(recovery.named_source().is_err());
    }

    #[test]
    fn portable_mount_rejects_named_directory_replacement_and_symlinks() {
        let (_directory, root) = root();
        let path = root.join("recovery");
        let recovery = Recovery::open(&path).unwrap();
        assert!(recovery.named_source().is_ok());
        let moved = root.join("moved");
        fs::rename(&path, &moved).unwrap();
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(recovery.verify_named_directory().is_err());
        fs::remove_dir(&path).unwrap();
        symlink(&moved, &path).unwrap();
        assert!(recovery.verify_named_directory().is_err());
    }

    #[test]
    fn portable_mount_keeps_private_secret_cleanup_descriptor_relative() {
        let (_directory, root) = root();
        let path = root.join("recovery");
        let recovery = Recovery::open(&path).unwrap();
        assert!(recovery.named_source().is_ok());
        fs::write(path.join("credentials.json"), "delegated-secret-canary").unwrap();
        fs::set_permissions(
            path.join("credentials.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let generated = recovery.read().unwrap().unwrap();
        let moved = root.join("moved");
        let victim = root.join("victim");
        fs::create_dir(&victim).unwrap();
        fs::write(victim.join("credentials.json"), "do not delete").unwrap();
        fs::rename(&path, &moved).unwrap();
        symlink(&victim, &path).unwrap();
        generated.remove_registered().unwrap();
        assert!(!moved.join("credentials.json").exists());
        assert_eq!(
            fs::read_to_string(victim.join("credentials.json")).unwrap(),
            "do not delete"
        );
    }
}
