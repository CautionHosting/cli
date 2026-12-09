// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Descriptor-relative recovery storage. A generated handoff stays private and
//! retryable until registration is verified. User-supplied imports never enter
//! this lifecycle.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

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

    /// Docker needs a named host path: a Linux /proc/<pid>/fd magic link carries
    /// the CLI's mount object across namespaces and can fail the bind with EINVAL.
    /// Only root/current-user-owned ancestors with no other writers are accepted.
    /// A root-owned sticky directory is safe because other users cannot replace
    /// our owned child there. Same-user processes share the caller's trust.
    /// This is not an atomic mount binding against a malicious same-user process;
    /// the caller must recheck the held directory identity before and after Docker.
    pub(super) fn docker_mount(&self) -> Result<String, SharedInitError> {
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
        Ok(format!("{path}:/out"))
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
        (directory, path)
    }

    #[test]
    fn portable_mount_accepts_canonical_private_paths_with_spaces() {
        let (_directory, root) = root();
        let path = root.join("Application Support").join("recovery");
        let recovery = Recovery::open(&path).unwrap();
        assert_eq!(
            recovery.docker_mount().unwrap(),
            format!("{}:/out", path.display())
        );
        assert!(recovery.verify_named_directory().is_ok());
    }

    #[test]
    fn portable_mount_rejects_volume_injection_and_untrusted_writable_ancestors() {
        let (_directory, root) = root();
        for name in ["unsafe:ro", "unsafe\npath"] {
            let recovery = Recovery::open(&root.join(name)).unwrap();
            assert!(recovery.docker_mount().is_err());
        }
        let parent = root.join("public");
        fs::create_dir(&parent).unwrap();
        let recovery = Recovery::open(&parent.join("recovery")).unwrap();
        for mode in [0o777, 0o770, 0o702] {
            fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
            assert!(recovery.docker_mount().is_err(), "unsafe mode {mode:o}");
        }
        if rustix::process::geteuid().as_raw() != 0 {
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o1777)).unwrap();
            assert!(
                recovery.docker_mount().is_err(),
                "sticky requires root ownership"
            );
        }
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(recovery.docker_mount().is_ok());
    }

    #[test]
    fn portable_mount_rejects_named_directory_replacement_and_symlinks() {
        let (_directory, root) = root();
        let path = root.join("recovery");
        let recovery = Recovery::open(&path).unwrap();
        assert!(recovery.docker_mount().is_ok());
        let moved = root.join("moved");
        fs::rename(&path, &moved).unwrap();
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(recovery.docker_mount().is_err());
        assert!(recovery.verify_named_directory().is_err());
        fs::remove_dir(&path).unwrap();
        symlink(&moved, &path).unwrap();
        assert!(recovery.docker_mount().is_err());
        assert!(recovery.verify_named_directory().is_err());
    }

    #[test]
    fn docker_mount_rejects_symlinked_ancestor_even_when_leaf_identity_matches() {
        let (_directory, root) = root();
        let parent = root.join("parent");
        let path = parent.join("recovery");
        let recovery = Recovery::open(&path).unwrap();
        assert!(recovery.docker_mount().is_ok());
        let moved = root.join("moved-parent");
        fs::rename(&parent, &moved).unwrap();
        symlink(&moved, &parent).unwrap();
        assert!(recovery.docker_mount().is_err());
        assert!(recovery.verify_named_directory().is_err());
        assert!(Recovery::open(&path).is_err());
    }

    #[test]
    fn docker_mount_keeps_registration_lock_on_held_directory() {
        let (_directory, root) = root();
        let path = root.join("recovery");
        let recovery = Recovery::open(&path).unwrap();
        assert!(recovery.docker_mount().is_ok());
        assert!(Recovery::open(&path).is_err());
        let moved = root.join("moved");
        fs::rename(&path, &moved).unwrap();
        assert!(recovery.docker_mount().is_err());
        assert!(Recovery::open(&moved).is_err());
        drop(recovery);
        // Parallel tests can fork while the lock is held: CLOEXEC closes the
        // inherited descriptor at exec, not fork. Allow that window to finish,
        // but fail immediately on other errors and bound persistent contention.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        let _reopened = loop {
            match Recovery::open(&moved) {
                Ok(reopened) => break reopened,
                Err(error) => {
                    let contended = matches!(
                        &error,
                        SharedInitError::Operation { source, .. }
                            if source.downcast_ref::<rustix::io::Errno>()
                                == Some(&rustix::io::Errno::WOULDBLOCK)
                    );
                    assert!(
                        contended && std::time::Instant::now() < deadline,
                        "reopen renamed recovery after drop: {error:?}"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        };
    }

    #[test]
    fn portable_mount_keeps_private_secret_cleanup_descriptor_relative() {
        let (_directory, root) = root();
        let path = root.join("recovery");
        let recovery = Recovery::open(&path).unwrap();
        assert!(recovery.docker_mount().is_ok());
        fs::write(path.join("credentials.json"), "delegated-secret-canary").unwrap();
        fs::set_permissions(
            path.join("credentials.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let moved = root.join("moved");
        let victim = root.join("victim");
        fs::create_dir(&victim).unwrap();
        fs::write(victim.join("credentials.json"), "do not delete").unwrap();
        fs::rename(&path, &moved).unwrap();
        symlink(&victim, &path).unwrap();
        assert!(recovery.docker_mount().is_err());
        let generated = recovery.read().unwrap().unwrap();
        assert_eq!(generated.secret.0, "delegated-secret-canary");
        generated.remove_registered().unwrap();
        assert!(!moved.join("credentials.json").exists());
        assert_eq!(
            fs::read_to_string(victim.join("credentials.json")).unwrap(),
            "do not delete"
        );
    }
}
