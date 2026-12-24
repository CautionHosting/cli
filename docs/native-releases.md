# Quick-install release builds

## One-command release

Run `make release-all` from a clean checkout of the reviewed commit on a
trusted **Linux x86_64** release machine. This publishes Linux x86_64 and
both macOS architectures. Linux ARM64 remains a separate build experiment.
The command uses the native manifest format. The existing
[StageX release bundle](installation.md#release-verification-and-reproduction)
and its `make release` target remain separate.

### Configure the release machine once

Install Python 3.11+, Git, Make, the [host test dependencies](installation.md#prerequisites),
Docker Buildx, Bash, GNU coreutils, binutils, curl, OpenSSH and GnuPG. Verify
that GnuPG can sign with your approved key on the local smartcard. In an
interactive shell set `export GPG_TTY=$(tty)` if your pinentry needs it.

Create `~/.config/caution/release.toml` outside the checkout. Use
`RELEASE_CONFIG=/path/to/release.toml` to select another file.

```toml
[release]
signer = "REPLACE_WITH_APPROVED_FULL_PRIMARY_FINGERPRINT"
token_file = "~/.config/caution/forgejo.token"

[builders]
macos = "cli-mac"

[website]
host = "cli-web"
directory = "/usr/share/caddy/caution.co"
```

- Store only the Forgejo access token in the private file (`chmod 600`).
  Scope it to the release repository with permission to read commits and
  manage releases and tags. Publication targets `git.caution.co/public/cli`.
- Configure the two SSH aliases in `~/.ssh/config` and independently check
  their host keys before adding them to known_hosts. The command requires
  batch SSH with strict host checking and disables agent forwarding.
- The trusted Mac needs the [macOS prerequisites](#build-from-the-same-clean-commit-on-each-runner)
  plus Rosetta for the Intel version check. Use a dedicated account with a
  quiet non-interactive shell. Each build receives the archived source over
  SSH, checks its SHA-256, builds in a temporary directory, runs `--version`
  and returns the commit, target, archive and executable hashes with the binary.
  This relies on the authenticated builder's integrity. A compromised builder
  could also forge its own build results. Keep signing keys on the coordinator.
- The website account needs write permission in the directory serving
  `https://caution.co/install.sh`, Bash, flock, sha256sum, cmp, curl and
  access to that URL. Use a restricted deployment account. The command
  replaces only `install.sh`. Keep that file out of unrelated website syncs.

### Run and recover

```sh
make release-all             # build, review, sign, publish and verify
```

For a rehearsal, run `make release-all DRY_RUN=1` instead. It needs only
the builders section. It runs the suite and all three real builds, including
the Linux static ELF and OpenPGP round trip checks. It stops before release
signing, Forgejo writes or website access. Tests use disposable signing keys.

Artifacts and the local progress file live under `out/release/<full-commit>/`.
Use a fresh destination for a new run. To promote a rehearsal or continue
after an interruption, run `make release-all RESUME=1` with the same checkout
and builders. Keep this directory private and trusted. Resume checks the
source, executable headers, saved hashes, manifests, signer and signatures.
It reruns tests and asks for approval again. It will stop on unexpected
remote assets or an existing tag outside the saved run. Inspect ambiguous
upload failures in Forgejo before proceeding. Never delete or retag a
published release to work around an error.

Review the printed commit, build hashes, signer and destinations. Type the
requested commit prefix and follow the local GnuPG prompts. The command
signs and verifies the three manifests, generates the pinned bootstrap and
uploads nine assets to a Forgejo draft. It publishes the draft and checks the
tag, downloads every asset anonymously and compares its digest. It runs the
installer in disposable homes with platform selection simulated for each
target, comparing installed bytes without running foreign executables.

The website changes only after these checks pass. The deploy step checks
the previous installer digest under a lock, stages the new file on the same
filesystem and renames it into place. A failed public readback on the server
restores the previous file. A final independent readback from the coordinator
reports any remaining mismatch. A failed website check can leave a published
Forgejo release. Resolve the cause and resume the same release. Remove the
README preview notice separately after the first successful rollout.

## Experimental macOS cross-build on Linux

From a clean checkout on Linux x86_64 with Git, Make and Docker Buildx, run

```sh
make build-macos-cross
file out/osxcross/caution-macos-*
```

This builds both Intel and Apple Silicon binaries in one Linux container.
The first run downloads Rust targets, Debian packages, [OSXCross](https://github.com/tpoechtrager/osxcross)
and the [open SDK](https://github.com/tpoechtrager/osxcross-open-sdk/releases/tag/c5f472a).
Cargo fetches the locked dependencies before the offline compile. No Mac,
Apple SDK archive, signing key or Forgejo token is needed on the builder.

The open SDK lacks PC/SC declarations. `build/osxcross/PCSC.tbd` supplies
link-time symbols only. The build checks each binary's architecture and
dependency on the macOS PC/SC framework. To check runtime behavior, copy
each binary to a matching Mac and run it there, for example on Apple Silicon

```sh
./caution-macos-arm64 --version
./caution-macos-arm64 --help
```

Compare the version with the checkout's short commit ID and exercise the
smartcard workflow on a test setup before relying on these builds.
This target produces no release manifest or release signatures and never
publishes. `make release-all` still uses the native Mac builder.

## Individual targets

The following build targets never sign, tag, upload or install binaries.
For development, keep using `make install-cli` with the host toolchain.

## Build from the same clean commit on each runner

Use Git, Python 3 and Make. Each target builds the archived `HEAD`, checks the
ELF or Mach-O header, and writes a binary and `.manifest` to
`out/release/<full-commit>/`. Existing files are never overwritten. Grouped
targets run both builds, or you can use individual runners:

| Make target | Builder | Binary |
| --- | --- | --- |
| `build-linux-amd64` | Docker Buildx, pinned StageX musl | `caution-linux-x86_64` |
| `build-linux-arm64` | Docker Buildx, pinned Nix on Linux ARM64 | `caution-linux-arm64` |
| `build-macos-amd64` | Apple Silicon Mac, rustup + Apple SDK + pkg-config, Intel cross target | `caution-macos-x86_64` |
| `build-macos-arm64` | Apple Silicon Mac, rustup + Apple SDK + pkg-config | `caution-macos-arm64` |

```sh
make build-linux   # Buildx must support linux/amd64 and linux/arm64
make build-macos   # on an Apple Silicon Mac
```

- **Linux:** check `docker buildx inspect --bootstrap` for the target platforms.
  Prefer native nodes. Configured emulation is an alternative, not installed by
  these targets. The [StageX recipe](../build/stagex/Containerfile) compiles a
  checksum-pinned static PC/SC client and smoke-tests the no-daemon path.
  [ARM64](../build/nix/Containerfile) uses the locked Nix shell inside Docker,
  static OpenSSL, the standard glibc loader and no Nix RPATH. The binary still
  needs compatible glibc, libgcc, libudev and PC/SC libraries. Check it on a
  clean non-Nix ARM64 host, including TLS and PC/SC. Do not assume musl support.
- **macOS:** use a native ARM shell with Xcode Command Line Tools, rustup,
  Perl and pkg-config (available via `brew install pkgconf`). No Nix installation
  is required. The [build script](../build/release/macos.sh) installs the pinned
  Rust toolchain and requested target via rustup and uses `xcrun` for Apple's
  SDK and Clang. Set `LIBCLANG_PATH` if libclang is installed separately.
  Record the Xcode and SDK versions separately. Both builds reject Nix store
  load commands. The Intel binary is cross-compiled on Apple Silicon.
- **Legacy bundles:** `make release-cli` still requires a new empty destination
  path that does not yet exist. If `out/release/` contains quick builds, set
  `RELEASE_DIR=out/stagex-bundle` consistently for release, signing, verification
  and reproduction. The signed asset remains `Containerfile`. Reproduction
  reads the recipe from the archived commit, including its old root location.

Before signing, run `--version` on each supported target, check runtime
libraries and OS baselines, and exercise smartcard workflows on hardware.
Document requirements with the release. OpenPGP does not replace Developer ID
signing or notarization. If those steps change the executable, recompute the
manifest over the final bytes before review and OpenPGP signing. Do not publish
untested targets or claim independent reproducibility from a single build.

## Sign on a separate trusted host

Collect reviewed binaries and manifests under `out/release/<full-commit>/` in a clean checkout
of the same commit. Keep signing keys off build runners. Explicitly select an
independently approved **primary** OpenPGP fingerprint, not a short ID, email,
or an assumed historical signer. The signing key can use a signing subkey.

```sh
export NATIVE_SIGNER='<approved full primary fingerprint>'
# Repeat for each reviewed binary, changing the filename.
make sign-native NATIVE_BINARY="out/release/$(git rev-parse HEAD)/caution-linux-x86_64"
make quick-installer
```

`sign-native` checks the exact manifest against the binary and checkout,
creates a detached `.manifest.asc` signature and verifies the signer. The
manifest is one ASCII line: lowercase SHA-256, two spaces, artifact filename,
two spaces, full Git commit, LF. Verify the build provenance independently:
matching a checksum does not prove which source produced the executable.

`quick-installer` embeds the exported public key, its fingerprint and the
commit in `out/release/<full-commit>/install.sh`. Review that file, including the download
origin. The installer uses an isolated GPG home, checks the signed manifest,
then compares the downloaded binary's hash, platform name and commit against
it. It replaces the destination by rename on the same filesystem. It does not
execute the downloaded binary. Existing symlinks and directories are refused.

## Publish manually

1. Run `make test-native` with GnuPG installed. Create a release in `public/cli`
   tagged `native-<full-commit>` at that commit. Upload each binary, its
   `.manifest` and `.manifest.asc` with exactly those names. Do not mix these
   files with the StageX bundle or reuse a tag for different artifacts.
2. Test the reviewed `install.sh` against the actual release on each supported
   target using a disposable home. Check the installed build ID and permissions.
3. Only then serve that exact script at `https://caution.co/install.sh` and
   remove the preview label. Regenerate and review it on each release or key
   change. A saved bootstrap pins its original release and key, not the latest
   version or subsequent revocations. Use a fresh reviewed script to upgrade.
