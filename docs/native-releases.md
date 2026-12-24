# Quick-install release builds

These targets do not sign, tag, upload or install binaries. The quick installer
uses its own per-platform signatures, separate from the full
[StageX release bundle](installation.md#release-verification-and-reproduction).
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
make sign-native NATIVE_BINARY="out/release/$(git rev-parse HEAD)/caution-linux-arm64"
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

## Publish separately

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
