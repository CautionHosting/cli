# Native CLI releases

The quick installer is a convenience channel, not the independently reproducible
[StageX release](../README.md#release-verification-and-reproduction). It never
falls back to an unsigned binary or a source build. Nothing in these targets
tags, uploads, publishes, or changes the website.

## Build on each target

Use a clean checkout of the **same reviewed commit** on each native runner.
Install the [host prerequisites](../README.md#prerequisites), then run:

```sh
make build-native
```

Each invocation builds one locked release from a Git archive in a fresh target
directory. It checks the executable header and writes one binary and its
`.manifest` to `out/native/`. No cross compiler is required.

| Runner | Binary |
| --- | --- |
| Linux glibc, x86_64 | `caution-linux-x86_64` |
| Linux glibc, AArch64 | `caution-linux-arm64` |
| macOS, Intel | `caution-macos-x86_64` |
| macOS, Apple Silicon (native shell) | `caution-macos-arm64` |

Test the binary on each supported OS baseline before signing. Check `--version`
against the commit, inspect runtime dependencies (especially glibc, OpenSSL,
libudev and PC/SC on Linux), and exercise smartcard workflows on suitable
hardware. Document minimum OS versions and runtime packages with the release.
OpenPGP signatures do not provide Apple Developer ID signing or notarization.
If applying platform signing, do it before computing the final manifest and
reviewing the artifact. Do not publish untested targets.

## Sign on a separate trusted host

Collect reviewed binaries and manifests under `out/native/` in a clean checkout
of the same commit. Keep signing keys off build runners. Explicitly select an
independently approved **primary** OpenPGP fingerprint, not a short ID, email,
or an assumed historical signer. The signing key can use a signing subkey.

```sh
export NATIVE_SIGNER='<approved full primary fingerprint>'
# Repeat for each reviewed binary, changing the filename.
make sign-native NATIVE_BINARY=out/native/caution-linux-arm64
make quick-installer
```

`sign-native` checks the exact manifest against the binary and checkout,
creates a detached `.manifest.asc` signature and verifies the signer. The
manifest is one ASCII line: lowercase SHA-256, two spaces, artifact filename,
two spaces, full Git commit, LF. Verify the build provenance independently:
matching a checksum does not prove which source produced the executable.

`quick-installer` embeds the exported public key, its fingerprint and the
commit in `out/native/install.sh`. Review that file, including the download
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
