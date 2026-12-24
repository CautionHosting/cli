# Advanced installation

Choose how to install the [Caution CLI](../README.md#installation):

- [Build from source](#build-from-source) with your host toolchain on Linux or macOS.
- [Build with pinned StageX tools](#build-with-stagex) on Linux x86_64 for a reproducible build.
- [Verify a signed release](#release-verification-and-reproduction) or [reproduce it independently](#reproduce-a-signed-build) before using it.

Run `make` commands from the root of the public CLI checkout unless noted otherwise.
For the separate Linux and macOS quick-install release pipeline, see
[native release builds](native-releases.md).

## Prerequisites

Building and installing from this checkout requires Git, `make`, and Bash.
The host build also requires Python 3, a current stable Rust toolchain
(edition 2024), a C compiler, libclang, and pkg-config.
On Linux, install the OpenSSL 3.5 or newer, libudev, and PC/SC development
libraries. On macOS, install the Xcode Command Line Tools and Perl.
Cargo builds a pinned, static OpenSSL on macOS. The dependency check prints
platform-specific hints.

The StageX build requires Docker with Buildx and targets Linux/x86_64.

## Build from source

After checking the [prerequisites](#prerequisites), you can build and install in one step:

```sh
git clone https://git.caution.co/public/cli.git caution-cli && make -C caution-cli install
```

No Platform checkout or Git submodules are required. To review the source and
binary before installing, use these steps **instead**:

```sh
git clone https://git.caution.co/public/cli.git caution-cli
cd caution-cli
# Review the source and build inputs before building.
make build
# Review the source and out/caution-linux-x86_64 before installing.
./utils/install.sh
```

This path links against the host PC/SC stack. To build and install in one step,
use `make install-cli` or the explicit alias `make install-cli-host`. Both
rebuild before installation, so use `./utils/install.sh` as shown above when
installing the specific binary you have just reviewed.

`make build` writes `out/caution-linux-x86_64` by default. The historical
filename is used even for native builds on other supported machines.
`make install` builds and installs it as `~/.local/bin/caution`. When run
directly, `utils/install.sh` copies that local binary from its own checkout,
not your working directory. It never clones, downloads, or builds a binary.
Ensure `~/.local/bin` is on your `PATH`, then run `caution --version`.

For OpenPGP smartcard workflows, use a working host
PC/SC stack, including the reader and its drivers. Host builds are not part of
the StageX reproducible release pipeline.

## Build with StageX

From the [source checkout](#build-from-source), review the pinned
[Containerfile](../build/stagex/Containerfile), then build and install on Linux x86_64:

```sh
make install-cli-stagex
```

To build without installing, run `make build-stagex` (alias `make build-cli`).
Inspect `out/caution-linux-x86_64`, then run `./utils/install.sh` to install those exact bytes.

This build links musl and the PC/SC client statically rather than loading a
PC/SC shared library at runtime. Smartcard operations such as `caution secret
send-shard` still need a running host `pcscd`, reader drivers and a card.
The build checks the client without a daemon, not a complete hardware flow.

## Updates

The CLI checks the selected Platform for version guidance and caches the result
for up to 24 hours. It warns when a newer version is advertised. Update hints
point to the standalone repository and show how to clone and build it:

```
git clone https://git.caution.co/public/cli.git caution-cli
# Review the source and build inputs before building.
make -C caution-cli build
# Review the built binary, then explicitly install it:
./caution-cli/utils/install.sh
```

When a live response advertises a minimum newer than the running CLI, commands
subject to that minimum refuse to run. `caution verify` and local commands such
as `caution secret inspect` only warn. `caution environment` skips the check.
A cached minimum never blocks on its own, and a failed live check does not
block. Set `CAUTION_NO_UPDATE_CHECK=1` to disable both the notice and the
minimum-version check. The CLI never clones, builds, or installs an update.

If you already have a standalone checkout, confirm its remote is `public/cli`
and review the revision you intend to build. Do not update from an old Platform
checkout.

Run the installer's isolated regression checks with `make test-install`. They
use temporary checkout and home fixtures, never a real install location.

## Release verification and reproduction

Look for signed binary bundles on the [public CLI Releases page](https://git.caution.co/public/cli/releases).
A source tag or checkout alone is not a published binary release. If the
version you need has no binary bundle, use the source build instructions above.
The helpers below operate locally and do not upload bundles.

### Verify signatures and checksums

Review the identities of the release signers independently before trusting their
keys. Verify the signatures and artifact checksums in the release metadata. A
signature authenticates a signer, not the correctness of the source or build.
Independent signatures by people who have reproduced the binary reduce reliance
on any one builder. Check the actual signatures rather than assuming a release
has a particular number of them. See [Reproducible Builds](https://reproducible-builds.org/)
for the underlying practices.

For a reviewed release bundle, put `manifest.txt`, `release.env`, the detached
`manifest.<fingerprint>.asc` signatures, and the artifacts you intend to use in
one directory. Make the independently verified public keys available to GPG,
then run:

```sh
make verify-cli RELEASE_DIR=/path/to/reviewed-release
```

The command checks the release assets present in the directory against
`manifest.txt` and verifies every matching signature with GPG. It requires at
least one signature, but does not establish signer identity or enforce a signer
threshold. Review GPG's reported signers against independently verified
fingerprints. Missing assets are not checked. If the executable is absent,
verification covers the signed metadata only, not the binary.

### Reproduce a signed build

For high-risk use, review the source and build inputs yourself, including the
[StageX Containerfile](../build/stagex/Containerfile) and Makefile. Independently rebuild the exact
source commit and compare the executable hash with the release artifact. Repeat
on a separately operated host before claiming independent reproducibility. Review
and sign the verified release metadata if you wish to provide evidence for others.
Smartcard use still requires the host service and hardware described above.

To reproduce a signed release, first make its full `GIT_REF` commit available in
the local repository, review that commit and the release metadata, then run on a
Linux/x86_64 host with Docker Buildx:

```sh
make reproduce-cli RELEASE_DIR=/path/to/reviewed-release
```

This verifies the bundle's signatures and present assets, builds an archive of
the recorded local commit with the pinned Containerfile, and compares the
rebuilt manifest with the signed manifest. It does not fetch the commit, install
the result, or publish anything. Verify signer identities separately as above.

### Preparing a release

From a clean, reviewed checkout on Linux/x86_64 with Docker Buildx:

```sh
make check-release
make release-cli
make sign-cli
make verify-cli
```

The release command builds the committed `HEAD` and writes a new bundle to
`out/release/`, or to the explicitly supplied `RELEASE_DIR`. It refuses an
existing destination and requires `SOURCE_DATE_EPOCH=1`. The bundle contains
the binary, source archive, release metadata, lockfile, Containerfile, and a
SHA-256 manifest. Signing uses GPG with Git's `user.signingkey` and creates a
detached manifest signature named for the primary key fingerprint. Use the same
`RELEASE_DIR` for each command when overriding the default. These commands do
not commit, tag, or upload a release. Obtain independent reproduction and
signature review before treating any bundle as trusted.

### Historical signer references

These historical references are not a current signer allowlist. Verify the
fingerprints of the actual release signers independently before trusting them.

| Name           | PGP Fingerprint |
| -------------- | --------------- |
| Anton Livaja   | [F4BF 5C81 EC78 A5DD 341C 91EE DC4B 7D1F 52E0 BA4D](https://keyoxide.org/F4BF5C81EC78A5DD341C91EEDC4B7D1F52E0BA4D) |
| Ryan Heywood   | [8882 3A75 ECAA 786B 0FF3 8B14 8E40 1478 A3FB EF72](https://keyoxide.org/88823A75ECAA786B0FF38B148E401478A3FBEF72) |

## Development

```sh
make build                   # Host release build
make test                    # CLI and both local support crates
make lint                    # Clippy, all targets, warnings denied
make build-stagex            # Explicit pinned Linux/x86_64 musl build
make release-all DRY_RUN=1   # Test the three-platform workflow from Linux x86_64
make build-linux             # StageX amd64 and Nix ARM64 via Docker Buildx
make build-macos             # Both macOS targets on Apple Silicon (rustup + Xcode tools + pkg-config)
```

The root package intentionally has no `[workspace]` table or inherited dependencies,
so it can also be a package member of the platform workspace. The local crates live
under `crates/`. `.cargo/config.toml` declares the public `distrust` registry used by
the existing keyfork dependencies. The root and both support crates have
checked-in lockfiles. Review changes to the relevant lockfiles when updating
dependencies so the locked test and lint commands still run.
Use `CARGO_NET_OFFLINE=true` when running against a prepopulated dependency cache.

Build identity is `version+<12-character-cli-commit>`. Host builds derive the commit from
this checkout. Container builds must pass `--build-arg CAUTION_CLI_GIT_SHA=<full-commit>`.
The Makefile does this automatically, rather than identifying the CLI as a platform build.
