# Caution CLI

Command-line interface for [Caution](https://caution.co) — deploy and verify reproducible secure enclaves.

> **Warning: Alpha Software**
>
> This software is in early alpha. It may introduce backwards-incompatible changes, has not undergone security audits, and is not production ready. Use at your own risk.

## Installation

### Install Script

curl -fsSL https://codeberg.org/caution/cli/raw/branch/main/install.sh | sh

### From Source

```bash
make build
make install
```

### Reproduce a Release

Verify the distributed binary matches the source by rebuilding deterministically:

```bash
make reproduce
```

## Releases

### Build a new release

```bash
make release VERSION=0.1.0-alpha
make sign
git add dist/ && git commit -m "release 0.1.0-alpha"
git tag v0.1.0-alpha
```

This generates:
- `out/caution-linux-x86_64` — binary
- `out/source.tar.gz` — source tarball
- `out/source.zip` — source zip
- `dist/release.env` — build metadata
- `dist/manifest.txt` — SHA256 checksums
- `dist/manifest.<fingerprint>.asc` — GPG signature

Upload `out/*` and `dist/*.asc` to the Codeberg release.

### Verify signatures

```bash
make verify
```

### Co-sign a release

Other maintainers can independently verify and add their signature:

```bash
make reproduce   # rebuild and verify checksums match
make sign        # add your signature
git add dist/manifest.*.asc && git commit -m "Co-sign 0.1.0-alpha.1"
```

You may then upload your signature to the corresponding [release](https://codeberg.org/caution/cli/releases)

## Configuration

| Environment Variable | Default | Description |
|---------------------|---------|-------------|
| `CAUTION_BACKEND_URL` | `https://alpha.caution.co` | Caution API server URL |

Or use the `-u`/`--url` flag:

```bash
caution -u http://localhost:8000 login
```

## How Verification Works

1. **Fetch attestation** — Downloads the cryptographic attestation document from the running enclave
2. **Fetch manifest** — Retrieves the build manifest containing source references
3. **Reproduce build** — Rebuilds the enclave image from source using identical build parameters
4. **Compare PCRs** — Verifies that locally-built PCR measurements match the attestation

This proves the enclave is running exactly the code you expect.

