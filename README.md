# Caution CLI

Command-line interface for [Caution](https://caution.co) — deploy and verify reproducible secure enclaves.

> **Warning: Alpha Software**
>
> This software is in early alpha. It may introduce backwards-incompatible changes, has not undergone security audits, and is not production ready. Use at your own risk.

## Installation

### From Source

```bash
make build
make install
```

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

## Related Projects

- [Caution Platform](https://codeberg.org/caution/platform) — Self-hosted deployment platform
- [EnclaveOS](https://codeberg.org/caution/enclaveos) — Minimal OS for AWS Nitro Enclaves
