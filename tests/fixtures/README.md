# Shared regression fixtures

These test-only fixtures support the CLI's compile-time includes:

- `tests/fixtures/v1-contract.json`
- `tests/fixtures/imported-v0.json`
- `tests/fixtures/expired-v0-recipient.asc`

These fixtures are used for offline V1 quorum
admission and explicitly opted-in ImportedV0 regression tests, not production
trust material. The separate `tests/data/aws-test.cbor` is used by the CLI's
own tests and has its provenance documented in `tests/data/README.md`.
