# Shared regression fixtures

These test-only fixtures support the CLI's compile-time includes:

- `tests/fixtures/v1-contract.json`
- `tests/fixtures/imported-v0.json`
- `tests/fixtures/expired-v0-recipient.asc`

These fixtures are used for offline V1 quorum
admission and explicitly opted-in ImportedV0 regression tests, not production
trust material. The separate `tests/data/aws-test.cbor` is used by the CLI's
own tests and has its provenance documented in `tests/data/README.md`.

`v2-bundle.json` is a synthetic 2-of-2 standalone bundle with one hybrid
holder and one classical holder. Only public certificates are included.
It was generated with Locksmith `ae074e4`'s V2 writer and test fixtures. Keyfork
`6f1b0f0` encrypted the shares of a fixed test secret to the selected subkeys,
and its `derive_hybrid_v1` derived the application certificate from the same
secret: an Ed25519 primary key and one algorithm-35 subkey, without expiry.
Locksmith's verified V2 loader accepts the bundle. The generator is not part of
this repository.
The proof is the V2 nonce accepted only in the explicitly enabled unsafe test
configuration. It is not attestation evidence.

`v2-passkey-bundle.json` is a synthetic 2-of-3 organization bundle with one passkey
holder (key-service generation 2), one hybrid PGP holder and one classical PGP
holder. The certificates are generated for the fixture and only their public parts
are included. The passkey holder's certificate has no key-service certification
and its credentials are placeholder strings, because the CLI does not read them.
The application certificate is the one in `v2-bundle.json`, and the proof has the
same limits. To write a new one, run

```sh
cargo test --locked --test hybrid_bundle write_v2_passkey_fixture -- --ignored --exact
```

To check a pre-M2 CLI built from `523ff12`, run

```sh
CAUTION_OLD_CLI_BIN=/path/to/old/caution cargo test --locked --test hybrid_bundle old_cli_rejects_v2_fixture -- --ignored --exact
```
