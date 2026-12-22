# Localized test support

These files provide bounded support for CLI tests and are not part of the
production CLI.

| Local file | Purpose |
| --- | --- |
| `http_fixture.rs` | Read headers in local HTTP test fixtures. |
| `hybrid.rs` | Generate synthetic certificates with hybrid subkeys. |
| `passkey_bundle.rs` | Build synthetic V2 bundles with passkey holders. |
| `quorum_certificates.rs` | Generate synthetic quorum certificates for holder validation tests. |
