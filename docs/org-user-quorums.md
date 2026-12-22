# Quorum creation

A quorum defines the holders and threshold required to unlock application
secrets. Register holders' PGP keys or passkeys first. A holder with multiple
passkeys still contributes one share. Choose a threshold no greater than the
number of holders and review the selected identities before approval. Passkey
holders need a passkey verified for quorum approval with PIN or biometrics. An
existing passkey can be verified under Dashboard → Authentication → Verify for
quorum approval. The bundle captures the credentials available at creation.

From an initialized app checkout, for example:

```sh
caution quorum init --holder alice=external-pgp --holder bob=webauthn \
  --threshold 2
```

For a post-quantum V2 bundle, add `--profile hybrid-required`. Services that enable
it also accept passkey holders in V2 bundles. Their shares are encrypted
post-quantum, and they do not count as classical holders.

Use organization usernames or UUIDs for holder selection. Repeat `--holder`
once per person. To update scripts that used `--from-org-users` or
`--caution-backed`, specify `=external-pgp` or `=webauthn` for each holder as
shown above. To use local public certificates instead, pass `--keyring holders.asc`.
Run `caution quorum init --help` for complete examples.

If an external-PGP holder has multiple registered keys, the CLI prompts you
to choose one in a terminal. For scripts, specify `--pgp-key USER=KEY`, using the
registration UUID or full fingerprint. Hosted creation can guide you through
independently verifying service trust. You can instead supply a verified policy with
`--keymaker-pcr-policy <path>`. Do not take trusted measurements from the service
being verified.

A bundle can also be created in the dashboard under **Secrets → Create quorum
bundle**. Download the complete bundle into `.caution/quorum-bundle.json` and
include its matching independently verified policy in the app checkout. Keep
that historical policy with the bundle, even if current service trust changes.
Do not create another bundle merely to encrypt secrets. See [application secret setup](secrets-operations.md).

If direct creation saved a bundle but upload failed, retry the existing artifact:

```sh
caution secret upload --bundle .caution/quorum-bundle.json
```

See [holder approval](share-recovery.md) for verification and share release, or
[legacy V0 import](legacy-v0.md) for existing unversioned bundles.
