# Legacy V0 bundles

Existing unversioned PGP bundles require a one-time holder-assisted import and
an enclave rebuild. Import preserves the existing quorum key, encrypted shares
and encrypted secrets. It does not establish a generation proof.

```sh
caution secret import-legacy --bundle /path/original-v0.json \
  --keyring /path/holder.private.asc
```

For a smartcard, omit `--keyring` and specify `--holder FULL_FINGERPRINT`.
`--output` chooses another output path and `--upload` uploads the imported
bundle with approval. The default output is `.caution/quorum-bundle.json`.
Existing output files are not overwritten, and the original is preserved. If
the original bundle is inconsistent, restore a consistent backup.

Include the imported bundle and existing encrypted secrets in the rebuilt
application image:

```dockerfile
COPY .caution/quorum-bundle.json /etc/caution/bundle.json
COPY .caution/secrets/ /etc/caution/secrets/
```

Keep plaintext out of Git. Rebuild and deploy the app, then verify it from the
intended source checkout. Use `--allow-legacy` for every encryption and release
with this bundle:

```sh
# Only for new or changed values:
caution secret encrypt SECRET --env-file /private/app.env --allow-legacy
caution verify
caution secret send-shard --holder FULL_FINGERPRINT --allow-legacy
```

Each holder releases separately after verification. Add `--keyring
/path/holder.private.asc` for a private-key file. For a specific deployment use
`-d <deployment-id>` with verify and send-shard. See [holder approval](share-recovery.md)
and [application setup](secrets-operations.md).
