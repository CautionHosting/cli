# Deploying application secrets

Create a quorum as described in [quorum creation](org-user-quorums.md), or use
[legacy import](legacy-v0.md) for an existing V0 bundle. From the initialized app
checkout, encrypt values from a private env file:

```sh
caution secret encrypt DATABASE_URL --env-file /private/path/app.env
```

The CLI writes encrypted values under `.caution/secrets/`. It parses env values
without executing shell commands or expanding variables and skips empty values.
Keep plaintext and private keyrings out of Git.

For a V1 bundle, include the complete bundle, its matching independently verified
policy, and encrypted secrets in the final application image:

```dockerfile
COPY .caution/quorum-bundle.json /etc/caution/bundle.json
COPY .caution/keymaker-pcr-policy.json /etc/caution/keymaker-pcr-policy.json
COPY .caution/secrets/ /etc/caution/secrets/
```

Normalize these public and encrypted files to `0644` and directories to `0755`
in the build stage. Add `DATABASE_URL = env::vault("DATABASE_URL")` to the
application unit's HCL `env` map. `env::vault` does not copy files into the
image. Do not use `build.binary`, which discards the other application files.
Commit the public and encrypted inputs, deploy the app, then verify the intended
source and release shares:

```sh
git push caution HEAD:main
caution verify
caution secret send-shard --holder alice
```

Each holder runs the release separately with their own credentials. The app
unlocks when the threshold of distinct holders is reached. For passkey approval,
deployment-specific commands and troubleshooting, see [holder approval](share-recovery.md).
