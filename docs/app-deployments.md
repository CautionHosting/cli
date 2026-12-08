# App deployments

For apps that support multiple deployments, a push creates a candidate while the
current deployment remains live. Candidates can incur charges. Inspect the app
and verify a candidate from a checkout at that deployment's commit before
switching traffic:

```sh
caution apps get
caution verify -d <deployment-id>
caution apps switch -d <deployment-id>
```

Switching requires passkey approval. Review the confirmation and target before
approving. To roll back, inspect the app and switch to a running previous
deployment. A candidate using enclave TLS can report that PCRs are verified but
application TLS is pending until after the switch. Verify again after its
certificate is issued.

For a deployment that needs secrets, each holder verifies and releases to that
specific deployment before the switch:

```sh
caution verify -d <deployment-id>
caution secret send-shard -d <deployment-id>
```

The deployment-specific trust file is separate from app-level trust. An explicit
`--bundle` must match the bundle recorded for the deployment, and is required if
none was recorded. When multiple deployments are running, specify `-d` for both
commands. See [holder approval](share-recovery.md).

Use `caution apps list` to list apps, `caution apps get <app-id> -d
<deployment-id>` to inspect a deployment, and `caution apps destroy <app-id>
-d <deployment-id>` to remove a non-live deployment. The live deployment cannot
be removed individually. `caution destroy <app-id>` destroys the app's resources,
not just one deployment. Review the prompt before confirming.

For linked AWS accounts, see [BYOC handoff and cleanup](byoc-handoff.md).
