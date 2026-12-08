# BYOC handoff, sharing and cleanup

For initialization, environment selection, credential import and redeployment,
see [BYOC initialization](../README.md#byoc-initialization-and-redeployment).
Keep handoffs, receipts and recovery files private.

## Destroy an app

```sh
caution destroy <app-id>
```

This destroys app resources, not the entire linked environment. Retained cloud
resources can continue to incur charges. Destroy all dependent apps separately
before retiring or cleaning up their environment.

## Tear down a legacy environment

An organization owner can preview cleanup of a legacy environment using its
credential UUID from `caution credentials list`. This UUID is not an app ID or a
shared v2 environment UUID. A logged-in user session, Docker and independent
customer-controlled AWS credentials are required.

```sh
caution credentials list
caution teardown --environment <credential-uuid>
```

Review the account, scope, resource inventory, blockers and plan hash. The default
is a preview. Cleanup can irreversibly delete the selected resources, including
contents of a dedicated artifact bucket. Only after reviewing the plan, execute
with all three confirmations:

```sh
caution teardown --environment <credential-uuid> \
  --confirm-environment <credential-uuid> \
  --confirm-account <12-digit-aws-account> \
  --confirm-plan <preview-sha256>
```

If cleanup fails or is interrupted, keep the private receipt and recovery files,
obtain a fresh preview for the same environment and review it before retrying.
A revoked credential alone does not establish that cloud cleanup completed.

## Retire a shared v2 environment

After destroying all dependent apps, an organization owner can retire a shared
environment:

```sh
caution retire-environment --environment <environment-uuid>
```

Review the displayed scope and type the full UUID when prompted. This revokes
platform-held access but does not delete AWS infrastructure or revoke the AWS
IAM key. Keep the private receipt and recovery files. Cloud cleanup requires
separate customer AWS authority. The v2 environment UUID and receipt are distinct
from the legacy credential UUID and receipt and must not be interchanged. See
the [BYOC setup guide](https://git.caution.co/public/bring-your-own-compute-setup/src/branch/main/README.md#shared-v2-environment-scoped-cleanup)
for cloud cleanup instructions.
