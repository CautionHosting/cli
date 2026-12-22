# Quorum approval and secret unlocking

Each holder contributes one share to the verified application. The application
unlocks only after the required number of distinct holders succeeds. Use the same
platform and intended application checkout used for setup.

First verify the application and inspect the V1 or V2 bundle.

```sh
caution verify
caution secret inspect
```

Review the source and build inputs and follow the verification prompts. For an
app with multiple running deployments, use `caution verify -d <deployment-id>`
from a checkout at that deployment's commit. See [app deployments](app-deployments.md).

Each holder releases a share with their own credentials. For a specific
deployment, use the same `-d <deployment-id>` for verification and release.

### OpenPGP holders

For a V2 hybrid holder, supply a private keyring with the signing key and
the hybrid encryption subkey selected in the bundle. Keep this file private.

```sh
caution secret send-shard -d <deployment-id> --keyring /path/holder.private.asc
```

If several holders match the keyring, add `--holder <username-or-fingerprint>`.
V1 OpenPGP holders and V2 classical holders can also use a private keyring.
For a supported smartcard, omit `--keyring`. In V2, only holders declared
classical at quorum creation can use smartcards.

```sh
caution secret send-shard -d <deployment-id> --holder alice
```

### Passkey holders

Use a credential captured in the bundle. For phone or browser approval, use
your own Caution login and add `--qr`.

```sh
caution secret send-shard --holder bob
caution --qr secret send-shard --holder bob
```

Compare the CLI and browser approval details and codes before approving. Wait
for the destination's acknowledgement. If an approval is cancelled or expires,
start a fresh attempt.

Shares of V2 bundles are sent over X-Wing only. If the application runtime does
not support it, the CLI stops before it asks for approval and sends no share.
Rebuild and redeploy the application, then retry.

### Service trust

Hosted service trust can be established separately:

```sh
caution verify --service keymaker
caution verify --service key-service
```

Review source and build inputs independently before accepting measurements. Do
not copy trusted measurements from the endpoint being verified. An application
PCR mismatch means no share is sent: verify the intended application checkout
again before retrying. An explicit deployment uses its own saved trust file and
bundle. See [service verification](public-components.md#cli-discovery-and-client-trust).
For an existing unversioned bundle, follow [legacy V0 import](legacy-v0.md) and
use `--allow-legacy` on each release.
