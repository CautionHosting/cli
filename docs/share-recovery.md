# Quorum approval and secret unlocking

Each holder contributes one share to the verified application. The application
unlocks only after the required number of distinct holders succeeds. Use the same
platform and intended application checkout used for setup.

First verify the application and inspect a proofed V1 bundle:

```sh
caution verify
caution secret inspect
```

Review the source and build inputs and follow the verification prompts. For an
app with multiple running deployments, use `caution verify -d <deployment-id>`
from a checkout at that deployment's commit. See [app deployments](app-deployments.md).

Each holder then runs one of these commands with their own credentials.
For browser passkey approval, use the holder's own Caution login:

```sh
caution secret send-shard --holder alice
# For phone or browser passkey approval:
caution --qr secret send-shard --holder bob
# For a specific deployment:
caution secret send-shard -d <deployment-id> --holder alice
```

An external PGP holder can use a supported smartcard, or provide a private key
file with `--keyring /path/holder.private.asc`. Keep that file private. Passkey
holders approve using a credential captured in the bundle. Compare the CLI and
browser approval details and codes before approving. Wait for the destination's
acknowledgement, not just browser approval. If an approval is cancelled or
expires, start a fresh attempt.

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
