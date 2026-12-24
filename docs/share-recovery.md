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

### V1 passkey holders

Use a credential captured in the bundle. For phone or browser approval, use
your own Caution login and add `--qr`.

```sh
caution secret send-shard --holder bob
caution --qr secret send-shard --holder bob
```

Compare the CLI and browser approval details and codes before approving. Wait
for the destination's acknowledgement. If an approval is cancelled or expires,
start a fresh attempt.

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

## Test OpenPGP recovery locally

Run `make test-release-local` for an automated test with a disposable software
keyring. For hardware, connect a test OpenPGP card with signing and encryption
keys and make sure the host PC/SC service is available. From an interactive
terminal, pass the matching **public** certificate, including its subkeys.

```sh
make test-smartcard CARD_CERT=/path/to/holder-public.asc
```

If the certificate is in GnuPG, export it with
`gpg --armor --export FULL_FINGERPRINT > holder-public.asc`.
Check the displayed fingerprint. Follow the local PIN and touch prompts for
decryption and signing. Incorrect PIN entries can consume real card retries.
Never put the PIN in a command or environment variable.

If Locksmith reports “selected holder's smartcard is not connected” with the
right card inserted, another application may have exclusive access. On macOS,
finish any GnuPG card operations, run `gpgconf --kill scdaemon` to release
GnuPG’s connection, then retry `make test-smartcard` directly. GnuPG restarts
the helper on demand, so running `gpg --card-status` in between can reclaim
the reader.

Both targets create a random one-holder V1 quorum and start Locksmith on
an ephemeral loopback port. They check that the normal CLI preflight rejects
synthetic evidence, then exercise CLI holder selection and the Locksmith
sender with the test policy. Success requires an accepted signed share over
X-Wing and recovery of the original random secret. The tests run in a Rust
test process and skip platform API lookup, real Nitro evidence and deployment.
They require no Caution login. Keep `e2e-testing-unsafe` out of release builds.
