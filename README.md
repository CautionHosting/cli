# Caution CLI

Command-line interface for [Caution](https://caution.co) to deploy and verify reproducible secure enclaves.

Install the standalone CLI from [public/cli](https://git.caution.co/public/cli).
You do not need a Platform checkout or any Git submodules. The original public
CLI history, [LICENSE](LICENSE), [LICENSES](LICENSES), and source attribution
are retained here.

Standalone builder source archives require CLI **0.2.5 or newer**. If you use
0.2.4 or older from a platform checkout, upgrade from `public/cli` before
verifying those archives. Older platform checkouts are not an upgrade source.

## Installation

**Quick install (preview, not yet published).** Once signed native releases
and the installer are published, the proposed command is:

```sh
curl -qfsSL --proto '=https' https://caution.co/install.sh | sh
```

This requires `curl`, GnuPG (`gpg`) and `sha256sum` or `shasum`, not a compiler
or Docker. The script selects a Linux or macOS binary for x86_64 or ARM64,
checks its signed manifest and installs it to `~/.local/bin/caution` without
sudo. It does not edit shell profiles. Run `caution --version` to check your
installation. Native binaries may require host libraries.

**Trust tradeoff:** piping a script into a shell trusts the site to supply both
the code and the correct signing key. The signature protects against a changed
release asset, not a compromised installer or an old copy of the script. For
independent verification, use the reviewed source or StageX options below.
See [native release preparation](docs/native-releases.md) for rollout details.

### Build and install now

```sh
git clone https://git.caution.co/public/cli.git caution-cli && make -C caution-cli install
```

Build from reviewed source using your host toolchain, or use the pinned StageX
build on Linux/x86_64. If a signed binary bundle is available for the version
you need, [verify it before use](#release-verification-and-reproduction).

### Prerequisites

Building and installing from this checkout requires Git, `make`, and Bash.
The host build also requires Python 3, a current stable Rust toolchain
(edition 2024), a C compiler, libclang, and pkg-config.
On Linux, install the OpenSSL 3.5 or newer, libudev, and PC/SC development
libraries. On macOS, install the Xcode Command Line Tools and Perl.
Cargo builds a pinned, static OpenSSL on macOS. The dependency check prints
platform-specific hints.

The StageX build requires Docker with Buildx and targets Linux/x86_64.

### Build Compatibility

The `make install-cli` and `make install-cli-host` targets use the host
toolchain. For OpenPGP smartcard workflows, use this build with a working host
PC/SC stack, including the reader and its drivers. Host builds are not part of
the StageX reproducible release pipeline.

The `make build-cli` and `make install-cli-stagex` targets use the explicit
StageX-based build pipeline on Linux/x86_64:

```sh
make install-cli-stagex
```

This build links musl and the PC/SC client statically rather than loading a
PC/SC shared library at runtime. Smartcard operations such as `caution secret
send-shard` still need a running host `pcscd`, reader drivers and a card.
The build checks the client without a daemon, not a complete hardware flow.

### From Source

Clone the public source explicitly. You can build and inspect it before choosing
to install with the local host toolchain:

```sh
git clone https://git.caution.co/public/cli.git caution-cli
cd caution-cli
# Review the source and build inputs before building.
make build
# Review the source and out/caution-linux-x86_64 before installing.
./utils/install.sh
```

This path links against the host PC/SC stack. To build and install in one step,
use `make install-cli` or the explicit alias `make install-cli-host`. Both
rebuild before installation, so use `./utils/install.sh` as shown above when
installing the specific binary you have just reviewed.

`make build` writes `out/caution-linux-x86_64` by default. The historical
filename is used even for native builds on other supported machines.
`make install` builds and installs it as `~/.local/bin/caution`. When run
directly, `utils/install.sh` copies that local binary from its own checkout,
not your working directory. It never clones, downloads, or builds a binary.
Ensure `~/.local/bin` is on your `PATH`, then run `caution --version`.

### Development

```sh
make build                   # Host release build
make test                    # CLI and both local support crates
make lint                    # Clippy, all targets, warnings denied
make build-stagex            # Explicit pinned Linux/x86_64 musl build
make build-linux             # StageX amd64 and Nix ARM64 via Docker Buildx
make build-macos             # Both macOS targets on Apple Silicon (Nix + Xcode)
```

The root package intentionally has no `[workspace]` table or inherited dependencies,
so it can also be a package member of the platform workspace. The local crates live
under `crates/`. `.cargo/config.toml` declares the public `distrust` registry used by
the existing keyfork dependencies. The root and both support crates have
checked-in lockfiles. Review changes to the relevant lockfiles when updating
dependencies so the locked test and lint commands still run.
Use `CARGO_NET_OFFLINE=true` when running against a prepopulated dependency cache.

Build identity is `version+<12-character-cli-commit>`. Host builds derive the commit from
this checkout. Container builds must pass `--build-arg CAUTION_CLI_GIT_SHA=<full-commit>`.
The Makefile does this automatically, rather than identifying the CLI as a platform build.

### Updates

The CLI checks the selected Platform for version guidance and caches the result
for up to 24 hours. It warns when a newer version is advertised. Update hints
point to the standalone repository and show how to clone and build it:

```
git clone https://git.caution.co/public/cli.git caution-cli
# Review the source and build inputs before building.
make -C caution-cli build
# Review the built binary, then explicitly install it:
./caution-cli/utils/install.sh
```

When a live response advertises a minimum newer than the running CLI, commands
subject to that minimum refuse to run. `caution verify` and local commands such
as `caution secret inspect` only warn. `caution environment` skips the check.
A cached minimum never blocks on its own, and a failed live check does not
block. Set `CAUTION_NO_UPDATE_CHECK=1` to disable both the notice and the
minimum-version check. The CLI never clones, builds, or installs an update.

If you already have a standalone checkout, confirm its remote is `public/cli`
and review the revision you intend to build. Do not update from an old Platform
checkout.

Run the installer's isolated regression checks with `make test-install`. They
use temporary checkout and home fixtures, never a real install location.

## Verify an application

Run `caution verify` from the intended source checkout. To verify a particular
deployment, use `caution verify -d <deployment-id>`. To supply the attestation
endpoint explicitly, use `caution verify --attestation-url <url>`. Application
verification uses local source by default and saves trusted measurements. The
older `--from-local` and `--save-pcrs` options are deprecated. See
[app deployments](docs/app-deployments.md) and
[hosted service verification](docs/public-components.md).

To fetch the published application commit from a Git mirror you trust, add
`--app-source-url <git-url>`. The mirror must serve that exact commit, but its
branch names can differ. The verifier keeps the original repository URLs and
branch in the measured manifest. It does not substitute the mirror's `HEAD`.
If the manifest has no application commit or the mirror cannot serve it, use
`--from-tarball <path>` with an independently obtained source archive instead.

## Operational workflows

### CI SSH App Access

`caution apps get`, `caution destroy`, and its compatibility form
`caution apps destroy` normally require a logged-in session. CI jobs can use
SSH-signed API access after the public key has been registered with
`caution ssh-keys add`.

Use `caution ssh-keys list` to find a registered key. To revoke it, pass the
fingerprint shown there, including `SHA256:`, to `caution ssh-keys remove` and
approve the removal with a passkey.

```sh
export CAUTION_SSH_SIGNING_KEY=/path/to/id_ed25519
caution apps get <app-id> --this-is-a-ci-machine
caution destroy <app-id> --force --this-is-a-ci-machine
```

For apps on the deployments lifecycle, `apps get` and `apps destroy` also take
`-d <deployment-id>` to read or destroy one deployment (the live deployment is
never destroyed). In CI the gateway authorizes the SSH key against the app in
the request path, so pass the app ID (or run from a linked checkout) with `-d`:

```sh
caution apps get <app-id> -d <deployment-id> --this-is-a-ci-machine
caution apps destroy <app-id> -d <deployment-id> --force --this-is-a-ci-machine
```

Without `--this-is-a-ci-machine`, a full deployment UUID is sufficient: the app
is derived from it, whatever app the checkout is linked to, and an explicit app
ID must match. A unique deployment prefix of at least 8 characters instead needs
an explicit app or a linked checkout and resolves only within that app.
`caution verify -d <deployment-id>` stores that deployment's trust
in `.caution/deployments/<deployment-id>/trusted_hashes.json`. When several
deployments run, bare `caution verify` requires `-d`. `caution apps
switch -d <deployment-id>` makes a deployment live and always needs a passkey,
so it has no CI form.

`--this-is-a-ci-machine` is intentionally explicit. Local development should use
the normal login flow. `--force` skips the destruction confirmation, not ownership
checks, and never permits destroying the live deployment individually. Signing
identity discovery checks existing paths from `CAUTION_SSH_SIGNING_KEY`,
`GIT_SSH_COMMAND`, and `git config core.sshCommand`, in that order. With a
`caution` git remote, it then checks `~/.ssh/id_ed25519`, `~/.ssh/id_ecdsa`, and
`~/.ssh/id_rsa`.

### BYOC Initialization and Redeployment

`caution init --byoc` now uses a registered **shared BYOC environment** in your
primary organization. The server provisions the app's IAM identities and a new
app network at initialization, then compute on deployment. Non-owner members
need explicit RBAC grants for the relevant BYOC routes, not just membership.
Authorized users do not need AWS credentials or Docker when an active environment
is registered. Environment bootstrap, registration and retirement require an owner.
An active plan or current BYOC trial with app capacity is also required. Initial
bootstrap can register AWS resources before app admission is checked;
after resolving admission, retry the same initialization rather than bootstrapping
another environment.

```sh
caution init --byoc
caution init --byoc --byoc-environment=<environment-UUID>
caution init --byoc --share-with=<existing-app-UUID>
```

A single active environment is selected automatically. With multiple active
environments, select one explicitly or use `--share-with`. Sharing derives the
environment from an existing app in your organization and reuses its VPC and
subnets, not its app identity or compute. An explicit environment must match the
source app. `--region` must match the selected environment, rather than silently
selecting another one. Cloud object prefixes are assigned by the server.

Before app provisioning, the CLI atomically saves the client-generated app UUID
and exact environment/name/sharing request in `.caution/byoc-init-v2.json`.
After interruption or a server failure, rerun the same command from the same
checkout. The saved UUID and sharing input are reused, even when the response
was lost. Do not delete or edit the journal to retry. Conflicting inputs or an
unrelated checkout link are refused. Provisioning requests allow up to 20 minutes.
These routes require a user principal with organization membership. Registering
an environment requires the organization owner, not an organization access token.

If no active environment is registered, an owner can use the Docker
bootstrap. This creates only delegated environment
IAM policies, an IAM user and an artifact bucket. Network and app compute are
provisioned by the server afterward. The organization ID comes from the current
CLI primary organization and the environment UUID is saved before bootstrap.
The CLI checks owner status before reading AWS credentials or starting bootstrap.
`--yes` skips only the AWS confirmation, not authentication or validation.
`--local` is rejected in v2 because app provisioning is server-side.
`--vpc-id` and `--subnet-ids` are legacy-only options and are explicitly rejected
for new v2 initialization. Import a schema-v1 handoff for existing legacy setups.

Bootstrap credentials are passed only to the local container, never to the API.
Generated delegated credentials and restart state live in the owner-private
`~/.caution/byoc-environments/<environment-UUID>/` directory (or the equivalent
CLI config directory). This directory is mounted at `/out`. The CLI deletes its
generated `credentials.json` only after successful, identity-checked registration.
It retains the generated handoff after failure or an ambiguous response for retry,
and never deletes a user-supplied `--config` file. Keep recovery state private.
Container stdout/stderr and credential payloads are not printed, and the CLI
does not persist the process environment or AWS bootstrap keys in a `.env` file.
For SSO, assume-role, or `credential_process` profiles, export short-lived values
with AWS CLI v2 immediately before owner bootstrap:

```sh
aws sso login --profile <profile> # SSO only
eval "$(aws configure export-credentials --profile <profile> --format env)"
aws sts get-caller-identity
```

For an active app, `caution init` verifies the app ID recorded in
`.caution/deployment.json` or the `caution` SSH remote and restores the canonical
local state and remote. Ambiguous or unverifiable identity fails closed rather
than creating a successor app. Linked `init --byoc --config` updates require
decrypted JSON so the CLI can bind the update to the verified app ID; encrypted
config remains available for fresh, unlinked BYOC creation.

To redeploy a running or stopped app, run `caution destroy <app-id>`, wait for
app-resource destruction, then run `git push caution HEAD:main` against the
existing remote. This causes downtime and temporarily withdraws managed DNS, but
retains the app ID, repository, managed hostname, and any BYOC linkage. Do not use
`apps create` or plain `init` for that redeploy.

`caution destroy <app-id>` is the canonical app-resource command, including for
BYOC apps. The existing `caution apps destroy` form remains compatible, including
its per-deployment `-d` option. App destruction does **not** run the provisioner's
infrastructure teardown or require local AWS credentials. The shared artifact
bucket, linked credentials, checkout link and local recovery files are retained.
Legacy provisioner infrastructure is retained separately. V2 app-specific workload
identities are removed after compute destruction and reprovisioned on redeployment.
A network remains while another app depends on it; cleanup removes it after the
last dependent app, and redeployment recreates it. Retained resources may continue
incurring AWS charges.

Do not use `--force-delete` for normal redeployment: it can bypass cloud cleanup
failure after managed DNS withdrawal and leave resources behind. A successful
forced metadata deletion is not evidence that cloud cleanup completed.

`caution teardown --environment <credential-uuid>` previews full **legacy v1 AWS
BYOC environment cleanup**. Select the organization-owned cloud credential UUID
shown by `caution credentials list`, not an app ID, deployment ID, or credential
name. The server checks ownership and refuses live apps. Destroy app resources
first with `caution destroy <app-id>`. Provider, organization, account, region,
deployment ID, expected VPC/subnet/launch-template IDs, and dependent app IDs come
only from the API, never from checkout state or a user-selected provider. Legacy
`--byoc`, `--platform`, `--force`, and
`--local` selectors fail closed, even when combined with an environment UUID.

Loss of ownership tags on expected network or launch-template resources is a
blocker, not proof that cleanup is complete. The CLI also supports an
explicit `network_owned: false` handoff/receipt from the compatible platform:
the customer VPC, subnets and network infrastructure are retained and displayed
separately from destructive targets. Missing ownership metadata keeps the prior
tag checks. This preservation flag is compared across preview, retirement and
execution, and the retained-network snapshot is bound to the approved plan hash.
The CLI pins the compatible setup image by digest; republishing `:latest` does
not update the image an installed CLI uses.

Both preview and execution require a logged-in **user session**, Docker, and
explicit **customer-controlled local AWS credentials**. Organization access tokens
are refused before HTTP. Unset `CAUTION_ACCESS_TOKEN` and log in first.
For temporary AWS credentials also export `AWS_SESSION_TOKEN`.
SSO, assume-role, and credential-process users should export fresh credentials
with AWS CLI v2 immediately before cleanup:

```sh
aws configure export-credentials --profile customer --format env
# Load the exported AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, and optional
# AWS_SESSION_TOKEN into your local environment, then verify the caller:
aws sts get-caller-identity
caution credentials list
caution teardown --environment <credential-uuid>
```

Review the printed destructive AWS resource manifest, selected scope, and SHA256.
Execution can irreversibly delete the selected resources, including contents of
a dedicated artifact bucket. The CLI refreshes the approved cleanup image and
uses its immutable image ID for both phases; a failed refresh never falls back
to a cached image.
The human inventory includes resource kinds, IDs, regions, and implicit VPC
defaults. It deliberately omits credential-bearing IAM details and arbitrary AWS
tags. The digest covers the complete engine manifest, including dependency
snapshots, blockers, and preserved-object inventory. Known blockers prevent the
freeze request. The default is a read-only inventory. It sends no freeze POST and
deletes no cloud resources. To execute, provide **all three** independent confirmations:

```sh
caution teardown --environment <credential-uuid> \
  --confirm-environment <same-credential-uuid> \
  --confirm-account <12-digit-aws-account> \
  --confirm-plan <preview-sha256>
```

Execution reruns the read-only inventory and refuses a changed digest **before**
asking the API to freeze the credential. The freeze prevents new use and returns
an immutable revoked receipt. The CLI durably saves that receipt, then actually
runs the cleanup container. The engine refreshes its inventory independently and
refuses resource drift before deleting anything. Freezing credentials alone is
**not** successful cleanup. A matching `completed` report and zero container exit
status are required. A partial failure or malformed/mismatched report exits with
an error, retaining private recovery material under
`<CLI-config-dir>/byoc-cleanup/<credential-uuid>/receipt.json`, `report.json`, and
`diagnostic.log`. A process-start failure may leave only the receipt. Reports can
contain sensitive diagnostics, so do not paste them into public issues. Failed
cloud previews retain separate private `preview-receipt.json`,
`preview-output.json`, and `preview-diagnostic.log` in that same directory, without
overwriting a previously frozen receipt.

After interruption or partial failure, obtain a fresh preview for the **same**
environment UUID and retry with fresh confirmations. Revoked receipts are
replayable. No scope is inferred or widened to an account-wide cleanup. Local
`.caution` secrets, bootstrap files, and other recovery material are never removed.
The container receives a read-only receipt mount and only explicit AWS environment
credentials, with metadata fallback disabled. No customer AWS credentials are sent
to the API, and neither AWS keys nor raw container failures are printed.

For a shared v2 environment, access retirement is a separate operation:

```sh
caution retire-environment --environment <environment-uuid>
```

An organization owner must first destroy every dependent app, review the selected
namespace and type the full v2 environment UUID interactively. Active attempts,
uncleaned failed deployments, nonterminal builds and running meters also block
retirement. The command revokes
platform-held access to that environment, saves a private receipt under
`<CLI-config-dir>/byoc-cleanup/<environment-uuid>/receipt.json`, and leaves sibling
environments active. It does not run AWS or Docker cleanup, delete infrastructure,
or revoke the AWS IAM key. The v2 environment UUID is not the v1 credential UUID,
and the v2 receipt has a different schema from the v1 receipt. Do not interchange
receipts or their scopes.

Use independent customer AWS authority for cloud cleanup. Follow the
[shared v2 retirement guidance](docs/byoc-handoff.md#retire-a-shared-v2-environment),
retain the receipt and bootstrap files, and retry with a fresh preview on failure.

Credential imports preserve schema-v1 behavior: numeric `"schema_version": 1`
or an omitted version uses the legacy app handoff endpoint, including linked
plaintext updates. A plaintext schema-v2 handoff (`"kind": "byoc_environment"`)
is instead registered as an environment before the v2 app request:

```sh
caution init --byoc --config environment-credentials.json
caution init --byoc --config environment-credentials.asc --byoc-environment=<environment-UUID>
```

Armored ciphertext cannot reveal its schema. `--byoc-environment` (or
`--share-with`) explicitly opts encrypted imports into v2; without a v2 selector,
encrypted imports retain the legacy v1 route. Registration accepts plain JSON
or GPG-armored text and verifies the resulting environment ID, organization and
region. The API refuses GnuPG's draft AEAD (OCB) messages. GnuPG 2.3 and later
writes them when the recipient key advertises the AEAD feature, so the Platform
import key must not advertise it. On builds with the FreePG patches, such as
Debian's, `gpg --openpgp` also avoids them; on upstream GnuPG 2.4 and later it
does not.
Registration never uploads the owner's bootstrap AWS credentials. This does not
migrate legacy infrastructure automatically. See [the handoff contract](docs/byoc-handoff.md).

### Account PGP Keys

Export an armored OpenPGP public certificate and associate it with your Caution
account:

```sh
gpg --armor --export <fingerprint> > public-key.asc
caution pgp-keys add public-key.asc --name "Work key"
caution pgp-keys list
caution pgp-keys remove <fingerprint>
```

Adding or removing a key requires WebAuthn approval. Pass `--qr` to approve with
a passkey on another device. Removal hides the key from the active list but
retains its public certificate and linked add/remove authorization records for
audit history. The CLI rejects private key material locally, and the gateway
parses, normalizes, and fingerprints the public certificate again before storing
it. Each file must contain exactly one public certificate and be no larger than
64 KiB.

### Quorum initialization

`caution secret init` creates a hosted V1 quorum by default. The command also
accepts `quorum` for `secret` and `new` for `init`. To request V2 on a service that
supports it, use `caution quorum init --profile hybrid-required --keyring
holders.asc --threshold 2`. Each hybrid holder needs one live algorithm-35
storage subkey on a v4 certificate. Declare each classical or card holder with
`--classical-holder <primary-fingerprint>`. Their count must stay below the
threshold. V2 does not support passkey holders, and a V2 quorum has at most 64
holders.

Use `--keymaker-url` for direct PGP-only creation; `KEYMAKER_URL` also selects
direct mode, so unset it for hosted creation. WebAuthn and mixed quorums
use Platform mediation. Caution-backed holders need 1–64 registered credentials
and at least one passkey verified with PIN/biometrics. Existing passkeys can be
verified under Dashboard → Authentication → Verify for quorum approval. See [selection, trust policies and dependency limits](docs/org-user-quorums.md).

For example, select two registered organization holders and require both:

```sh
env -u KEYMAKER_URL caution quorum init \
  --holder alice=external-pgp --holder bob=webauthn --threshold 2
```

Repeat `--holder USER=METHOD` once per organization holder. Run
`caution quorum init --help` for examples using registered passkeys, a public
OpenPGP keyring, or the hybrid profile.

Review the selected holders and independently verify Keymaker trust when prompted,
or supply `--keymaker-pcr-policy <verified-policy-path>`. Never copy trusted
measurements from the service being verified. Creation saves the complete bundle
and accepted policy as `.caution/quorum-bundle.json` and
`.caution/keymaker-pcr-policy.json`. Retain that matching historical policy with
the bundle. A holder with several passkeys still contributes only one share.

If direct generation succeeds but its Platform upload fails, keep the saved
bundle and retry its upload with:

```sh
caution secret upload --bundle .caution/quorum-bundle.json
# For a bundle outside the current app checkout, supply its trusted policy:
caution --qr secret upload --bundle /path/to/quorum-bundle.json \
  --keymaker-pcr-policy /path/to/verified-keymaker-policy.json
```

Upload verifies the V1 or V2 proof before authentication and leaves the input
bundle unchanged. It checks the selected Platform for the same bundle ID and
complete data. An identical bundle needs no further upload. Conflicting data
stops the upload. Otherwise, the CLI signs the upload without contacting Keymaker.
Concurrent uploads can still race. Use `import-legacy --upload` for ImportedV0.

Upload and encryption both save a local pin for each verified bundle ID on first
use with a Platform. If the hash changes, verify the replacement independently
before running `caution quorum trust --replace .caution/quorum-bundle.json`.

### Encrypt Env Secrets

After creating or downloading a quorum bundle and its matching verified policy,
encrypt local `.env` values into the layout consumed by Caution deployments.
Do not create another quorum merely to encrypt values for an existing bundle:

```sh
caution secret encrypt
```

`secrets` remains an alias for `secret`. By default, `caution secret encrypt`
reads `.env` and verifies the V1 or V2 bundle in `.caution/quorum-bundle.json`
against the trusted Keymaker policy. V2 encrypts to the exact hybrid application
subkey identified in the verified bundle. Each non-empty value produces one
armored OpenPGP message in `.caution/secrets/<KEY>.asc`. Env parsing
never executes shell commands or expands variables. Keep plaintext env files and
private keyrings out of Git.

If a parsed value starts or ends with whitespace, the CLI warns and names
the variable. It encrypts the value unchanged. Locksmith trims leading and
trailing whitespace when it exports the secret to the application.

Encrypt only selected keys:

```sh
caution secret encrypt PRIVATE_KEY WEB3_RPC_ENDPOINT
```

Override paths when needed:

```sh
caution secret encrypt \
  --env-file ./prod.env \
  --bundle ./.caution/quorum-bundle.json \
  --secrets-dir ./.caution/secrets
```

Encryption alone does not package secrets into the enclave. Include the complete
bundle, matching policy and encrypted files in the final application image, and
reference the values with `env::vault` in `caution.hcl`. Do not use `build.binary`,
which discards those additional files. See the focused
[application secret setup](docs/secrets-operations.md) for image paths and modes.

### Releasing shares to a deployment

For an app on the deployments lifecycle, use a checkout at the intended
deployment's commit. Each holder verifies and releases separately to that exact
deployment before switching traffic. For a V2 hybrid holder, use a private
OpenPGP keyring containing the holder's signing key and the hybrid encryption
subkey selected in the bundle.

```sh
caution verify -d <deployment>
caution secret send-shard -d <deployment> --keyring /path/holder.private.asc
```

Use `--holder <username-or-fingerprint>` if the keyring matches several holders.
For a smartcard, omit `--keyring`. In V2, only holders declared classical at
quorum creation can use smartcards.

V1 passkey holders can use `caution --qr secret send-shard -d <deployment>` for
browser approval under their own login. Compare the CLI and browser approval
details and codes before approving, then wait for the destination's
acknowledgement. See [holder approval](docs/share-recovery.md).

`send-shard -d` resolves the deployment's endpoint from the API on every run,
checks its attestation against `.caution/deployments/<deployment>/trusted_hashes.json`
(written by `verify -d`) and uses the quorum bundle recorded for its commit. An
explicit `--bundle` must match that bundle; if none was recorded, `--bundle` is
required. With several running deployments, both `verify` and `send-shard`
require `-d`. Without `-d`, `--bundle` or a local bundle, `send-shard` downloads
the organization's only bundle. If the organization has several bundles, specify
`-d` or `--bundle` to choose one.

After the threshold of distinct holders is reached, use
`caution apps switch -d <deployment>` to move traffic, with passkey approval.
Candidates remain running and can incur charges. An enclave-TLS candidate can
report PCRs verified while application TLS is still pending; verify again after
the switch and certificate issuance. See [app deployments](docs/app-deployments.md).

## Release verification and reproduction

Look for signed binary bundles on the [public CLI Releases page](https://git.caution.co/public/cli/releases).
A source tag or checkout alone is not a published binary release. If the
version you need has no binary bundle, use the source build instructions above.
The helpers below operate locally and do not upload bundles.

### Moderate Trust

Review the identities of the release signers independently before trusting their
keys. Verify the signatures and artifact checksums in the release metadata. A
signature authenticates a signer, not the correctness of the source or build.
Independent signatures by people who have reproduced the binary reduce reliance
on any one builder. Check the actual signatures rather than assuming a release
has a particular number of them. See [Reproducible Builds](https://reproducible-builds.org/)
for the underlying practices.

For a reviewed release bundle, put `manifest.txt`, `release.env`, the detached
`manifest.<fingerprint>.asc` signatures, and the artifacts you intend to use in
one directory. Make the independently verified public keys available to GPG,
then run:

```sh
make verify-cli RELEASE_DIR=/path/to/reviewed-release
```

The command checks the release assets present in the directory against
`manifest.txt` and verifies every matching signature with GPG. It requires at
least one signature, but does not establish signer identity or enforce a signer
threshold. Review GPG's reported signers against independently verified
fingerprints. Missing assets are not checked. If the executable is absent,
verification covers the signed metadata only, not the binary.

### Zero Trust

For high-risk use, review the source and build inputs yourself, including the
[StageX Containerfile](build/stagex/Containerfile) and Makefile. Independently rebuild the exact
source commit and compare the executable hash with the release artifact. Repeat
on a separately operated host before claiming independent reproducibility. Review
and sign the verified release metadata if you wish to provide evidence for others.
Smartcard use still requires the host service and hardware described above.

To reproduce a signed release, first make its full `GIT_REF` commit available in
the local repository, review that commit and the release metadata, then run on a
Linux/x86_64 host with Docker Buildx:

```sh
make reproduce-cli RELEASE_DIR=/path/to/reviewed-release
```

This verifies the bundle's signatures and present assets, builds an archive of
the recorded local commit with the pinned Containerfile, and compares the
rebuilt manifest with the signed manifest. It does not fetch the commit, install
the result, or publish anything. Verify signer identities separately as above.

### Preparing a release

From a clean, reviewed checkout on Linux/x86_64 with Docker Buildx:

```sh
make check-release
make release-cli
make sign-cli
make verify-cli
```

The release command builds the committed `HEAD` and writes a new bundle to
`out/release/`, or to the explicitly supplied `RELEASE_DIR`. It refuses an
existing destination and requires `SOURCE_DATE_EPOCH=1`. The bundle contains
the binary, source archive, release metadata, lockfile, Containerfile, and a
SHA-256 manifest. Signing uses GPG with Git's `user.signingkey` and creates a
detached manifest signature named for the primary key fingerprint. Use the same
`RELEASE_DIR` for each command when overriding the default. These commands do
not commit, tag, or upload a release. Obtain independent reproduction and
signature review before treating any bundle as trusted.

### Historical signer references

These historical references are not a current signer allowlist. Verify the
fingerprints of the actual release signers independently before trusting them.

| Name           | PGP Fingerprint |
| -------------- | --------------- |
| Anton Livaja   | [F4BF 5C81 EC78 A5DD 341C 91EE DC4B 7D1F 52E0 BA4D](https://keyoxide.org/F4BF5C81EC78A5DD341C91EEDC4B7D1F52E0BA4D) |
| Ryan Heywood   | [8882 3A75 ECAA 786B 0FF3 8B14 8E40 1478 A3FB EF72](https://keyoxide.org/88823A75ECAA786B0FF38B148E401478A3FBEF72) |

## Legacy PGP bundles

Use `caution secret import-legacy --bundle PATH` for the one-time holder-assisted
import. Encryption and share release then require `--allow-legacy` on each use.
See [import, packaging and rebuild steps](docs/legacy-v0.md).
