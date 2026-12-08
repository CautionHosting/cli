# Caution CLI

Command-line interface for [Caution](https://caution.co) to deploy and verify reproducible secure enclaves.

This repository contains the standalone CLI and its bounded local support crates,
with no platform checkout required. The public source is hosted at
[public/cli](https://git.caution.co/public/cli). Check that the desired version
has been published there before relying on it. The original public CLI history,
[LICENSE](LICENSE), [LICENSES](LICENSES), and source attribution are retained.

Standalone builder source archives require CLI **0.2.5 or newer**. If you use
0.2.4 or older from a platform checkout, upgrade from `public/cli` before
verifying those archives. Older platform checkouts are not an upgrade source.

## Installation

We offer multiple ways to install the CLI.

Please choose the installation method that's appropriate for your threat model and use-case.

### Prerequisites

Every installation path requires:

- `make`
- `bash`
- `python3`

The default installer uses the host toolchain. Install a Rust toolchain supporting
edition 2024 and the native development dependencies before building. On Linux these
include clang/libclang, pkg-config, nettle, GMP, OpenSSL, libudev and PC/SC.
The exact package names depend on your distribution. On macOS use the equivalent
Homebrew or MacPorts development libraries.

The explicit StageX build is for Linux/x86_64 and requires Docker with Buildx.

### Build Compatibility

The `make install-cli` and `make install-cli-host` targets use the host
toolchain. This build supports all CLI workflows, including Locksmith shard
submission through the host PC/SC stack. It is not built through the StageX
reproducible pipeline, so bit-for-bit reproducibility is not guaranteed or
verified.

The `make build-cli` and `make install-cli-stagex` targets use the explicit
StageX-based build pipeline on Linux/x86_64:

```sh
make install-cli-stagex
```

This build is statically linked with musl. The Locksmith shard-sending flow,
`caution secret send-shard`, can fail when the PC/SC stack tries to load
`libpcsclite_real.so.1`, with an error like `Dynamic loading not supported`.

### Blind Trust

> :warning: Before you copy/paste, note that these are *low* security options

If you are on an untrusted machine and are only evaluating our tools, we offer
easy low security install paths common in the industry.

Note that any time you run an unverified binary off the internet you are
giving a third party full permission to execute any code they want on your
system. CDN accounts, git forges, and package repository accounts get
compromised all the time.`curl ... | sh` style installers are a widely spread
anti-pattern when it comes to good security practices.

#### From Source

Clone the public source explicitly. You can build and inspect it before choosing
to install with the local host toolchain:

```sh
git clone https://git.caution.co/public/cli.git caution-cli
cd caution-cli
make build
# Review the source and out/caution-linux-x86_64 before installing.
./utils/install.sh
```

This path links against the host PC/SC stack. To build and install in one step,
use `make install-cli` or the explicit alias `make install-cli-host`. Both
rebuild before installation, so use `./utils/install.sh` as shown above when
installing the specific binary you have just reviewed.

`make build` writes `out/caution-linux-x86_64`, the historical path consumed by
`utils/install.sh`. The output name is retained for installer compatibility even
for a host build. `make install` rebuilds and installs it as `~/.local/bin/caution`. When run
directly, `utils/install.sh` finds `out/` relative to its own checkout, not your
current directory. It only installs an already-built local executable and never
clones, downloads, or builds one automatically.

### Development

```sh
make build                   # Host release build
make test                    # CLI and both local support crates
make lint                    # Clippy, all targets, warnings denied
make build-stagex            # Explicit pinned Linux/x86_64 musl build
```

The root package intentionally has no `[workspace]` table or inherited dependencies,
so it can also be a package member of the platform workspace. The local crates live
under `crates/`. `.cargo/config.toml` declares the public `distrust` registry used by
the existing keyfork dependencies. Outside a parent workspace, each support crate's
standalone test/lint commands need its own generated lockfile. Generate and review
those lockfiles when updating dependencies, then keep them with the root lockfile.
Use `CARGO_NET_OFFLINE=true` when running against a prepopulated dependency cache.

Build identity is `version+<12-character-cli-commit>`. Host builds derive the commit from
this checkout. Container builds must pass `--build-arg CAUTION_CLI_GIT_SHA=<full-commit>`.
The Makefile does this automatically, rather than identifying the CLI as a platform build.

### Updates

Once a day the CLI asks the selected platform which version is current, and
tells you when you're behind. Update hints identify the standalone public source
and give explicit clone/build commands, not a `git pull` in an unspecified
checkout:

```
git clone https://git.caution.co/public/cli.git caution-cli
make -C caution-cli build
# Review the source and built binary, then explicitly install that binary:
./caution-cli/utils/install.sh
```

When a successful live platform response advertises a minimum newer than the
running CLI, platform-dependent commands refuse to run until you update. Local
commands and `verify` only warn, preserving historical offline verification. A cached minimum alone never
blocks: it must be confirmed live, and network, HTTP, or decoding failures fail
open. Set `CAUTION_NO_UPDATE_CHECK=1` to turn the check off, including the
minimum-version block. This is a best-effort compatibility notice, not a security
gate. Nothing is cloned, built, or installed automatically by the CLI.

An existing standalone checkout may be updated after reviewing its public/cli
remote and source. An old platform checkout is not the source for standalone
0.2.5.

Run the installer's isolated regression checks with
`python3 -m unittest discover -s tests -p test_install.py`. They use temporary
checkout and home fixtures, never a real install location.

### CI SSH App Access

`caution apps get` and `caution apps destroy` normally require a logged-in
session. CI jobs can use SSH-signed API access for those two commands after the
public key has been registered with `caution ssh-keys add`.

```sh
export CAUTION_SSH_SIGNING_KEY=/path/to/id_ed25519
caution apps get <app-id> --this-is-a-ci-machine
caution apps destroy <app-id> --force --this-is-a-ci-machine
```

For apps on the deployments lifecycle, `apps get` and `apps destroy` also take
`-d <deployment-id>` to read or destroy one deployment (the live deployment is
never destroyed). In CI the gateway authorizes the SSH key against the app in
the request path, so pass the app ID (or run from a linked checkout) with `-d`:

```sh
caution apps get <app-id> -d <deployment-id> --this-is-a-ci-machine
caution apps destroy <app-id> -d <deployment-id> --force --this-is-a-ci-machine
```

Without `--this-is-a-ci-machine`, `-d` needs only the deployment ID: the app is
derived from it, whatever app the checkout is linked to, and an explicit app ID
must match. `caution verify -d <deployment-id>` stores that deployment's trust
in `.caution/deployments/<deployment-id>/trusted_hashes.json`. When several
deployments run, bare `caution verify` requires `-d`. `caution apps
switch -d <deployment-id>` makes a deployment live and always needs a passkey,
so it has no CI form.

`--this-is-a-ci-machine` is intentionally explicit. Local development should use
the normal login flow. If `CAUTION_SSH_SIGNING_KEY` is unset, the CLI checks
`GIT_SSH_COMMAND`, `git config core.sshCommand`, and then default `~/.ssh/id_*`
keys when a `caution` git remote exists.

### BYOC Initialization and Redeployment

`caution init --byoc` now uses a registered **shared BYOC environment** in your
primary organization. The server provisions the app's IAM identities and a new
app network at initialization, then compute on deployment. Non-owner members
need explicit RBAC grants for the relevant BYOC routes, not just membership.
Authorized users do not need AWS credentials or Docker when an active environment
is registered. Environment bootstrap, registration and retirement require an owner.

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
blocker, not proof that cleanup is complete. CLI 0.2.1 additionally supports an
explicit `network_owned: false` handoff/receipt from the compatible platform:
the customer VPC, subnets and network infrastructure are retained and displayed
separately from destructive targets. Missing ownership metadata keeps the prior
tag checks. This preservation flag is compared across preview, retirement and
execution, and the retained-network snapshot is bound to the approved plan hash.
Use the matching setup image.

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
region. It never uploads the owner's bootstrap AWS credentials. This does not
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

`caution secret init` creates a hosted v1 quorum; `new` remains an alias.
Use `--keymaker-url` for direct PGP-only creation. WebAuthn and mixed quorums
use Platform mediation. Caution-backed holders need 1–64 registered credentials
and at least one passkey verified with PIN/biometrics. Existing passkeys can be
verified under Dashboard → Authentication → Verify for quorum approval. See [selection, trust policies and dependency limits](docs/org-user-quorums.md).

If direct generation succeeds but its Platform upload fails, keep the saved
bundle and retry its upload with:

```sh
caution secret upload --bundle .caution/quorum-bundle.json
# For a bundle outside the current app checkout, supply its trusted policy:
caution --qr secret upload --bundle /path/to/quorum-bundle.json \
  --keymaker-pcr-policy /path/to/verified-keymaker-policy.json
```

Upload verifies the existing V1 proof before authentication and signs the existing
artifact; it never contacts Keymaker or rewrites local files. It first checks the
selected Platform for the same bundle ID and complete data, returning success
without another upload if already present. Conflicting data is rejected. This
check reconciles a previous uncertain upload; it does not prevent simultaneous
uploads from racing. ImportedV0 continues to use `import-legacy --upload`.

### Encrypt Env Secrets

After generating a quorum bundle with Keymaker, encrypt local `.env` values into
the layout consumed by Caution deployments:

```sh
caution secret init keyring.asc --threshold 2 --max 4 \
  --keymaker-pcr-policy keymaker-policy.json
caution secrets encrypt
```

By default, `caution secrets encrypt` reads `.env`, extracts the recipient
public key from `.caution/quorum-bundle.json`, and writes one armored OpenPGP
message per non-empty env value to `.caution/secrets/<KEY>.asc`.

Encrypt only selected keys:

```sh
caution secrets encrypt PRIVATE_KEY WEB3_RPC_ENDPOINT
```

Override paths when needed:

```sh
caution secrets encrypt \
  --env-file ./prod.env \
  --bundle ./.caution/quorum-bundle.json \
  --secrets-dir ./.caution/secrets
```

### Releasing shares to a deployment

For an app on the deployments lifecycle, release to the exact deployment:

```sh
caution verify -d <deployment>
caution secret send-shard -d <deployment>
```

`send-shard -d` resolves the deployment's endpoint from the API on every run,
checks its attestation against `.caution/deployments/<deployment>/trusted_hashes.json`
(written by `verify -d`) and uses the quorum bundle recorded for its commit. An
explicit `--bundle` must match that bundle; if none was recorded, `--bundle` is
required. With several running deployments, bare `verify` and `send-shard` refuse
and require `-d`. See [app deployments](docs/app-deployments.md).

## Release verification and reproduction

Look for release bundles under **Releases** in the `public/cli` Forgejo repository.
Each published version's attachments contain artifacts, `manifest.txt`,
`release.env` and per-signer signatures. A source tag or checkout alone is not a
published binary release. If a version has no bundle attachments, use the source
build instructions above. The helpers below operate locally and do not upload
bundles.

### Moderate Trust

Review the identities of the release signers independently before trusting their
keys. Verify the signatures and artifact checksums in the release metadata. A
signature authenticates a signer, not the correctness of the source or build.
Independent signatures by people who have reproduced the binary reduce reliance
on any one builder. Check the actual signatures rather than assuming a release
has a particular number of them. See [Reproducible Builds](https://reproducible-builds.org/)
for the underlying practices.

For a reviewed release bundle, put the metadata, signatures, and available
artifacts in a directory and run:

```sh
make verify-cli RELEASE_DIR=/path/to/reviewed-release
```

The command checks all present assets against `manifest.txt` and verifies every
matching signature with GPG. It requires at least one signature, but does not
establish signer identity or enforce a signer threshold. Review GPG's reported
signers against independently verified fingerprints. Missing assets are not
checked. In particular, if the executable is absent, verification covers the
signed metadata only, not the binary.

### Zero Trust

For high-risk use, review the source and build inputs yourself, including the
[Containerfile](Containerfile) and Makefile. Independently rebuild the exact
source commit and compare the executable hash with the release artifact. Repeat
on a separately operated host before claiming independent reproducibility. Review
and sign the verified release metadata if you wish to provide evidence for others.
The static PC/SC limitation described above still applies.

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
```

The release command builds the committed `HEAD` and writes a new bundle to
`out/release/`, or to the explicitly supplied `RELEASE_DIR`. It refuses an
existing destination and requires `SOURCE_DATE_EPOCH=1`. The bundle contains
the binary, source archive, release metadata, lockfile, Containerfile, and a
SHA256 manifest. Signing uses Git's `user.signingkey` and creates a detached
manifest signature named for the primary key fingerprint. Use the same
`RELEASE_DIR` for each command when overriding the default. These commands do
not commit, tag, or upload a release. Obtain independent reproduction and
signature review before treating any bundle as trusted.

### Historical signer references

The following identity references are retained from the original public CLI README.
Verify current ownership independently before trusting a release signature.

| Name           | PGP Fingerprint |
| -------------- | --------------- |
| Lance Vick     | [6B61 ECD7 6088 748C 7059 0D55 E90A 4013 36C8 AAA9](https://keyoxide.org/6B61ECD76088748C70590D55E90A401336C8AAA9) |
| Anton Livaja   | [F4BF 5C81 EC78 A5DD 341C 91EE DC4B 7D1F 52E0 BA4D](https://keyoxide.org/F4BF5C81EC78A5DD341C91EEDC4B7D1F52E0BA4D) |
| Ryan Heywood   | [8882 3A75 ECAA 786B 0FF3 8B14 8E40 1478 A3FB EF72](https://keyoxide.org/88823A75ECAA786B0FF38B148E401478A3FBEF72) |
| Daniel Grove   | [C92F E5A3 FBD5 8DD3 EC5A A26B B101 16B8 193F 2DBD](https://keyoxide.org/C92FE5A3FBD58DD3EC5AA26BB10116B8193F2DBD) |

## Legacy PGP bundles

Use `caution secret import-legacy --bundle PATH` for the one-time holder-assisted
import. Encryption and share release then require `--allow-legacy` on each use.
See [import, packaging and rebuild steps](docs/legacy-v0.md).
