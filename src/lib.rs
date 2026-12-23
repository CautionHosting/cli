// SPDX-FileCopyrightText: 2025 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

// The `CtxError` derive generates a `{Error}Ctx` mirror type per error enum;
// the generated struct initializations trip `redundant_field_names`, and the
// lint cannot be placed on the generated items themselves.
#![allow(
    clippy::redundant_field_names,
    reason = "generated {Error}Ctx mirrors trip redundant_field_names"
)]

use base64::{Engine as _, engine::general_purpose};
use clap::{Parser, Subcommand};
use dterror::{BoxError, CtxError, FromContext, Location, ResultExt};
use enclave_builder::{
    has_explicit_build_command, resolve_build_command_in_dir, validate_explicit_containerfile_path,
};
use sequoia_openpgp as openpgp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use openpgp::policy::StandardPolicy as OpenPgpPolicy;
use openpgp::{cert::CertParser, parse::Parse, serialize::Serialize as _};

pub mod output;
pub mod prompt;

mod app_name;
mod apps;
mod attestation;
mod auth;
mod byoc;
mod cache;
mod credentials;
mod env_notice;
mod pgp_keys;
mod quorum_init;
mod quorum_inspect;
mod quorum_legacy;
mod quorum_trust;
mod quorum_upload;
mod secrets;
mod service_trust;
mod share_release;
mod ssh_keys;
mod update_check;
mod verify;

const SSH_SIGNING_NAMESPACE: &str = "caution-api";
const PGP_PUBLIC_KEY_MAX_BYTES: usize = 64 * 1024;
const PGP_KEY_NAME_MAX_CHARS: usize = 255;
const PGP_PUBLIC_KEY_ARMOR_BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const PGP_PUBLIC_KEY_ARMOR_END: &str = "-----END PGP PUBLIC KEY BLOCK-----";
const PGP_PRIVATE_KEY_ARMOR_BEGIN: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----";

#[derive(Debug, FromContext)]
enum SshSignedRequestErrorKind {
    PublicKeyForIdentity,
    FingerprintPublicKey,
    SystemClockBeforeUnixEpoch,
    SignPayload,
    SendRequest,
}

#[derive(Debug, thiserror::Error, CtxError)]
#[error(
    "Unable to send SSH-signed request {method} {path} with identity {identity:?}: {kind:?} [{location}]"
)]
struct SshSignedRequestError {
    #[context(from = SshSignedRequestErrorKindCtx)]
    kind: SshSignedRequestErrorKind,
    method: reqwest::Method,
    #[context(borrow = str)]
    path: String,
    #[context(borrow = Path)]
    identity: PathBuf,
    #[location]
    location: Location,
    #[source]
    source: BoxError,
}

#[derive(Debug, FromContext)]
enum FetchAppViaSshHttpsErrorKind {
    SendSignedRequest,
    DecodeResponse,
    #[allow(dead_code, reason = "used in Display of error")]
    ApiStatus {
        status: reqwest::StatusCode,
        #[context(borrow = str)]
        message: String,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
#[error("Unable to fetch app {id} via SSH-signed HTTPS at {path}: {kind:?} [{location}]")]
struct FetchAppViaSshHttpsError {
    #[context(from = FetchAppViaSshHttpsErrorKindCtx<'a>)]
    kind: FetchAppViaSshHttpsErrorKind,
    #[context(borrow = str)]
    id: String,
    #[context(borrow = str)]
    path: String,
    #[location]
    location: Location,
    #[source]
    source: Option<BoxError>,
}

#[derive(Debug, FromContext)]
enum DestroyAppViaSshHttpsErrorKind {
    SendSignedRequest,
    #[allow(dead_code, reason = "used in Display of error")]
    ApiStatus {
        status: reqwest::StatusCode,
        #[context(borrow = str)]
        message: String,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
#[error(
    "Unable to destroy app {id} via SSH-signed HTTPS at {path} with force_delete={force_delete}: {kind:?} [{location}]"
)]
struct DestroyAppViaSshHttpsError {
    #[context(from = DestroyAppViaSshHttpsErrorKindCtx<'a>)]
    kind: DestroyAppViaSshHttpsErrorKind,
    #[context(borrow = str)]
    id: String,
    #[context(borrow = str)]
    path: String,
    force_delete: bool,
    #[location]
    location: Location,
    #[source]
    source: Option<BoxError>,
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum PreparePgpPublicKeyForUploadError {
    #[error("PGP public key is empty [{location}]")]
    Empty {
        #[location]
        location: Location,
    },

    #[error("PGP public key is too large (maximum {max_bytes} bytes) [{location}]")]
    TooLarge {
        max_bytes: usize,
        #[location]
        location: Location,
    },

    #[error(
        "PGP input contains private key material; export and submit only the public certificate [{location}]"
    )]
    PrivateMaterial {
        #[location]
        location: Location,
    },

    #[error("PGP public key must be an ASCII-armored public certificate [{location}]")]
    NotArmored {
        #[location]
        location: Location,
    },

    #[error("failed to parse PGP public key [{location}]")]
    Parse {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("PGP input must contain exactly one public certificate (got {count}) [{location}]")]
    CertCount {
        count: usize,
        #[location]
        location: Location,
    },

    #[error("PGP input did not contain a public certificate [{location}]")]
    MissingCert {
        #[location]
        location: Location,
    },

    #[error("PGP public certificate is not valid under the standard OpenPGP policy [{location}]")]
    InvalidPolicy {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to normalize PGP public certificate [{location}]")]
    Normalize {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("normalized PGP public certificate is not valid UTF-8 [{location}]")]
    NotUtf8 {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

/// Validate `--vpc-id` early so a typo fails before the image pull and
/// container run instead of inside the provisioner.
fn parse_vpc_id(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if !trimmed.starts_with("vpc-") {
        return Err(format!(
            "invalid VPC ID `{value}`: AWS VPC IDs start with `vpc-`"
        ));
    }
    Ok(trimmed.to_string())
}

/// Validate `--subnet-id` entries the same way as `--vpc-id`.
fn parse_subnet_id(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if !trimmed.starts_with("subnet-") {
        return Err(format!(
            "invalid subnet ID `{value}`: AWS subnet IDs start with `subnet-`"
        ));
    }
    Ok(trimmed.to_string())
}

fn prepare_pgp_public_key_for_upload(
    public_key: &str,
) -> Result<(String, String), PreparePgpPublicKeyForUploadError> {
    use PreparePgpPublicKeyForUploadErrorCtx as Ctx;

    let public_key = public_key.trim();
    if public_key.is_empty() {
        return Err(PreparePgpPublicKeyForUploadError::Empty {
            location: std::panic::Location::caller(),
        });
    }
    if public_key.len() > PGP_PUBLIC_KEY_MAX_BYTES {
        return Err(PreparePgpPublicKeyForUploadError::TooLarge {
            max_bytes: PGP_PUBLIC_KEY_MAX_BYTES,
            location: std::panic::Location::caller(),
        });
    }
    if public_key.starts_with(PGP_PRIVATE_KEY_ARMOR_BEGIN) {
        return Err(PreparePgpPublicKeyForUploadError::PrivateMaterial {
            location: std::panic::Location::caller(),
        });
    }
    if !(public_key.starts_with(PGP_PUBLIC_KEY_ARMOR_BEGIN)
        && public_key.ends_with(PGP_PUBLIC_KEY_ARMOR_END))
    {
        return Err(PreparePgpPublicKeyForUploadError::NotArmored {
            location: std::panic::Location::caller(),
        });
    }

    let cert_parser = CertParser::from_bytes(public_key.as_bytes()).with_context(Ctx::parse())?;
    let certs = cert_parser
        .collect::<openpgp::Result<Vec<_>>>()
        .with_context(Ctx::parse())?;
    if certs.len() != 1 {
        return Err(PreparePgpPublicKeyForUploadError::CertCount {
            count: certs.len(),
            location: std::panic::Location::caller(),
        });
    }

    let cert =
        certs
            .into_iter()
            .next()
            .ok_or_else(|| PreparePgpPublicKeyForUploadError::MissingCert {
                location: std::panic::Location::caller(),
            })?;
    if cert.is_tsk() {
        return Err(PreparePgpPublicKeyForUploadError::PrivateMaterial {
            location: std::panic::Location::caller(),
        });
    }
    cert.with_policy(&OpenPgpPolicy::new(), None)
        .with_context(Ctx::invalid_policy())?;

    let fingerprint = cert.fingerprint().to_string();
    let mut serialized = Vec::new();
    cert.armored()
        .serialize(&mut serialized)
        .with_context(Ctx::normalize())?;
    let mut armored = String::from_utf8(serialized).with_context(Ctx::not_utf8())?;
    if !armored.ends_with('\n') {
        armored.push('\n');
    }
    if armored.len() > PGP_PUBLIC_KEY_MAX_BYTES {
        return Err(PreparePgpPublicKeyForUploadError::TooLarge {
            max_bytes: PGP_PUBLIC_KEY_MAX_BYTES,
            location: std::panic::Location::caller(),
        });
    }

    Ok((armored, fingerprint))
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum CheckDependenciesError {}

fn check_dependencies(verbose: bool) -> Result<(), CheckDependenciesError> {
    output::verbose(verbose, "Checking dependencies...");

    let usb_dev_path = std::path::Path::new("/dev/bus/usb");
    if !usb_dev_path.exists() {
        output::verbose(
            verbose,
            "Warning: /dev/bus/usb not found - USB access may not work",
        );
    } else {
        output::verbose(verbose, "USB device access available");
    }

    output::verbose(verbose, "FIDO2 authenticator library loaded");

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum CheckGatewayConnectivityError {
    #[error("failed to build HTTP client [{location}]")]
    BuildClient {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

async fn check_gateway_connectivity(
    url: &str,
    verbose: bool,
) -> Result<(), CheckGatewayConnectivityError> {
    use CheckGatewayConnectivityErrorCtx as Ctx;

    output::verbose(verbose, format!("Testing connectivity to gateway: {}", url));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .with_context(Ctx::build_client())?;

    // Just verify we can reach the gateway base URL
    output::verbose(verbose, format!("HEAD {}", url));

    match client.head(url).send().await {
        Ok(resp) => {
            output::verbose(
                verbose,
                format!("Gateway reachable (status: {})", resp.status()),
            );
            Ok(())
        }
        Err(e) => {
            output::verbose(verbose, format!("HEAD request failed (this is ok): {}", e));
            output::verbose(
                verbose,
                "Skipping connectivity check, will test during auth",
            );
            Ok(())
        }
    }
}

#[derive(Parser)]
#[command(name = "caution")]
#[command(version = env_notice::BUILD_ID)]
#[command(about = "Caution.co CLI for deploying and verifying reproducible enclaves")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(
        short,
        long,
        default_value = "https://dashboard.caution.co",
        env = "CAUTION_BACKEND_URL",
        help = "Caution API server URL",
        global = true
    )]
    url: String,

    #[arg(short, long, global = true, help = "Enable verbose output")]
    verbose: bool,

    #[arg(
        long,
        global = true,
        help = "Use QR code for cross-device FIDO2 signing (no local security key needed)"
    )]
    qr: bool,

    #[arg(
        long,
        global = true,
        env = "CAUTION_WORKDIR",
        help = "Working directory for cache (default: ~/.cache/caution)"
    )]
    workdir: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    #[command(about = "Register a new account")]
    Register {
        #[arg(long, help = "Invite code to register with")]
        invite_code: String,
        #[arg(
            long,
            help = "Username to register with (prompted interactively if omitted)"
        )]
        username: Option<String>,
    },
    #[command(about = "Login to your Caution account")]
    Login {
        #[arg(
            long,
            help = "Use QR code for cross-device authentication (--username required; no local security key needed)"
        )]
        qr: bool,
        #[arg(
            long,
            required_if_eq("qr", "true"),
            help = "Username to log in with (required when using --qr; prompted interactively otherwise)"
        )]
        username: Option<String>,
    },
    #[command(about = "Logout and clear local session")]
    Logout,
    #[command(
        about = "Show build and run environment findings",
        visible_alias = "env"
    )]
    Environment,
    #[command(about = "Show account information")]
    Account {
        #[command(subcommand)]
        command: AccountCommands,
    },
    #[command(about = "Initialize a new deployment in the current directory")]
    Init {
        #[arg(
            long = "byoc",
            alias = "bring-your-own-compute",
            help = "Set up a bring-your-own-compute (BYOC) deployment"
        )]
        bring_your_own_cloud: bool,
        #[arg(
            long,
            requires = "bring_your_own_cloud",
            help = "Cloud platform (default: aws)",
            default_value = "aws"
        )]
        platform: String,
        #[arg(long, help = "App name (default: current directory name)")]
        name: Option<String>,
        #[arg(
            long,
            requires = "bring_your_own_cloud",
            help = "AWS region, must match a registered environment (bootstrap default: us-west-2)"
        )]
        region: Option<String>,
        #[arg(
            long,
            requires = "bring_your_own_cloud",
            help = "Legacy provisioner option, unsupported for shared BYOC v2"
        )]
        local: bool,
        #[arg(
            long,
            requires = "bring_your_own_cloud",
            conflicts_with = "config",
            value_parser = parse_vpc_id,
            help = "Legacy VPC selection, unsupported in v2. Import a schema-v1 handoff with --config"
        )]
        vpc_id: Option<String>,
        #[arg(
            long,
            requires = "vpc_id",
            conflicts_with = "config",
            value_delimiter = ',',
            value_parser = parse_subnet_id,
            help = "Legacy subnet selection, unsupported in v2. Import a schema-v1 handoff with --config"
        )]
        subnet_ids: Option<Vec<String>>,
        #[arg(
            long,
            requires = "bring_your_own_cloud",
            conflicts_with_all = ["local", "vpc_id", "subnet_ids"],
            help = "Share the VPC and subnets of an existing app in your organization"
        )]
        share_with: Option<uuid::Uuid>,
        #[arg(
            long,
            requires = "bring_your_own_cloud",
            conflicts_with_all = ["local", "vpc_id", "subnet_ids"],
            help = "Select a registered shared BYOC environment (also selects v2 encrypted import)"
        )]
        byoc_environment: Option<uuid::Uuid>,
        #[arg(
            long,
            requires = "bring_your_own_cloud",
            help = "Path to a legacy app or schema-v2 environment credentials handoff"
        )]
        config: Option<PathBuf>,
        #[arg(
            long,
            requires = "bring_your_own_cloud",
            conflicts_with = "config",
            help = "Skip the BYOC provisioning confirmation"
        )]
        yes: bool,
    },
    #[command(
        about = "Destroy app-owned resources, retaining the app identity and BYOC environment"
    )]
    Destroy {
        #[arg(help = "Exact app ID", value_name = "APP_ID")]
        id: String,
        #[arg(short, long, help = "Skip confirmation prompt")]
        force: bool,
        #[arg(
            long,
            help = "After managed DNS withdrawal, delete from the database even if cloud cleanup fails"
        )]
        force_delete: bool,
        #[arg(
            long,
            help = "CI-only: allow SSH-signed API access without a logged-in session"
        )]
        this_is_a_ci_machine: bool,
    },
    #[command(about = "Preview or explicitly confirm full legacy BYOC environment cleanup")]
    Teardown {
        #[command(flatten)]
        options: byoc::teardown::Options,
    },
    #[command(
        about = "Revoke a shared environment's platform access without deleting cloud resources"
    )]
    RetireEnvironment {
        #[arg(
            long,
            help = "Exact registered v2 environment UUID, not a legacy credential UUID"
        )]
        environment: uuid::Uuid,
    },
    #[command(
        about = "Verify an application from local source, or discover and verify a hosted service."
    )]
    Verify {
        /// Review saved trust or independently verify a hosted service on the selected Platform.
        #[arg(long, value_enum, conflicts_with_all = ["attestation_url", "deployment", "from_local", "from_tarball", "app_source_url", "pcrs", "save_pcrs", "inspect_attestation"])]
        service: Option<service_trust::Service>,
        /// Print only the saved Platform service policy as JSON, without contacting the service.
        #[arg(long, requires = "service", conflicts_with_all = ["print_path", "no_cache"])]
        print_policy: bool,
        /// Print the absolute path of the saved Platform service trust file offline.
        #[arg(long, requires = "service", conflicts_with = "no_cache")]
        print_path: bool,
        #[arg(
            long,
            help = "Attestation endpoint URL (default: inferred from .caution/deployment)"
        )]
        attestation_url: Option<String>,
        #[arg(
            short = 'd',
            long = "deployment",
            conflicts_with = "attestation_url",
            help = "Verify one deployment (ID, or a unique prefix of at least 8 characters); stores its trust separately"
        )]
        deployment: Option<String>,
        #[arg(
            long,
            group = "verify_source",
            help = "Deprecated: local source is now the default"
        )]
        from_local: bool,
        #[arg(
            long,
            group = "verify_source",
            help = "Build from a local source tarball laid out like git archive"
        )]
        from_tarball: Option<PathBuf>,
        #[arg(
            long,
            group = "verify_source",
            help = "Git URL to fetch application source"
        )]
        app_source_url: Option<String>,
        #[arg(
            long,
            group = "verify_source",
            help = "Compare against PCRs from file without TLS certificate binding"
        )]
        pcrs: Option<String>,
        #[arg(long, help = "Force rebuild, ignore cache")]
        no_cache: bool,
        #[arg(
            long,
            help = "Deprecated: verified trust state is now saved automatically"
        )]
        save_pcrs: bool,
        #[arg(
            long,
            conflicts_with_all = [
                "from_local",
                "from_tarball",
                "app_source_url",
                "pcrs",
                "no_cache",
                "save_pcrs"
            ],
            help = "Print the unverified parsed remote attestation and exit"
        )]
        inspect_attestation: bool,
    },
    #[command(about = "Manage deployed applications")]
    Apps {
        #[command(subcommand)]
        command: AppCommands,
    },
    #[command(about = "Manage SSH keys for git access")]
    SshKeys {
        #[command(subcommand)]
        command: SshKeyCommands,
    },
    #[command(about = "Manage OpenPGP public keys for your account")]
    PgpKeys {
        #[command(subcommand)]
        command: PgpKeyCommands,
    },
    #[command(about = "Manage local cache")]
    Cache {
        #[command(subcommand)]
        command: CacheCommands,
    },
    #[command(about = "Manage cloud provider credentials for BYOC deployments")]
    Credentials {
        #[command(subcommand)]
        command: CredentialCommands,
    },
    #[command(about = "Manage fully managed capacity requests")]
    Capacity {
        #[command(subcommand)]
        command: CapacityCommands,
    },
    #[command(
        about = "Manage cryptographic secrets",
        alias = "secrets",
        visible_alias = "quorum"
    )]
    Secret {
        #[command(subcommand)]
        command: SecretCommands,
    },
}

#[derive(Subcommand, Debug)]
enum AccountCommands {
    #[command(about = "Print the current account ID")]
    Id,
}

#[derive(Subcommand, Debug)]
enum AppCommands {
    #[command(about = "Create a new Caution-managed application")]
    Create {
        #[arg(long, help = "App name (default: current directory name)")]
        name: Option<String>,
    },
    #[command(about = "Sync an existing app's local .caution link and caution Git remote")]
    Sync {
        #[arg(long, help = "App ID to link to this checkout", value_name = "APP_ID")]
        app_id: uuid::Uuid,
    },
    #[command(about = "List active applications (-a includes inactive ones)")]
    List {
        #[arg(
            short = 'a',
            long = "all",
            help = "Include inactive apps (terminal history only)"
        )]
        all: bool,
    },
    #[command(about = "Get details of an application")]
    Get {
        #[arg(help = "App ID (default: from .caution/deployment)")]
        id: Option<String>,
        #[arg(
            short = 'd',
            long = "deployment",
            help = "Show one deployment (ID, or a unique prefix of at least 8 characters)"
        )]
        deployment: Option<String>,
        #[arg(
            long,
            help = "CI-only: allow SSH-signed API access without a logged-in session"
        )]
        this_is_a_ci_machine: bool,
    },
    #[command(about = "Compatibility form of caution destroy; -d destroys one non-live deployment")]
    Destroy {
        #[arg(help = "App ID (default: from .caution/deployment)")]
        id: Option<String>,
        #[arg(
            short = 'd',
            long = "deployment",
            conflicts_with = "force_delete",
            help = "Destroy one non-live deployment (ID, or a unique prefix of at least 8 characters) instead of the app"
        )]
        deployment: Option<String>,
        #[arg(short, long, help = "Skip confirmation prompt")]
        force: bool,
        #[arg(
            long,
            help = "After managed DNS withdrawal, delete from the database even if cloud cleanup fails"
        )]
        force_delete: bool,
        #[arg(
            long,
            help = "CI-only: allow SSH-signed API access without a logged-in session"
        )]
        this_is_a_ci_machine: bool,
    },
    #[command(about = "Make a deployment live by moving the app's stable IP (passkey required)")]
    Switch {
        #[arg(help = "App ID (default: from .caution/deployment)")]
        id: Option<String>,
        #[arg(
            short = 'd',
            long = "deployment",
            help = "Deployment to make live (ID, or a unique prefix of at least 8 characters)"
        )]
        deployment: String,
        #[arg(short, long, help = "Skip the confirmation prompt")]
        force: bool,
    },
    #[command(about = "Build enclave image locally for inspection")]
    Build {
        #[arg(long, help = "Force rebuild, ignore cache")]
        no_cache: bool,
        #[arg(
            long,
            help = "Parse and validate caution.hcl, then exit without building"
        )]
        lint: bool,
    },
    #[command(about = "Rename an application")]
    Rename {
        #[arg(help = "New name for the app")]
        name: String,
        #[arg(help = "App ID (default: from .caution/deployment)")]
        id: Option<String>,
    },
    #[command(about = "Download the latest completed EIF for an app")]
    DownloadEif(apps::download_eif::DownloadEif),

    #[command(name = "migrate-procfile", about = "Convert a Procfile to caution.hcl")]
    MigrateProcfile(apps::migrate_procfile::MigrateProcfileArgs),
}

#[derive(Subcommand, Debug)]
enum SshKeyCommands {
    #[command(about = "Add an SSH public key")]
    Add {
        #[arg(conflicts_with_all = ["from_agent", "key"], help = "Path to public key file")]
        key_file: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["key_file", "key"], help = "Add keys from ssh-agent")]
        from_agent: bool,
        #[arg(long, conflicts_with_all = ["key_file", "from_agent"], help = "Public key string")]
        key: Option<String>,
        #[arg(long, help = "Name for the key")]
        name: Option<String>,
    },
    #[command(about = "List all SSH keys")]
    List,
    #[command(about = "Remove an SSH key")]
    Remove {
        #[arg(help = "Key fingerprint")]
        fingerprint: String,
    },
}

#[derive(Subcommand, Debug)]
enum PgpKeyCommands {
    #[command(about = "Add an armored OpenPGP public key")]
    Add {
        #[arg(help = "Path to an armored OpenPGP public key file")]
        key_file: PathBuf,
        #[arg(long, help = "Name for the key")]
        name: Option<String>,
    },
    #[command(about = "List all OpenPGP public keys")]
    List,
    #[command(about = "Remove an OpenPGP public key")]
    Remove {
        #[arg(help = "Full key fingerprint")]
        fingerprint: String,
    },
}

#[derive(Subcommand, Debug)]
enum CacheCommands {
    #[command(about = "Show cache directory path")]
    Path,
    #[command(about = "Show total cache size")]
    Size,
    #[command(about = "List cached items")]
    List,
    #[command(about = "Clear the cache")]
    Destroy {
        #[arg(short, long, help = "Skip confirmation prompt")]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
enum CredentialCommands {
    #[command(about = "Add cloud provider credentials")]
    Add {
        #[arg(value_enum, help = "Cloud platform")]
        platform: CredentialPlatform,
        #[arg(help = "Name for this credential")]
        name: String,
        #[arg(long, help = "Set as default for this platform")]
        default: bool,
        #[arg(long, help = "Default region")]
        region: Option<String>,
    },
    #[command(about = "List all credentials")]
    List,
    #[command(about = "Remove a credential")]
    Remove {
        #[arg(help = "Credential ID or name")]
        id: String,
        #[arg(short, long, help = "Skip confirmation prompt")]
        force: bool,
    },
    #[command(about = "Set a credential as the default for its platform")]
    SetDefault {
        #[arg(help = "Credential ID or name")]
        id: String,
    },
}

#[derive(Subcommand, Debug)]
enum CapacityCommands {
    #[command(about = "Join the fully managed capacity notification waitlist")]
    Waitlist {
        #[arg(long, help = "Email address to notify when capacity is available")]
        email: String,
        #[arg(long, help = "Requested enclave vCPUs, up to 46")]
        vcpus: Option<u32>,
    },
}

#[derive(Subcommand, Debug)]
enum SecretCommands {
    #[command(about = "Generate unsafe plaintext Keymaker-compatible OpenPGP keyrings")]
    Keygen {
        #[arg(help = "Path to write the armored public keyring")]
        output: PathBuf,
        #[arg(
            long,
            help = "Path to write the armored private keyring (default: public path with .private before the extension)"
        )]
        private_keyring: Option<PathBuf>,
        #[arg(long, help = "Shard-holder display name")]
        name: String,
        #[arg(long, help = "Shard-holder email address")]
        email: String,
        #[arg(long, help = "Overwrite output files if they exist")]
        force: bool,
        #[arg(long, help = "Acknowledge unsafe plaintext private keyring generation")]
        shoot_self_in_foot: bool,
    },
    #[command(
        visible_alias = "new",
        about = "Initialize a cryptographic quorum bundle",
        after_help = quorum_init::init_help()
    )]
    Init(quorum_init::Options),
    #[command(about = "Upload a saved proofed V1 or V2 bundle without generating a new quorum")]
    Upload(quorum_upload::Options),
    #[command(about = "Import historical PGP quorum metadata without reconstructing its secret")]
    ImportLegacy(quorum_legacy::Options),
    #[command(about = "Inspect a saved quorum bundle (verifies its proof by default)")]
    Inspect(quorum_inspect::Options),
    #[command(about = "Verify a replacement quorum bundle and confirm its new hash")]
    Trust(quorum_trust::Options),
    #[command(about = "Encrypt env file values into .caution/secrets/*.asc")]
    Encrypt {
        #[arg(help = "Env keys to encrypt (defaults to every key in the env file)")]
        keys: Vec<String>,
        #[arg(
            long = "env-file",
            default_value = ".env",
            value_name = "PATH",
            help = "Path to the env file to encrypt"
        )]
        env_file: PathBuf,
        #[arg(
            long,
            default_value = ".caution/quorum-bundle.json",
            value_name = "PATH",
            help = "Path to the Keymaker quorum bundle JSON"
        )]
        bundle: PathBuf,
        #[arg(
            long = "secrets-dir",
            default_value = ".caution/secrets",
            value_name = "PATH",
            help = "Directory for encrypted secret files"
        )]
        secrets_dir: PathBuf,
        #[arg(
            long,
            help = "Accept an imported V0 bundle without a Keymaker generation proof"
        )]
        allow_legacy: bool,
    },
    #[command(about = "Rename a quorum bundle")]
    Rename {
        #[arg(help = "Bundle ID")]
        id: String,
        #[arg(help = "New name")]
        name: String,
    },
    #[command(about = "Manage labels on a quorum bundle")]
    Label {
        #[command(subcommand)]
        command: LabelCommands,
    },
    #[command(about = "Send a shard to a running enclave's locksmith daemon")]
    SendShard {
        #[command(flatten)]
        release: share_release::Options,
        #[arg(
            long,
            help = "App ID or resource name (defaults to current deployment)"
        )]
        app: Option<String>,
        #[arg(
            short = 'd',
            long = "deployment",
            help = "Release to one deployment (ID, or a unique prefix of at least 8 characters; its endpoint, `verify -d` trust and recorded bundle)"
        )]
        deployment: Option<String>,
        #[arg(long, help = "Path to quorum bundle JSON file")]
        bundle: Option<PathBuf>,
        #[arg(
            long,
            help = "Private OpenPGP keyring; a unique holder match is selected automatically. Omit for an OpenPGP smartcard"
        )]
        keyring: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
enum LabelCommands {
    #[command(about = "Set labels on a quorum bundle")]
    Set {
        #[arg(help = "Bundle ID")]
        id: String,
        #[arg(help = "Labels in key=value format", required = true)]
        labels: Vec<String>,
    },
    #[command(about = "Remove labels from a quorum bundle")]
    Remove {
        #[arg(help = "Bundle ID")]
        id: String,
        #[arg(help = "Label keys to remove", required = true)]
        keys: Vec<String>,
    },
}

#[derive(Clone, Debug, clap::ValueEnum)]
enum CredentialPlatform {
    Aws,
    Gcp,
    Azure,
    Digitalocean,
    Hetzner,
    Linode,
    Vultr,
    Ovh,
    Baremetal,
}

impl std::fmt::Display for CredentialPlatform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Aws => write!(f, "aws"),
            Self::Gcp => write!(f, "gcp"),
            Self::Azure => write!(f, "azure"),
            Self::Digitalocean => write!(f, "digitalocean"),
            Self::Hetzner => write!(f, "hetzner"),
            Self::Linode => write!(f, "linode"),
            Self::Vultr => write!(f, "vultr"),
            Self::Ovh => write!(f, "ovh"),
            Self::Baremetal => write!(f, "baremetal"),
        }
    }
}

#[derive(Deserialize, Serialize, Debug)]
pub struct App {
    pub id: String,
    pub resource_name: Option<String>,
    pub state: String,
    pub provider_resource_id: String,
    pub public_ip: Option<String>,
    pub domain: Option<String>,
    #[serde(default)]
    pub managed_hostname: Option<String>,
    #[serde(default)]
    pub dns_status: Option<String>,
    #[serde(default)]
    pub dns_error: Option<String>,
    pub configuration: Option<serde_json::Value>,
    #[serde(default)]
    pub git_url: String,
    #[serde(default)]
    pub lifecycle: Option<String>,
    #[serde(default)]
    pub live_deployment_id: Option<String>,
    #[serde(default)]
    pub summary_state: Option<String>,
    #[serde(default)]
    pub active: Option<bool>,
    #[serde(default)]
    pub live_commit_sha: Option<String>,
    #[serde(default)]
    pub candidates: Option<i64>,
    #[serde(default)]
    pub candidate_limit: Option<i64>,
}

#[derive(Deserialize, Serialize, Debug)]
pub struct CreateAppResponse {
    pub id: String,
    pub resource_name: String,
    pub git_url: String,
    pub state: String,
    #[serde(default)]
    pub managed_hostname: Option<String>,
    #[serde(default)]
    pub dns_status: Option<String>,
    #[serde(default)]
    pub dns_error: Option<String>,
}

/// What is signed besides the body: the method and the path without `/api`.
fn signed_request_line(method: &str, path: &str) -> String {
    format!("{method} {}", path.strip_prefix("/api").unwrap_or(path))
}

fn print_managed_dns_details(
    indent: &str,
    hostname: Option<&str>,
    status: Option<&str>,
    error: Option<&str>,
    domain: Option<&str>,
) {
    let Some(hostname) = hostname else {
        return;
    };
    output::status([indent, "DNS target: ", hostname].concat());
    if let Some(status) = status {
        output::status([indent, "Managed DNS: ", status].concat());
    }
    if let Some(error) = error {
        output::warning([indent, "Managed DNS retry error: ", error].concat());
    }
    if let Some(domain) = domain {
        output::status(
            [
                indent,
                "Create a CNAME for ",
                domain,
                " pointing to ",
                hostname,
            ]
            .concat(),
        );
    }
}

/// Minimal deployment info stored locally in .caution file
/// Contains only the resource ID - all other data is fetched fresh from API
#[derive(Serialize, Deserialize, Debug)]
struct DeploymentInfo {
    resource_id: String,
}

#[derive(Debug, PartialEq, Eq)]
struct CheckoutLink {
    deployment_file_exists: bool,
    resource_id: Option<String>,
    caution_remote: Option<String>,
    byoc_provider: bool,
}

impl CheckoutLink {
    fn is_linked(&self) -> bool {
        self.deployment_file_exists || self.caution_remote.is_some()
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn blocks_explicit_byoc_creation(&self) -> bool {
        self.resource_id.is_none() && self.is_linked()
    }

    fn blocks_managed_creation(&self) -> bool {
        self.is_linked() || self.byoc_provider
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum InspectCheckoutLinkError {
    #[error("failed to check existing git remote [{location}]")]
    Check {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to list git remotes [{location}]")]
    List {
        #[location]
        location: Location,
    },

    #[error("failed to read existing caution git remote [{location}]")]
    ReadCaution {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to list caution git remotes [{location}]")]
    ListCaution {
        #[location]
        location: Location,
    },
}

#[cfg_attr(not(test), allow(dead_code))]
fn inspect_checkout_link(
    deployment_path: &Path,
    repo_dir: &Path,
    config: Option<&caution_config::ConfigurationFile>,
) -> Result<CheckoutLink, InspectCheckoutLinkError> {
    use InspectCheckoutLinkErrorCtx as Ctx;

    let deployment_file_exists = deployment_path.exists();
    let resource_id = if deployment_file_exists {
        fs::read_to_string(deployment_path)
            .ok()
            .and_then(|contents| serde_json::from_str::<DeploymentInfo>(&contents).ok())
            .and_then(|deployment| {
                uuid::Uuid::parse_str(&deployment.resource_id)
                    .ok()
                    .map(|id| id.to_string())
            })
    } else {
        None
    };
    let remotes = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .arg("remote")
        .output()
        .with_context(Ctx::check())?;
    if !remotes.status.success() {
        return Err(InspectCheckoutLinkError::List {
            location: std::panic::Location::caller(),
        });
    }
    let has_caution_remote = String::from_utf8_lossy(&remotes.stdout)
        .lines()
        .any(|remote| remote.trim() == "caution");
    let caution_remote = if has_caution_remote {
        let remote = Command::new("git")
            .arg("-C")
            .arg(repo_dir)
            .args(["remote", "get-url", "caution"])
            .output()
            .with_context(Ctx::read_caution())?;
        if !remote.status.success() {
            return Err(InspectCheckoutLinkError::ListCaution {
                location: std::panic::Location::caller(),
            });
        }
        Some(String::from_utf8_lossy(&remote.stdout).trim().to_string())
    } else {
        None
    };
    let byoc_provider = config
        .and_then(|config| config.caution.as_ref())
        .and_then(|caution| caution.provider.as_ref())
        .is_some();

    Ok(CheckoutLink {
        deployment_file_exists,
        resource_id,
        caution_remote,
        byoc_provider,
    })
}

fn linked_checkout_error(link: &CheckoutLink) -> String {
    let mut message = String::from(
        "Refusing to create a separate app because this checkout records an app identity or BYOC intent.",
    );
    if let Some(resource_id) = link.resource_id.as_deref() {
        message.push_str("\nLinked app: ");
        message.push_str(resource_id);
    } else if link.deployment_file_exists {
        message.push_str(
            "\n.caution/deployment.json exists but is unreadable; preserve and inspect it.",
        );
    }
    if let Some(remote) = link.caution_remote.as_deref() {
        message.push_str("\nExisting caution remote: ");
        message.push_str(remote);
    }
    if link.byoc_provider {
        message.push_str("\ncaution.hcl declares BYOC with caution.provider.");
    }
    if link.is_linked() {
        message.push_str(
            "\nFor a redeploy: `caution destroy <app-id>`, then `git push caution HEAD:main`. Do not run `caution apps create` or plain `caution init`. `caution teardown` is reserved for explicit environment teardown, not app resources.",
        );
    } else if link.byoc_provider {
        message.push_str("\nUse `caution init --byoc`; `caution apps create` is managed capacity.");
    }
    message
}

/// Lines telling the user how to deploy after `caution init` / `caution apps create`.
///
/// The commit step is included only when `caution.hcl` was just generated, because the
/// pushed commit must contain it. `.caution/deployment.json` is local link state and is
/// deliberately not staged (it is commonly gitignored).
fn push_next_steps_lines(config_created: bool) -> Vec<&'static str> {
    let mut lines = Vec::new();
    if config_created {
        lines.push("\nCommit the generated caution.hcl before pushing:");
        lines.push("  git add caution.hcl");
        lines.push("  git commit -m 'Configure Caution deployment'");
    }
    lines.push("\nYou can now push to the 'caution' remote to deploy:");
    lines.push("  git push caution HEAD:main");
    lines
}

/// Print the shared deploy guidance from [`push_next_steps_lines`].
fn print_push_next_steps(config_created: bool) {
    for line in push_next_steps_lines(config_created) {
        output::status(line);
    }
}

fn deployment_target_summary(capacity: &str, aws_account: &str, region: &str) -> String {
    [
        "Deployment target: capacity=",
        capacity,
        ", aws_account=",
        aws_account,
        ", region=",
        region,
    ]
    .concat()
}

#[derive(Serialize, Deserialize)]
struct Config {
    session_id: String,
    expires_at: String,
    #[serde(default)]
    server_url: Option<String>,
}

impl Config {
    fn session_id(&self) -> &str {
        &self.session_id
    }
}

#[derive(Deserialize)]
struct CapacityWaitlistResponse {
    status: String,
}

#[derive(Debug, Deserialize)]
struct LegalAcceptanceRequiredError {
    code: String,
    document_type: String,
    message: Option<String>,
}

/// Body of the username-claim gate: `{"error":"username_required"}`, returned
/// by any protected endpoint (except username status/claim and logout) while
/// the authenticated user still has a placeholder username.
#[derive(Debug, Deserialize)]
struct UsernameRequiredError {
    error: String,
}

#[derive(Debug, Deserialize)]
struct PublicBuildInputs {
    platform: Option<PublicBuildInput>,
    #[serde(default, deserialize_with = "deserialize_present_builder")]
    builder: Option<PublicBuildInput>,
}

// Only an absent builder field permits legacy fallback. In particular, null
// must not deserialize to None and silently downgrade to the Platform source.
fn deserialize_present_builder<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<PublicBuildInput>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct PresentBuilder;

    impl<'de> serde::de::Visitor<'de> for PresentBuilder {
        type Value = Option<PublicBuildInput>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a builder object with a commit")
        }

        fn visit_map<M>(self, map: M) -> std::result::Result<Self::Value, M::Error>
        where
            M: serde::de::MapAccess<'de>,
        {
            PublicBuildInput::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                .map(Some)
        }
    }

    deserializer.deserialize_map(PresentBuilder)
}

#[derive(Debug, Deserialize)]
struct PublicBuildInput {
    commit: String,
}

#[derive(Debug, thiserror::Error, CtxError)]
#[error("Invalid framework commit {commit:?}; expected a 40-character Git SHA [{location}]")]
struct PinBuilderFrameworkSourceError {
    commit: String,
    #[location]
    location: Location,
    #[source]
    source: Option<BoxError>,
}

#[track_caller]
fn pinned_builder_framework_source(
    framework_source: &str,
    commit: &str,
) -> std::result::Result<String, PinBuilderFrameworkSourceError> {
    let normalized = commit.trim();
    if normalized.len() != 40 || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PinBuilderFrameworkSourceError {
            commit: commit.to_string(),
            location: std::panic::Location::caller(),
            source: None,
        });
    }
    Ok(enclave_builder::pin_archive_url_to_commit(
        framework_source,
        &normalized.to_ascii_lowercase(),
    ))
}

#[derive(Debug, FromContext)]
enum CurrentBuilderFrameworkSourceErrorKind {
    InvalidServerUrl,
    FetchBuildInputs,
    BuildInputsStatus,
    DecodeBuildInputs,
    MissingPlatformCommit,
    PinFrameworkSource,
}

#[derive(Debug, thiserror::Error)]
#[error("Public build-input endpoint returned HTTP {status}")]
struct PublicBuildInputsStatusError {
    status: reqwest::StatusCode,
}

#[derive(Debug, thiserror::Error, CtxError)]
#[error(
    "Unable to resolve the current builder framework source from {endpoint}: {kind:?} [{location}]"
)]
pub(crate) struct CurrentBuilderFrameworkSourceError {
    #[context(from = CurrentBuilderFrameworkSourceErrorKindCtx)]
    kind: CurrentBuilderFrameworkSourceErrorKind,
    #[context(borrow = str)]
    endpoint: String,
    #[location]
    location: Location,
    #[source]
    source: Option<BoxError>,
}

impl PublicBuildInputs {
    fn framework_source(
        self,
        endpoint: &str,
    ) -> std::result::Result<(String, String), CurrentBuilderFrameworkSourceError> {
        use CurrentBuilderFrameworkSourceErrorCtx as Ctx;
        use CurrentBuilderFrameworkSourceErrorKindCtx as KindCtx;

        // Repository metadata is informational, never a caller-controlled fetch
        // URL. Old servers pin the Platform SHA against the old repository.
        let (input, framework_source) = match self.builder {
            Some(builder) => (builder, enclave_builder::FRAMEWORK_SOURCE),
            None => (
                self.platform
                    .ok_or_else(|| CurrentBuilderFrameworkSourceError {
                        kind: KindCtx::missing_platform_commit().into(),
                        endpoint: endpoint.to_string(),
                        location: std::panic::Location::caller(),
                        source: None,
                    })?,
                "https://git.caution.co/public/platform/archive/main.tar.gz",
            ),
        };
        let source = pinned_builder_framework_source(framework_source, &input.commit)
            .with_context(Ctx::new(KindCtx::pin_framework_source(), endpoint))?;
        let commit = input.commit.trim().to_ascii_lowercase();
        Ok((commit, source))
    }
}

const CLI_UPGRADE_HINT: &str = "Build from the standalone public source: git clone https://git.caution.co/public/cli.git caution-cli && make -C caution-cli build. Review the source and binary, then install with make -C caution-cli install-cli. An old platform checkout does not provide this update.";

#[derive(Debug, thiserror::Error, CtxError)]
pub enum RunError {
    #[error("dependency check failed [{location}]")]
    DependencyCheck {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("gateway connectivity check failed [{location}]")]
    GatewayConnectivity {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to initialize API client [{location}]")]
    ApiClientInit {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error(
        "This Caution CLI ({current}) is no longer supported; minimum is {minimum}. {upgrade} [{location}]",
        upgrade = CLI_UPGRADE_HINT
    )]
    UnsupportedCliVersion {
        current: &'static str,
        minimum: String,
        #[location]
        location: Location,
    },

    #[error("{detail} [{location}]")]
    ArgValidation {
        detail: &'static str,
        #[location]
        location: Location,
    },

    #[error("command execution failed [{location}]")]
    CommandDispatch {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum ReadConfigError {
    #[error("failed to read caution.hcl [{location}]")]
    ReadHcl {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("invalid caution.hcl [{location}]")]
    ParseHcl {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to read Procfile [{location}]")]
    ReadProcfile {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("invalid Procfile [{location}]")]
    ParseProcfile {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error(
        "no configuration file found; run `caution init` to generate a caution.hcl template [{location}]"
    )]
    ConfigNotFound {
        #[location]
        location: Location,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum ReadConfigFromDirError {
    #[error("failed to read {path} [{location}]")]
    ReadHcl {
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("invalid caution.hcl [{location}]")]
    ParseHcl {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to read {path} [{location}]")]
    ReadProcfile {
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("invalid Procfile [{location}]")]
    ParseProcfile {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error(
        "no configuration file found in {path}; create a caution.hcl or Procfile file [{location}]"
    )]
    ConfigNotFound {
        path: PathBuf,
        #[location]
        location: Location,
    },
}

#[derive(Clone)]
struct ApiClient {
    base_url: String,
    client: reqwest::Client,
    config_path: PathBuf,
    deployment_path: Option<PathBuf>,
    verbose: bool,
    qr: bool,
    /// Organization access token from `CAUTION_ACCESS_TOKEN`, presented as
    /// `Authorization: Bearer`. When set, the CLI authenticates as the token's
    /// organization and skips interactive login (docs/access-tokens-spec.md).
    access_token: Option<String>,
    workdir: Option<PathBuf>,
    /// Shown while the server works on an approved request, for requests that take a while.
    waiting: Option<&'static str>,
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum ApiClientNewError {
    #[error("failed to resolve config directory [{location}]")]
    ConfigDir {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("CAUTION_ACCESS_TOKEN is not a valid header value [{location}]")]
    InvalidAccessToken { location: Location },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum ConfigDirError {
    #[error("could not find config directory [{location}]")]
    NotFound {
        #[location]
        location: Location,
    },

    #[error("failed to create config directory [{location}]")]
    Create {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum GetDeploymentPathError {
    #[error(
        "cannot access current directory. Please run this command from a valid directory [{location}]"
    )]
    MissingCwd { location: Location },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum SaveConfigError {
    #[error("failed to serialize config [{location}]")]
    Serialize {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to open config file '{path}' [{location}]")]
    Open {
        #[context(borrow = Path)]
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to restrict permissions on config file '{path}' [{location}]")]
    SetPermissions {
        #[context(borrow = Path)]
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to write config file [{location}]")]
    Write {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum LoadConfigError {
    #[error("not logged in. Run 'login' command first [{location}]")]
    ReadConfig {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to parse config file '{path}' [{location}]")]
    Parse {
        #[context(borrow = Path)]
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum EnsureAuthenticatedError {
    #[error("QR login failed [{location}]")]
    LoginQr {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("login failed [{location}]")]
    Login {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to load config after authenticating [{location}]")]
    LoadConfig {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum RequireExistingAuthenticatedConfigError {
    #[error("failed to load config [{location}]")]
    LoadConfig {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("session expired. Run 'login' command first [{location}]")]
    SessionExpired {
        #[location]
        location: Location,
    },

    #[error("session is for a different server. Run 'login' command first [{location}]")]
    DifferentServer {
        #[location]
        location: Location,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum SaveDeploymentError {
    #[error("failed to get deployment path [{location}]")]
    GetDeploymentPath {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to serialize deployment info [{location}]")]
    Serialize {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to write deployment info to '{path}' [{location}]")]
    Write {
        #[context(borrow = Path)]
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum LoadDeploymentError {
    #[error("failed to get deployment path [{location}]")]
    GetDeploymentPath {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("no deployment found. Run 'init' first [{location}]")]
    ReadFile {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to parse deployment info [{location}]")]
    Parse {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum PublicKeyForIdentityError {
    #[error("failed to read SSH public key '{path}' [{location}]")]
    ReadFile {
        #[context(borrow = Path)]
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to run ssh-keygen to derive SSH public key [{location}]")]
    RunSshKeygen {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to derive SSH public key [{location}]")]
    DeriveFailed {
        stderr: String,
        #[location]
        location: Location,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum SshFingerprintError {
    #[error("invalid SSH public key [{location}]")]
    Decode {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum SignSshPayloadError {
    #[error("failed to create SSH signing temp dir [{location}]")]
    TempDir {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to write SSH signing payload [{location}]")]
    WritePayload {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to run ssh-keygen for SSH request signing [{location}]")]
    RunSshKeygen {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to sign request with SSH key [{location}]")]
    SignFailed {
        stderr: String,
        #[location]
        location: Location,
    },

    #[error("failed to read SSH signature '{path}' [{location}]")]
    ReadSignature {
        #[context(borrow = Path)]
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum CheckGitRepoError {
    #[error("failed to execute git command. Is git installed? [{location}]")]
    RunGitCommand {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error(
        "not in a git repository. Please run this command from within a git repository [{location}]"
    )]
    NotGitRepo {
        #[location]
        location: Location,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum SetGitRemoteError {
    #[error("failed to check existing git remote [{location}]")]
    Check {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to update git remote 'caution' [{location}]")]
    Update {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to add git remote 'caution' [{location}]")]
    Add {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum CreateConfigFileInDirIfNeededError {
    #[error("failed to create caution.hcl [{location}]")]
    WriteConfig {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum GitUrlToArchiveUrlsError {
    #[error("failed to parse git URL [{location}]")]
    ParseUrl {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("invalid git URL format [{location}]")]
    InvalidUrlFormat {
        #[location]
        location: Location,
    },

    #[error("invalid git SSH URL format [{location}]")]
    InvalidSSHFormat {
        #[location]
        location: Location,
    },

    #[error("git URL has no host [{location}]")]
    NoHost {
        #[location]
        location: Location,
    },

    #[error("unsupported git URL format: {url} [{location}]")]
    UnsupportedFormat {
        url: String,
        #[location]
        location: Location,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum SignedRequestError {
    #[error("failed to get FIDO2 sign challenge [{location}]")]
    GetSignChallenge {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to get sign challenge: {error} [{location}]")]
    ChallengeFailure {
        error: String,
        #[location]
        location: Location,
    },

    #[error("failed to parse FIDO2 sign response [{location}]")]
    ParseSignResponse {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to get FIDO2 assertion [{location}]")]
    GetAssertion {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to send signed request [{location}]")]
    SendRequest {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum SignedPostError {
    #[error("failed to serialize request body [{location}]")]
    SerializeBody {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to serialize request body for display [{location}]")]
    SerializePretty {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("signed request failed [{location}]")]
    SignedRequest {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum SignedDeleteError {
    #[error("signed request failed [{location}]")]
    SignedRequest {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum GetProtectedJsonError {
    #[error("{failure_context} [{location}]")]
    SendRequest {
        #[context(borrow = str)]
        failure_context: String,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to read response body [{location}]")]
    ReadBody {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("{failure_context} [{location}]")]
    ParseJson {
        #[context(borrow = str)]
        failure_context: String,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("{failure_context}: {api_response} [{location}]")]
    ApiFailure {
        #[context(borrow = str)]
        failure_context: String,
        status: reqwest::StatusCode,
        api_response: String,
        #[location]
        location: Location,
    },

    #[error("{failure_context} [{location}]")]
    ClaimUsername {
        #[context(borrow = str)]
        failure_context: String,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum JoinCapacityWaitlistError {
    #[error("--email must not be empty [{location}]")]
    EmptyEmail {
        #[location]
        location: Location,
    },

    #[error("--email is invalid [{location}]")]
    InvalidEmail {
        #[location]
        location: Location,
    },

    #[error("--email must be an email address [{location}]")]
    NoAtSymbol {
        #[location]
        location: Location,
    },

    #[error("--vcpus must be between 1 and 46; contact support for larger requests [{location}]")]
    InvalidVcpus {
        vcpus: u32,
        #[location]
        location: Location,
    },

    #[error("authentication failed [{location}]")]
    EnsureAuthenticated {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to determine organization [{location}]")]
    GetOrgId {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to send capacity waitlist request [{location}]")]
    SendRequest {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to join capacity waitlist: {error} [{location}]")]
    ApiFailure {
        error: String,
        #[location]
        location: Location,
    },

    #[error("failed to parse capacity waitlist response [{location}]")]
    ParseResponse {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum FetchAppError {
    #[error("authentication failed [{location}]")]
    EnsureAuthenticated {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to fetch app [{location}]")]
    GetProtectedJson {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum GetCurrentAppError {
    #[error("failed to load deployment [{location}]")]
    LoadDeployment {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to fetch app [{location}]")]
    FetchApp {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum GetAttestationUrlError {
    #[error("failed to get current app [{location}]")]
    GetCurrentApp {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to check the bare target [{location:?}]")]
    BareTarget {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error(
        "no public IP available. Run 'caution apps get' to check deployment status, or pass --attestation-url [{location}]"
    )]
    NoPublicIp {
        #[location]
        location: Location,
    },
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum GetCacheDirError {
    #[error("failed to determine home directory [{location}]")]
    HomeDir { location: Location },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum ResolveProcfileBuildCommandError {
    #[error(
        "Procfile has empty build command. Expected format: build: docker build -t myapp . [{location}]"
    )]
    EmptyBuildCommand {
        #[location]
        location: Location,
    },

    #[error(
        "Procfile has empty containerfile path. Expected format: containerfile: Containerfile [{location}]"
    )]
    EmptyContainerfile {
        #[location]
        location: Location,
    },

    #[error("Procfile field `containerfile:` points to missing file: {path} [{location}]")]
    MissingContainerfile {
        path: String,
        #[location]
        location: Location,
    },

    #[error("invalid containerfile path [{location}]")]
    InvalidContainerfile {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum ResolveLocalBuildCommandFromDirError {
    #[error("failed to read caution.hcl [{location}]")]
    ReadCautionHcl {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("invalid caution.hcl [{location}]")]
    ParseCautionHcl {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to read Procfile [{location}]")]
    ReadProcfile {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("no caution.hcl or Procfile found [{location}]")]
    NoConfigFound {
        #[location]
        location: Location,
    },

    #[error("caution.hcl `containerfile` points to missing file: {path} [{location}]")]
    MissingContainerfile {
        path: String,
        #[location]
        location: Location,
    },

    #[error("invalid containerfile path [{location}]")]
    InvalidContainerfile {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to resolve build command [{location}]")]
    ProcfileResolve {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

/// Resolve `<config>/caution-cli`, migrating the legacy `api-cli` directory
/// and creating it if needed.
pub(crate) fn config_dir() -> Result<PathBuf, ConfigDirError> {
    use ConfigDirErrorCtx as Ctx;

    let base_config = dirs::config_dir().ok_or_else(|| ConfigDirError::NotFound {
        location: std::panic::Location::caller(),
    })?;
    let legacy_dir = base_config.join("api-cli");
    let config_dir = base_config.join("caution-cli");

    // Migrate from the old api-cli directory name if present
    if legacy_dir.exists()
        && !config_dir.exists()
        && let Err(e) = fs::rename(&legacy_dir, &config_dir)
    {
        output::warning(format!(
            "Warning: could not migrate config from {} to {}: {e}. You may need to log in again.",
            legacy_dir.display(),
            config_dir.display()
        ));
    }

    fs::create_dir_all(&config_dir).with_context(Ctx::create())?;
    Ok(config_dir)
}

/// Parse the local build configuration in `dir`.
///
/// Reads `caution.hcl`, falling back to `Procfile`, so that `--lint` and the
/// build path agree on which file describes the deployment. The parse includes
/// the full `caution_config` validation (network policy, provider, env, and
/// ingress rules). This performs no network access and writes nothing.
#[tracing::instrument(skip_all, err)]
fn read_local_config_in(dir: &Path) -> Result<caution_config::ConfigurationFile, ReadConfigError> {
    use ReadConfigErrorCtx as Ctx;

    let hcl_path = dir.join("caution.hcl");
    if hcl_path.exists() {
        let content = std::fs::read_to_string(&hcl_path).with_context(Ctx::read_hcl())?;
        return caution_config::ConfigurationFile::from_str(&content)
            .with_context(Ctx::parse_hcl());
    }

    let procfile_path = dir.join("Procfile");
    if procfile_path.exists() {
        let content = std::fs::read_to_string(&procfile_path).with_context(Ctx::read_procfile())?;
        return caution_config::ConfigurationFile::from_procfile(&content)
            .with_context(Ctx::parse_procfile());
    }

    Err(ReadConfigError::ConfigNotFound {
        location: std::panic::Location::caller(),
    })
}

impl ApiClient {
    fn new(
        base_url: &str,
        verbose: bool,
        qr: bool,
        workdir: Option<PathBuf>,
    ) -> Result<Self, ApiClientNewError> {
        use ApiClientNewErrorCtx as Ctx;

        output::verbose(verbose, "Initializing API client...");

        let config_dir = config_dir().with_context(Ctx::config_dir())?;
        output::verbose(verbose, format!("Config directory: {:?}", config_dir));
        let config_path = config_dir.join("config.json");

        // Local deployment info in the current git repo (optional - may not have a valid cwd)
        let deployment_path = std::env::current_dir().ok().map(|current_dir| {
            let caution_dir = current_dir.join(".caution");
            // Try to create the directory, but don't fail if we can't
            let _ = fs::create_dir_all(&caution_dir);
            caution_dir.join("deployment.json")
        });

        output::verbose(verbose, format!("Config file: {:?}", config_path));
        output::verbose(verbose, format!("Deployment file: {:?}", deployment_path));
        if let Some(ref wd) = workdir {
            output::verbose(verbose, format!("Working directory: {:?}", wd));
        }
        output::verbose(verbose, "API client initialized");

        // An organization access token, if provided, rides on every request as
        // a bearer credential and replaces interactive login.
        let access_token = std::env::var("CAUTION_ACCESS_TOKEN")
            .ok()
            .map(|token| token.trim().to_string())
            .filter(|token| !token.is_empty());

        let builder = Self::http_builder(access_token.as_deref())?;

        Ok(Self {
            base_url: base_url.to_string(),
            // A connect timeout bounds the TCP+TLS handshake for every request so
            // an unresponsive host (e.g. an enclave IP that accepts the connection
            // but never replies) can't hang the CLI forever. It does not cap body
            // transfer, so large downloads are unaffected.
            client: builder.build().unwrap_or_else(|_| reqwest::Client::new()),
            config_path,
            deployment_path,
            verbose,
            qr,
            access_token,
            workdir,
            waiting: None,
        })
    }

    fn http_builder(
        access_token: Option<&str>,
    ) -> Result<reqwest::ClientBuilder, ApiClientNewError> {
        let mut builder = reqwest::Client::builder().connect_timeout(Duration::from_secs(30));
        if let Some(token) = access_token {
            let mut default_headers = reqwest::header::HeaderMap::new();
            let value = reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|_source| ApiClientNewError::InvalidAccessToken {
                    location: std::panic::Location::caller(),
                })?;
            default_headers.insert(reqwest::header::AUTHORIZATION, value);
            builder = builder.default_headers(default_headers);
        }

        Ok(builder)
    }

    /// A synthetic, non-expiring config used when an access token supplies the
    /// credential, so callers that expect a `Config` keep working without a
    /// login session.
    fn ephemeral_config(&self) -> Config {
        Config {
            session_id: String::new(),
            expires_at: "2999-12-31 23:59:59".to_string(),
            server_url: Some(self.base_url.clone()),
        }
    }

    /// The configured organization access token, if any.
    fn access_token(&self) -> Option<&str> {
        self.access_token.as_deref()
    }

    fn http_client(&self) -> &reqwest::Client {
        &self.client
    }

    fn api_base_url(&self) -> &str {
        &self.base_url
    }

    async fn current_builder_framework_source(
        &self,
    ) -> std::result::Result<(String, String), CurrentBuilderFrameworkSourceError> {
        use CurrentBuilderFrameworkSourceErrorCtx as Ctx;
        use CurrentBuilderFrameworkSourceErrorKindCtx as KindCtx;

        let mut endpoint = reqwest::Url::parse(&self.base_url)
            .with_context(Ctx::new(KindCtx::invalid_server_url(), &self.base_url))?;
        endpoint.set_path("/.well-known/caution/build-inputs");
        endpoint.set_query(None);
        endpoint.set_fragment(None);
        let response = self
            .client
            .get(endpoint.clone())
            .timeout(Duration::from_secs(30))
            .send()
            .await
            .with_context(Ctx::new(KindCtx::fetch_build_inputs(), endpoint.as_str()))?;
        if !response.status().is_success() {
            return Err(CurrentBuilderFrameworkSourceError {
                kind: KindCtx::build_inputs_status().into(),
                endpoint: endpoint.as_str().to_string(),
                location: std::panic::Location::caller(),
                source: Some(Box::new(PublicBuildInputsStatusError {
                    status: response.status(),
                })),
            });
        }
        let inputs: PublicBuildInputs = response
            .json()
            .await
            .with_context(Ctx::new(KindCtx::decode_build_inputs(), endpoint.as_str()))?;
        inputs.framework_source(endpoint.as_str())
    }

    /// Get deployment path, creating .caution directory if needed
    fn get_deployment_path(&self) -> Result<&PathBuf, GetDeploymentPathError> {
        self.deployment_path
            .as_ref()
            .ok_or_else(|| GetDeploymentPathError::MissingCwd {
                location: std::panic::Location::caller(),
            })
    }

    fn frontend_url(&self) -> String {
        std::env::var("FRONTEND_URL").unwrap_or_else(|_| self.base_url.clone())
    }

    fn legal_document_label(document_type: &str) -> &'static str {
        match document_type {
            "terms_of_service" => "Terms of Service",
            "privacy_notice" => "Privacy Notice",
            _ => "legal document",
        }
    }

    fn legal_acceptance_message(&self, document_type: &str) -> String {
        let frontend_url = self.frontend_url().trim_end_matches('/').to_string();
        let document_label = Self::legal_document_label(document_type);

        format!(
            "You need to accept updated legal documents before continuing.\nRequired: {}\nOpen the Caution web app and accept the update:\n  {}/dashboard",
            document_label, frontend_url
        )
    }

    async fn api_error_message(&self, response: reqwest::Response) -> String {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        self.format_api_error(status, &body)
    }

    fn format_api_error(&self, status: reqwest::StatusCode, body: &str) -> String {
        if status == reqwest::StatusCode::FORBIDDEN
            && let Ok(payload) = serde_json::from_str::<LegalAcceptanceRequiredError>(body)
            && payload.code == "legal_acceptance_required"
        {
            let mut message = self.legal_acceptance_message(&payload.document_type);
            if let Some(server_message) = payload.message
                && !server_message.trim().is_empty()
            {
                message.push_str("\n\n");
                message.push_str(server_message.trim());
            }
            return message;
        }

        if body.trim().is_empty() {
            format!("HTTP {}", status)
        } else {
            body.to_string()
        }
    }

    /// Whether `body` is the username-claim gate response
    /// (`{"error":"username_required"}`) returned with HTTP 403.
    fn is_username_required(status: reqwest::StatusCode, body: &str) -> bool {
        status == reqwest::StatusCode::FORBIDDEN
            && serde_json::from_str::<UsernameRequiredError>(body)
                .map(|e| e.error == "username_required")
                .unwrap_or(false)
    }

    /// Prompts for a username and claims it via `POST /user/username`
    /// (a FIDO2-signed protected mutation), reprompting on 409 (taken).
    /// GETs `path` with the session header, transparently handling the
    /// username-claim gate: on 403 `username_required`, prompts for and
    /// claims a username, then retries the request once.
    async fn get_protected_json<T: serde::de::DeserializeOwned>(
        &self,
        session_id: &str,
        path: &str,
        failure_context: &str,
    ) -> Result<T, GetProtectedJsonError> {
        use GetProtectedJsonErrorCtx as Ctx;

        let mut gate_claimed = false;

        loop {
            let mut request = self.client.get(format!("{}{}", self.base_url, path));
            // When a token supplies the credential the session id is empty; the
            // bearer header (set on the client) authenticates instead.
            if !session_id.is_empty() {
                request = request.header("X-Session-ID", session_id);
            }
            let response = request
                .send()
                .await
                .with_context(Ctx::send_request(failure_context))?;

            let status = response.status();
            let body = response.text().await.with_context(Ctx::read_body())?;

            if status.is_success() {
                return serde_json::from_str(&body).with_context(Ctx::parse_json(failure_context));
            }

            if !gate_claimed && Self::is_username_required(status, &body) {
                gate_claimed = true;
                auth::claim_username_interactively(self, session_id)
                    .await
                    .with_context(Ctx::claim_username(failure_context))?;
                continue;
            }

            return Err(GetProtectedJsonError::ApiFailure {
                failure_context: failure_context.to_string(),
                status,
                api_response: self.format_api_error(status, &body),
                location: std::panic::Location::caller(),
            });
        }
    }

    fn save_config(&self, session_id: String, expires_at: String) -> Result<(), SaveConfigError> {
        use SaveConfigErrorCtx as Ctx;

        let config = Config {
            session_id,
            expires_at,
            server_url: Some(self.base_url.clone()),
        };

        let json = serde_json::to_string_pretty(&config).with_context(Ctx::serialize())?;

        // Write with restricted permissions so other users cannot read session tokens
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&self.config_path)
                .with_context(Ctx::open(&self.config_path))?;
            // `mode` applies only on creation: tighten a pre-existing file too,
            // before truncating it, so a permission failure leaves the old
            // config intact.
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(Ctx::set_permissions(&self.config_path))?;
            file.set_len(0).with_context(Ctx::write())?;
            file.write_all(json.as_bytes()).with_context(Ctx::write())?;
        }

        Ok(())
    }

    fn load_config(&self) -> Result<Config, LoadConfigError> {
        use LoadConfigErrorCtx as Ctx;

        let content = fs::read_to_string(&self.config_path).with_context(Ctx::read_config())?;
        let config: Config =
            serde_json::from_str(&content).with_context(Ctx::parse(&self.config_path))?;
        Ok(config)
    }

    fn is_session_expired(&self, config: &Config) -> bool {
        use chrono::{DateTime, NaiveDateTime, Utc};

        if let Ok(expires) = DateTime::parse_from_rfc3339(&config.expires_at) {
            return Utc::now() >= expires.with_timezone(&Utc);
        }

        if let Ok(naive) = NaiveDateTime::parse_from_str(&config.expires_at, "%Y-%m-%dT%H:%M:%S%.f")
        {
            return Utc::now() >= naive.and_utc();
        }

        let timestamp_part = config
            .expires_at
            .split(" +")
            .next()
            .unwrap_or(&config.expires_at);
        if let Ok(naive) = NaiveDateTime::parse_from_str(timestamp_part, "%Y-%m-%d %H:%M:%S%.f") {
            return Utc::now() >= naive.and_utc();
        }

        true
    }

    async fn ensure_authenticated(&self) -> Result<Config, EnsureAuthenticatedError> {
        use EnsureAuthenticatedErrorCtx as Ctx;

        // A configured access token replaces interactive login entirely.
        if self.access_token().is_some() {
            return Ok(self.ephemeral_config());
        }

        match self.load_config() {
            Ok(config) if !self.is_session_expired(&config) && self.is_same_server(&config) => {
                Ok(config)
            }
            _ => {
                if self.qr {
                    auth::login_qr(self, None)
                        .await
                        .with_context(Ctx::login_qr())?;
                } else {
                    auth::login(self, None).await.with_context(Ctx::login())?;
                }
                self.load_config().with_context(Ctx::load_config())
            }
        }
    }

    fn require_existing_authenticated_config(
        &self,
    ) -> Result<Config, RequireExistingAuthenticatedConfigError> {
        use RequireExistingAuthenticatedConfigErrorCtx as Ctx;

        // A configured access token replaces interactive login entirely.
        if self.access_token().is_some() {
            return Ok(self.ephemeral_config());
        }

        let config = self.load_config().with_context(Ctx::load_config())?;
        if self.is_session_expired(&config) {
            return Err(RequireExistingAuthenticatedConfigError::SessionExpired {
                location: std::panic::Location::caller(),
            });
        }
        if !self.is_same_server(&config) {
            return Err(RequireExistingAuthenticatedConfigError::DifferentServer {
                location: std::panic::Location::caller(),
            });
        }
        Ok(config)
    }

    fn is_same_server(&self, config: &Config) -> bool {
        config
            .server_url
            .as_ref()
            .is_none_or(|url| url == &self.base_url)
    }

    fn save_deployment(&self, resource_id: &str) -> Result<(), SaveDeploymentError> {
        use SaveDeploymentErrorCtx as Ctx;

        let deployment_path = self
            .get_deployment_path()
            .with_context(Ctx::get_deployment_path())?;
        let deployment_info = DeploymentInfo {
            resource_id: resource_id.to_string(),
        };
        let json = serde_json::to_string_pretty(&deployment_info).with_context(Ctx::serialize())?;
        fs::write(deployment_path, json).with_context(Ctx::write(deployment_path))?;
        output::verbose(
            self.verbose,
            format!("Saved deployment info to {:?}", deployment_path),
        );
        Ok(())
    }

    fn load_deployment(&self) -> Result<DeploymentInfo, LoadDeploymentError> {
        use LoadDeploymentErrorCtx as Ctx;

        let deployment_path = self
            .get_deployment_path()
            .with_context(Ctx::get_deployment_path())?;
        let content = fs::read_to_string(deployment_path).with_context(Ctx::read_file())?;
        let deployment_info: DeploymentInfo =
            serde_json::from_str(&content).with_context(Ctx::parse())?;
        Ok(deployment_info)
    }

    fn read_config(&self) -> Result<caution_config::ConfigurationFile, ReadConfigError> {
        read_local_config_in(Path::new("."))
    }

    fn read_config_from_dir(
        &self,
        dir: &Path,
    ) -> Result<caution_config::ConfigurationFile, ReadConfigFromDirError> {
        use ReadConfigFromDirErrorCtx as Ctx;

        let hcl_path = dir.join("caution.hcl");
        if hcl_path.exists() {
            let content =
                std::fs::read_to_string(&hcl_path).with_context(Ctx::read_hcl(hcl_path.clone()))?;
            let config = caution_config::ConfigurationFile::from_str(&content)
                .with_context(Ctx::parse_hcl())?;
            return Ok(config);
        }

        let procfile_path = dir.join("Procfile");
        if procfile_path.exists() {
            let content = std::fs::read_to_string(&procfile_path)
                .with_context(Ctx::read_procfile(procfile_path.clone()))?;
            let config = caution_config::ConfigurationFile::from_procfile(&content)
                .with_context(Ctx::parse_procfile())?;
            return Ok(config);
        }

        Err(ReadConfigFromDirError::ConfigNotFound {
            path: dir.to_path_buf(),
            location: std::panic::Location::caller(),
        })
    }

    fn read_caution_git_remote(&self) -> Option<String> {
        let output = Command::new("git")
            .args(["remote", "get-url", "caution"])
            .output()
            .ok()?;

        if !output.status.success() {
            return None;
        }

        let url = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if url.is_empty() { None } else { Some(url) }
    }

    fn ssh_args_identity_file(args: &[String]) -> Option<PathBuf> {
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if arg == "-i" {
                if let Some(value) = iter.next() {
                    return Some(Self::expand_identity_path(value));
                }
            } else if let Some(value) = arg.strip_prefix("-i")
                && !value.is_empty()
            {
                return Some(Self::expand_identity_path(value));
            }

            if arg == "-o" {
                if let Some(value) = iter.next()
                    && let Some(identity) = Self::identity_from_ssh_option(value)
                {
                    return Some(identity);
                }
            } else if let Some(value) = arg.strip_prefix("-o")
                && let Some(identity) = Self::identity_from_ssh_option(value)
            {
                return Some(identity);
            }
        }
        None
    }

    fn identity_from_ssh_option(option: &str) -> Option<PathBuf> {
        let (key, value) = option.split_once('=')?;
        if key.eq_ignore_ascii_case("identityfile") && !value.is_empty() {
            Some(Self::expand_identity_path(value))
        } else {
            None
        }
    }

    fn expand_identity_path(path: &str) -> PathBuf {
        if let Some(rest) = path.strip_prefix("~/")
            && let Some(home) = dirs::home_dir()
        {
            return home.join(rest);
        }
        PathBuf::from(path)
    }

    fn identity_from_ssh_command(command: &str) -> Option<PathBuf> {
        let parts = shlex::split(command)?;
        if parts.len() <= 1 {
            return None;
        }
        Self::ssh_args_identity_file(&parts[1..])
    }

    fn configured_ssh_signing_identity(&self) -> Option<PathBuf> {
        if let Ok(path) = std::env::var("CAUTION_SSH_SIGNING_KEY") {
            let trimmed = path.trim();
            if !trimmed.is_empty() {
                let path = Self::expand_identity_path(trimmed);
                if path.exists() {
                    return Some(path);
                }
            }
        }

        if let Ok(command) = std::env::var("GIT_SSH_COMMAND")
            && let Some(path) = Self::identity_from_ssh_command(&command)
            && path.exists()
        {
            return Some(path);
        }

        if let Ok(output) = Command::new("git")
            .args(["config", "--get", "core.sshCommand"])
            .output()
            && output.status.success()
        {
            let command = String::from_utf8_lossy(&output.stdout);
            if let Some(path) = Self::identity_from_ssh_command(command.trim())
                && path.exists()
            {
                return Some(path);
            }
        }

        if self.read_caution_git_remote().is_some() {
            for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
                if let Some(home) = dirs::home_dir() {
                    let path = home.join(".ssh").join(name);
                    if path.exists() {
                        return Some(path);
                    }
                }
            }
        }

        None
    }

    fn signing_key_path(identity: &Path) -> PathBuf {
        if identity.extension().is_some_and(|ext| ext == "pub") {
            identity.to_path_buf()
        } else {
            let public_key = PathBuf::from(format!("{}.pub", identity.display()));
            if public_key.exists() {
                public_key
            } else {
                identity.to_path_buf()
            }
        }
    }

    fn public_key_for_identity(identity: &Path) -> Result<String, PublicKeyForIdentityError> {
        use PublicKeyForIdentityErrorCtx as Ctx;

        let public_key_path = if identity.extension().is_some_and(|ext| ext == "pub") {
            identity.to_path_buf()
        } else {
            PathBuf::from(format!("{}.pub", identity.display()))
        };

        if public_key_path.exists() {
            return Ok(fs::read_to_string(&public_key_path)
                .with_context(Ctx::read_file(&public_key_path))?
                .trim()
                .to_string());
        }

        let output = Command::new("ssh-keygen")
            .arg("-y")
            .arg("-f")
            .arg(identity)
            .output()
            .with_context(Ctx::run_ssh_keygen())?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(PublicKeyForIdentityError::DeriveFailed {
                stderr,
                location: std::panic::Location::caller(),
            });
        }

        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    fn ssh_fingerprint(public_key: &str) -> Result<String, SshFingerprintError> {
        use SshFingerprintErrorCtx as Ctx;

        let parts: Vec<&str> = public_key.split_whitespace().collect();
        let key_data = if parts.len() >= 2 {
            parts[1]
        } else {
            public_key.trim()
        };
        let decoded = general_purpose::STANDARD
            .decode(key_data)
            .with_context(Ctx::decode())?;
        Ok(general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(&decoded)))
    }

    fn ssh_key_identity(public_key: &str) -> Option<String> {
        let parts: Vec<&str> = public_key.split_whitespace().collect();
        if parts.len() < 2 {
            return None;
        }
        Some(format!("{} {}", parts[0], parts[1]))
    }

    fn canonical_ssh_request(method: &str, path: &str, timestamp: u64, body: &[u8]) -> String {
        let canonical_path = path.strip_prefix("/api").unwrap_or(path);
        let body_hash = hex::encode(Sha256::digest(body));
        format!("caution-ssh-http-v1\n{method}\n{canonical_path}\n{timestamp}\n{body_hash}\n")
    }

    fn sign_ssh_payload(identity: &Path, payload: &str) -> Result<String, SignSshPayloadError> {
        use SignSshPayloadErrorCtx as Ctx;

        let signing_key = Self::signing_key_path(identity);
        let temp_dir = tempfile::tempdir().with_context(Ctx::temp_dir())?;
        let payload_path = temp_dir.path().join("request.txt");
        fs::write(&payload_path, payload).with_context(Ctx::write_payload())?;

        let output = Command::new("ssh-keygen")
            .arg("-Y")
            .arg("sign")
            .arg("-f")
            .arg(&signing_key)
            .arg("-n")
            .arg(SSH_SIGNING_NAMESPACE)
            .arg(&payload_path)
            .output()
            .with_context(Ctx::run_ssh_keygen())?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(SignSshPayloadError::SignFailed {
                stderr,
                location: std::panic::Location::caller(),
            });
        }

        let signature_path = payload_path.with_extension("txt.sig");
        let signature =
            fs::read(&signature_path).with_context(Ctx::read_signature(&signature_path))?;
        Ok(general_purpose::URL_SAFE_NO_PAD.encode(signature))
    }

    async fn ssh_signed_request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> std::result::Result<Option<reqwest::Response>, SshSignedRequestError> {
        use SshSignedRequestErrorCtx as Ctx;
        use SshSignedRequestErrorKindCtx as KindCtx;

        let Some(identity) = self.configured_ssh_signing_identity() else {
            return Ok(None);
        };

        let body = body.unwrap_or_default();
        let public_key = Self::public_key_for_identity(&identity).with_context(Ctx::new(
            KindCtx::public_key_for_identity(),
            method.clone(),
            path,
            &identity,
        ))?;
        let fingerprint = Self::ssh_fingerprint(&public_key).with_context(Ctx::new(
            KindCtx::fingerprint_public_key(),
            method.clone(),
            path,
            &identity,
        ))?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .with_context(Ctx::new(
                KindCtx::system_clock_before_unix_epoch(),
                method.clone(),
                path,
                &identity,
            ))?
            .as_secs();
        let payload = Self::canonical_ssh_request(method.as_str(), path, timestamp, &body);
        let signature = Self::sign_ssh_payload(&identity, &payload).with_context(Ctx::new(
            KindCtx::sign_payload(),
            method.clone(),
            path,
            &identity,
        ))?;

        output::verbose(
            self.verbose,
            format!("Sending SSH-signed HTTPS request for {}", path),
        );

        let mut request = self
            .client
            .request(method.clone(), format!("{}{}", self.base_url, path))
            .header("X-Caution-SSH-Key-Fingerprint", fingerprint)
            .header("X-Caution-SSH-Timestamp", timestamp.to_string())
            .header("X-Caution-SSH-Signature", signature);

        if !body.is_empty() {
            request = request
                .header("Content-Type", "application/json")
                .body(body);
        }

        Ok(Some(request.send().await.with_context(Ctx::new(
            KindCtx::send_request(),
            method,
            path,
            &identity,
        ))?))
    }

    async fn fetch_app_via_ssh_https(
        &self,
        id: &str,
    ) -> std::result::Result<Option<App>, FetchAppViaSshHttpsError> {
        use FetchAppViaSshHttpsErrorCtx as Ctx;
        use FetchAppViaSshHttpsErrorKindCtx as KindCtx;

        let path = format!("/api/resources/{}", id);
        let Some(response) = self
            .ssh_signed_request(reqwest::Method::GET, &path, None)
            .await
            .with_context(Ctx::new(KindCtx::send_signed_request(), id, &path))?
        else {
            return Ok(None);
        };

        if response.status().is_success() {
            Ok(Some(response.json().await.with_context(Ctx::new(
                KindCtx::decode_response(),
                id,
                &path,
            ))?))
        } else {
            let status = response.status();
            let message = self.api_error_message(response).await;
            Err(FetchAppViaSshHttpsError {
                kind: FetchAppViaSshHttpsErrorKind::ApiStatus { status, message },
                id: id.to_string(),
                path: path.clone(),
                location: std::panic::Location::caller(),
                source: None,
            })
        }
    }

    async fn destroy_app_via_ssh_https(
        &self,
        id: &str,
        force_delete: bool,
    ) -> std::result::Result<bool, DestroyAppViaSshHttpsError> {
        use DestroyAppViaSshHttpsErrorCtx as Ctx;
        use DestroyAppViaSshHttpsErrorKindCtx as KindCtx;

        let path = if force_delete {
            format!("/api/resources/{}?force=true", id)
        } else {
            format!("/api/resources/{}", id)
        };
        let Some(response) = self
            .ssh_signed_request(reqwest::Method::DELETE, &path, None)
            .await
            .with_context(Ctx::new(
                KindCtx::send_signed_request(),
                id,
                &path,
                force_delete,
            ))?
        else {
            return Ok(false);
        };

        if response.status().is_success() {
            Ok(true)
        } else {
            let status = response.status();
            let message = self.api_error_message(response).await;
            Err(DestroyAppViaSshHttpsError {
                kind: DestroyAppViaSshHttpsErrorKind::ApiStatus { status, message },
                id: id.to_string(),
                path: path.clone(),
                force_delete,
                location: std::panic::Location::caller(),
                source: None,
            })
        }
    }

    fn check_git_repo(&self) -> Result<(), CheckGitRepoError> {
        use CheckGitRepoErrorCtx as Ctx;

        let output = Command::new("git")
            .args(["rev-parse", "--is-inside-work-tree"])
            .output()
            .with_context(Ctx::run_git_command())?;

        if !output.status.success() {
            return Err(CheckGitRepoError::NotGitRepo {
                location: std::panic::Location::caller(),
            });
        }

        Ok(())
    }

    fn set_git_remote(&self, git_url: &str) -> Result<(), SetGitRemoteError> {
        use SetGitRemoteErrorCtx as Ctx;

        let check_output = Command::new("git")
            .args(["remote", "get-url", "caution"])
            .output()
            .with_context(Ctx::check())?;

        if check_output.status.success() {
            Command::new("git")
                .args(["remote", "set-url", "caution", git_url])
                .output()
                .with_context(Ctx::update())?;

            output::success(format!("Updated git remote 'caution' to: {}", git_url));
        } else {
            Command::new("git")
                .args(["remote", "add", "caution", git_url])
                .output()
                .with_context(Ctx::add())?;

            output::success(format!("Added git remote 'caution': {}", git_url));
        }

        Ok(())
    }

    fn generate_config_hcl(source_url: &str, byoc: bool) -> String {
        let byoc_section = if byoc {
            r#"
caution {
  provider {
    type         = "aws"
    region       = "us-east-1"
    # vpc_id        = "vpc-xxxxxxxxx"
    # subnet_ids    = ["subnet-xxxxxxxxx"]
    # security_group_id = "sg-xxxxxxxxx"
  }
}
"#
        } else {
            ""
        };

        format!(
            r#"# Caution configuration - https://docs.caution.co/reference/caution-hcl/

enclave "default" {{
  build {{
    # containerfile = "Containerfile"   # defaults to repo-root Containerfile/Dockerfile
    # app_sources = ["{source_url}"]    # git URLs published in unsigned response metadata
    # cache       = true
  }}

  resources {{
    cpu       = 2
    memory_mb = 512
  }}

  network {{
    ingress {{
      cidr_ipv4 = "0.0.0.0/0"
      port      = 8080
    }}

    # http {{
    #   domain = "app.example.com"
    #   port   = 8080
    #   e2e_encryption {{
    #     enabled      = true
    #     cors_origins = ["https://app.example.com"]
    #     key_exchange = "x25519"
    #     allow_plaintext_fallback = false
    #   }}
    # }}
  }}

  # debug {{
  #   enabled  = true
  #   ssh_keys = ["ssh-ed25519 AAAA..."]
  # }}

  unit "default" {{
    command = "/app/myapp"
    # args = []
    # env = {{
    #   API_KEY = env::vault("API_KEY")   # using env::vault enables Locksmith secrets
    # }}
  }}
}}
{byoc_section}"#
        )
    }

    /// Return whether this call created `caution.hcl` in the current directory.
    fn create_config_file_if_needed(
        &self,
        byoc: bool,
    ) -> Result<bool, CreateConfigFileInDirIfNeededError> {
        use std::path::Path;

        self.create_config_file_in_dir_if_needed(Path::new("."), byoc)
    }

    /// Preserve existing configuration and return `true` only when a file was created.
    fn create_config_file_in_dir_if_needed(
        &self,
        dir: &Path,
        byoc: bool,
    ) -> Result<bool, CreateConfigFileInDirIfNeededError> {
        use CreateConfigFileInDirIfNeededErrorCtx as Ctx;

        let config_path = dir.join("caution.hcl");

        if config_path.exists() {
            output::verbose(
                self.verbose,
                "caution.hcl already exists, skipping creation",
            );
            return Ok(false);
        }

        let source_url = self
            .detect_source_url()
            .unwrap_or_else(|| "git@git.caution.co:public/repo.git".to_string());

        let hcl_content = Self::generate_config_hcl(&source_url, byoc);

        fs::write(&config_path, hcl_content).with_context(Ctx::write_config())?;

        output::success("\nCreated caution.hcl in current directory");
        output::status("Edit the unit \"default\" command to match your application");
        output::status(
            "Build file precedence: containerfile: -> repo-root Containerfile -> Dockerfile",
        );
        if byoc {
            output::status("Configure AWS deployment settings in the BYOC section");
        }
        output::status("Learn more: https://docs.caution.co/reference/caution-hcl/");

        Ok(true)
    }

    fn detect_source_url(&self) -> Option<String> {
        use std::process::Command;

        let output = Command::new("git")
            .args(["remote", "get-url", "origin"])
            .output()
            .ok()?;

        if !output.status.success() {
            return None;
        }

        let origin_url = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if origin_url.is_empty() {
            return None;
        }

        self.origin_to_archive_url(&origin_url)
    }

    fn origin_to_archive_url(&self, origin_url: &str) -> Option<String> {
        if origin_url.starts_with("git@") {
            let without_prefix = origin_url.strip_prefix("git@")?;
            let (host, path) = without_prefix.split_once(':')?;
            let path = path.trim_end_matches(".git");

            return Some(self.construct_archive_url(host, path));
        }

        if origin_url.starts_with("https://") || origin_url.starts_with("http://") {
            let url = url::Url::parse(origin_url).ok()?;
            let host = url.host_str()?;
            let path = url.path().trim_start_matches('/').trim_end_matches(".git");

            return Some(self.construct_archive_url(host, path));
        }

        None
    }

    fn construct_archive_url(&self, host: &str, path: &str) -> String {
        if host.contains("gitlab") {
            let repo_name = path.rsplit('/').next().unwrap_or("repo");
            format!(
                "https://{}/{}/-/archive/${{COMMIT}}/{}-${{COMMIT}}.tar.gz",
                host, path, repo_name
            )
        } else {
            format!("https://{}/{}/archive/${{COMMIT}}.tar.gz", host, path)
        }
    }

    fn git_url_to_archive_urls(
        &self,
        git_url: &str,
        commit: &str,
    ) -> Result<Vec<String>, GitUrlToArchiveUrlsError> {
        use GitUrlToArchiveUrlsErrorCtx as Ctx;

        // If the URL is already a direct archive URL, use it as-is
        if git_url.contains("/archive/")
            && (git_url.ends_with(".tar.gz") || git_url.ends_with(".tar"))
        {
            return Ok(vec![git_url.to_string()]);
        }

        // An explicit ssh:// URL signals the caller expects an authenticated
        // clone. Guessing at anonymous HTTP(S) archive endpoints for it just
        // wastes round trips on hosts that require auth, so skip straight to
        // the git-clone fallback instead.
        if git_url.starts_with("ssh://") {
            return Ok(vec![]);
        }

        let (host, path) = if git_url.starts_with("git@") {
            let without_prefix = git_url.strip_prefix("git@").ok_or_else(|| {
                GitUrlToArchiveUrlsError::InvalidUrlFormat {
                    location: std::panic::Location::caller(),
                }
            })?;
            let (host, path) = without_prefix.split_once(':').ok_or_else(|| {
                GitUrlToArchiveUrlsError::InvalidSSHFormat {
                    location: std::panic::Location::caller(),
                }
            })?;
            (host.to_string(), path.trim_end_matches(".git").to_string())
        } else if git_url.starts_with("https://") || git_url.starts_with("http://") {
            let url = url::Url::parse(git_url).with_context(Ctx::parse_url())?;
            let host = url
                .host_str()
                .ok_or_else(|| GitUrlToArchiveUrlsError::NoHost {
                    location: std::panic::Location::caller(),
                })?;
            let path = url.path().trim_start_matches('/').trim_end_matches(".git");
            (host.to_string(), path.to_string())
        } else {
            return Err(GitUrlToArchiveUrlsError::UnsupportedFormat {
                url: git_url.to_string(),
                location: std::panic::Location::caller(),
            });
        };

        let repo_name = path.rsplit('/').next().unwrap_or("repo");

        Ok(vec![
            format!("http://{}/{}/archive/{}.tar.gz", host, path, commit),
            format!("https://{}/{}/archive/{}.tar.gz", host, path, commit),
            format!(
                "http://{}/{}/-/archive/{}/{}-{}.tar.gz",
                host, path, commit, repo_name, commit
            ),
            format!(
                "https://{}/{}/-/archive/{}/{}-{}.tar.gz",
                host, path, commit, repo_name, commit
            ),
            format!("http://{}/{}/get/{}.tar.gz", host, path, commit),
            format!("https://{}/{}/get/{}.tar.gz", host, path, commit),
        ])
    }

    async fn signed_post<T: serde::Serialize>(
        &self,
        session_id: &str,
        path: &str,
        body: &T,
    ) -> Result<reqwest::Response, SignedPostError> {
        use SignedPostErrorCtx as Ctx;

        let body_json = serde_json::to_vec(body).with_context(Ctx::serialize_body())?;

        if !self.qr {
            output::status(signed_request_line("POST", path));
            output::status("\nData to be signed:");
            output::status(
                serde_json::to_string_pretty(body)
                    .with_context(Ctx::serialize_pretty())?
                    .to_string(),
            );
        }

        self.signed_request(session_id, path, reqwest::Method::POST, body_json)
            .await
            .with_context(Ctx::signed_request())
    }

    async fn signed_delete(
        &self,
        session_id: &str,
        path: &str,
    ) -> Result<reqwest::Response, SignedDeleteError> {
        use SignedDeleteErrorCtx as Ctx;

        if !self.qr {
            output::status("\nRequest to be signed:");
            output::status(format!("DELETE {}", path));
        }

        self.signed_request(session_id, path, reqwest::Method::DELETE, Vec::new())
            .await
            .with_context(Ctx::signed_request())
    }

    // Construct only after approval. reqwest's request timeout also covers body reads.
    fn signed_operation_request(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> reqwest::RequestBuilder {
        let request = self
            .client
            .request(method.clone(), [&self.base_url, path].concat());
        if method == reqwest::Method::POST && path == "/api/quorum-bundles/from-org-users" {
            request.timeout(Duration::from_secs(125))
        } else {
            request
        }
    }

    /// Cleared when dropped.
    fn wait_spinner(&self) -> Option<output::Spinner> {
        self.waiting
            .map(|message| output::Spinner::new(message, output::SpinnerStyle::Processing))
    }

    async fn signed_request(
        &self,
        session_id: &str,
        path: &str,
        method: reqwest::Method,
        body: Vec<u8>,
    ) -> Result<reqwest::Response, SignedRequestError> {
        use SignedRequestErrorCtx as Ctx;

        // An access token is the credential itself: the gateway waives the
        // passkey signature for token requests, and a token has no login
        // session to request a signing challenge with.
        if self.access_token().is_some() {
            output::verbose(self.verbose, "Sending token-authenticated request");
            let _waiting = self.wait_spinner();
            return self
                .signed_operation_request(method, path)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await
                .with_context(Ctx::send_request());
        }

        if self.qr {
            return auth::signed_request_qr(self, session_id, path, method, body)
                .await
                .with_context(Ctx::get_assertion());
        }

        let body_json = body;

        let body_hash = hex::encode(Sha256::digest(&body_json));
        let method_name = method.as_str();

        // The gateway nests /api routes, so the sign middleware sees paths with /api stripped
        let challenge_path = path.strip_prefix("/api").unwrap_or(path);

        output::verbose(
            self.verbose,
            format!(
                "Requesting FIDO2 sign challenge for {} {}",
                method_name, path
            ),
        );

        let sign_req = serde_json::json!({
            "method": method_name,
            "path": challenge_path,
            "body_hash": body_hash,
        });

        let response = self
            .client
            .post(format!("{}/auth/sign-request", self.base_url))
            .header("X-Session-ID", session_id)
            .json(&sign_req)
            .send()
            .await
            .with_context(Ctx::get_sign_challenge())?;

        if !response.status().is_success() {
            let error = response
                .text()
                .await
                .with_context(Ctx::get_sign_challenge())?;
            return Err(SignedRequestError::ChallengeFailure {
                error,
                location: std::panic::Location::caller(),
            });
        }

        let sign_resp: auth::Fido2SignResponse = response
            .json()
            .await
            .with_context(Ctx::parse_sign_response())?;
        output::verbose(self.verbose, "Got FIDO2 sign challenge");

        let login_resp = auth::LoginBeginResponse {
            public_key: sign_resp.public_key,
            session: sign_resp.challenge_id.clone(),
        };

        output::status("\nTap your security key to sign the request.");
        let assertion = auth::get_assertion(self, &login_resp, &self.base_url)
            .with_context(Ctx::get_assertion())?;

        let fido_response_b64 = general_purpose::URL_SAFE_NO_PAD.encode(&assertion.response_json);

        output::verbose(self.verbose, "Sending FIDO2-signed request");
        let _waiting = self.wait_spinner();

        let response = self
            .signed_operation_request(method, path)
            .header("X-Fido2-Challenge-Id", &sign_resp.challenge_id)
            .header("X-Fido2-Response", &fido_response_b64)
            .header("Content-Type", "application/json")
            .body(body_json)
            .send()
            .await
            .with_context(Ctx::send_request())?;

        Ok(response)
    }

    async fn join_capacity_waitlist(
        &self,
        email: &str,
        vcpus: Option<u32>,
    ) -> Result<(), JoinCapacityWaitlistError> {
        use JoinCapacityWaitlistErrorCtx as Ctx;

        let email = email.trim();
        if email.is_empty() {
            return Err(JoinCapacityWaitlistError::EmptyEmail {
                location: std::panic::Location::caller(),
            });
        }
        if email.contains('\n') || email.contains('\r') {
            return Err(JoinCapacityWaitlistError::InvalidEmail {
                location: std::panic::Location::caller(),
            });
        }
        if !email.contains('@') {
            return Err(JoinCapacityWaitlistError::NoAtSymbol {
                location: std::panic::Location::caller(),
            });
        }

        if let Some(vcpus) = vcpus
            && !(1..=46).contains(&vcpus)
        {
            return Err(JoinCapacityWaitlistError::InvalidVcpus {
                vcpus,
                location: std::panic::Location::caller(),
            });
        }

        let config = self
            .ensure_authenticated()
            .await
            .with_context(Ctx::ensure_authenticated())?;
        let org_id = auth::primary_organization_id(self, config.session_id())
            .await
            .with_context(Ctx::get_org_id())?;

        let response = self
            .client
            .post(format!(
                "{}/api/organizations/{}/fully-managed/waitlist",
                self.base_url, org_id
            ))
            .header("X-Session-ID", config.session_id())
            .json(&serde_json::json!({
                "email": email,
                "requested_enclave_vcpus": vcpus,
            }))
            .send()
            .await
            .with_context(Ctx::send_request())?;

        if !response.status().is_success() {
            let error = self.api_error_message(response).await;
            return Err(JoinCapacityWaitlistError::ApiFailure {
                error,
                location: std::panic::Location::caller(),
            });
        }

        let waitlist_response: CapacityWaitlistResponse =
            response.json().await.with_context(Ctx::parse_response())?;

        if waitlist_response.status == "already_waiting" {
            output::status(format!(
                "{} is already on the fully managed capacity waitlist.",
                email
            ));
        } else {
            output::success(format!(
                "{} has been added to the fully managed capacity waitlist.",
                email
            ));
        }

        Ok(())
    }

    async fn fetch_app(&self, id: &str) -> Result<App, FetchAppError> {
        use FetchAppErrorCtx as Ctx;

        let config = self
            .ensure_authenticated()
            .await
            .with_context(Ctx::ensure_authenticated())?;

        self.get_protected_json(
            &config.session_id,
            &format!("/api/resources/{}", id),
            "Failed to get app",
        )
        .await
        .with_context(Ctx::get_protected_json())
    }

    async fn get_current_app(&self) -> Result<App, GetCurrentAppError> {
        use GetCurrentAppErrorCtx as Ctx;

        let deployment = self
            .load_deployment()
            .with_context(Ctx::load_deployment())?;
        self.fetch_app(&deployment.resource_id)
            .await
            .with_context(Ctx::fetch_app())
    }

    async fn get_attestation_url(&self) -> Result<String, GetAttestationUrlError> {
        use GetAttestationUrlErrorCtx as Ctx;

        let app = self
            .get_current_app()
            .await
            .with_context(Ctx::get_current_app())?;
        crate::apps::crud::ensure_bare_target(self, &app)
            .await
            .with_context(Ctx::bare_target())?;

        match app.public_ip {
            Some(ref ip) if !ip.is_empty() => Ok(format!("http://{}/attestation", ip)),
            _ => Err(GetAttestationUrlError::NoPublicIp {
                location: std::panic::Location::caller(),
            }),
        }
    }

    fn get_cache_dir(&self) -> Result<PathBuf, GetCacheDirError> {
        if let Some(ref workdir) = self.workdir {
            return Ok(workdir.clone());
        }
        let cache_dir = dirs::home_dir()
            .ok_or_else(|| GetCacheDirError::HomeDir {
                location: std::panic::Location::caller(),
            })?
            .join(".cache/caution");
        Ok(cache_dir)
    }
}

fn resolve_procfile_build_command(
    content: &str,
    work_dir: &Path,
) -> Result<String, ResolveProcfileBuildCommandError> {
    use ResolveProcfileBuildCommandErrorCtx as Ctx;

    let mut build_command = None;
    let mut containerfile = None;

    for line in content.lines() {
        let line = line.trim();

        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim();
            let value = value.trim();

            match key {
                "build" => {
                    if value.is_empty() {
                        return Err(ResolveProcfileBuildCommandError::EmptyBuildCommand {
                            location: std::panic::Location::caller(),
                        });
                    }
                    build_command = Some(value.to_string());
                }
                "containerfile" => {
                    if value.is_empty() {
                        return Err(ResolveProcfileBuildCommandError::EmptyContainerfile {
                            location: std::panic::Location::caller(),
                        });
                    }
                    containerfile = Some(value.to_string());
                }
                _ => {}
            }
        }
    }

    let containerfile = if !has_explicit_build_command(build_command.as_deref()) {
        match containerfile.as_deref() {
            Some(containerfile) => {
                let containerfile = validate_explicit_containerfile_path(containerfile)
                    .with_context(Ctx::invalid_containerfile())?;
                if !work_dir.join(&containerfile).is_file() {
                    return Err(ResolveProcfileBuildCommandError::MissingContainerfile {
                        path: containerfile,
                        location: std::panic::Location::caller(),
                    });
                }
                Some(containerfile)
            }
            None => None,
        }
    } else {
        None
    };

    Ok(resolve_build_command_in_dir(
        build_command.as_deref(),
        containerfile.as_deref(),
        work_dir,
    ))
}

fn resolve_local_build_command_from_dir(
    work_dir: &Path,
    allow_missing_procfile: bool,
) -> Result<String, ResolveLocalBuildCommandFromDirError> {
    use ResolveLocalBuildCommandFromDirErrorCtx as Ctx;

    let config_path = work_dir.join("caution.hcl");
    let procfile_path = work_dir.join("Procfile");
    let has_containerfile = work_dir.join("Containerfile").is_file();
    let has_dockerfile = work_dir.join("Dockerfile").is_file();

    if config_path.exists() {
        let content = fs::read_to_string(&config_path).with_context(Ctx::read_caution_hcl())?;
        let config = caution_config::ConfigurationFile::from_str(&content)
            .with_context(Ctx::parse_caution_hcl())?;
        let containerfile = config
            .enclave
            .and_then(|e| e.into_iter().next().map(|(_, v)| v))
            .and_then(|e| e.build)
            .and_then(|b| b.containerfile);

        if let Some(ref cf) = containerfile {
            let cf = validate_explicit_containerfile_path(cf)
                .with_context(Ctx::invalid_containerfile())?;
            if !work_dir.join(&cf).is_file() {
                return Err(ResolveLocalBuildCommandFromDirError::MissingContainerfile {
                    path: cf,
                    location: std::panic::Location::caller(),
                });
            }
        }

        return Ok(resolve_build_command_in_dir(
            None,
            containerfile.as_deref(),
            work_dir,
        ));
    }

    if procfile_path.exists() {
        let content = fs::read_to_string(&procfile_path).with_context(Ctx::read_procfile())?;
        return resolve_procfile_build_command(&content, work_dir)
            .with_context(Ctx::procfile_resolve());
    }

    if !allow_missing_procfile {
        return Err(ResolveLocalBuildCommandFromDirError::NoConfigFound {
            location: std::panic::Location::caller(),
        });
    }

    if has_containerfile || has_dockerfile {
        return Ok(resolve_build_command_in_dir(None, None, work_dir));
    }

    Ok("echo 'Please configure your configuration file'".to_string())
}

/// `--qr` is global, so it parses on every subcommand. It only means something
/// for flows that authenticate an existing credential (signing, login);
/// registration creates one and has no cross-device path.
fn validate_global_qr(command: &Commands, qr: bool) -> Result<(), RunError> {
    if qr && matches!(command, Commands::Register { .. }) {
        return Err(RunError::ArgValidation {
            detail: "--qr is not supported for register: creating a credential requires a local authenticator. Register on this device, then use --qr for login and deploys.",
            location: std::panic::Location::caller(),
        });
    }
    Ok(())
}

#[tracing::instrument(skip_all, err)]
fn validate_retirement_target(command: &Commands) -> Result<(), RunError> {
    if matches!(command, Commands::RetireEnvironment { environment } if environment.is_nil()) {
        return Err(RunError::ArgValidation {
            detail: "Select a non-nil registered v2 environment UUID",
            location: std::panic::Location::caller(),
        });
    }
    Ok(())
}

/// Commands that work without the selected Platform, or verify it. A CLI below
/// the advertised minimum only warns for these, so a Platform can't stop its own
/// verifier or local tooling.
fn runs_without_platform(command: &Commands) -> bool {
    matches!(
        command,
        Commands::Verify { .. }
            | Commands::Cache { .. }
            | Commands::Apps {
                command: AppCommands::MigrateProcfile(_)
            }
            | Commands::Secret {
                command: SecretCommands::Keygen { .. }
                    | SecretCommands::Inspect(_)
                    | SecretCommands::Trust(_)
                    | SecretCommands::Encrypt { .. }
            }
    )
}

pub async fn run() -> Result<(), RunError> {
    run_cli(parse_cli()).await
}

/// Run the binary with the parsed verbosity setting available for error reporting.
pub fn run_and_report() -> std::pin::Pin<Box<dyn Future<Output = std::process::ExitCode>>> {
    // Keep the full command tree out of the binary's Tokio main future layout.
    // Inlining that layout can exceed rustc's default query depth on macOS.
    Box::pin(report_cli_result())
}

/// Parse arguments, naming the replacement for any removed flag before exiting.
fn parse_cli() -> Cli {
    Cli::try_parse().unwrap_or_else(|mut error| {
        quorum_init::hint_removed_flags(&mut error);
        error.exit();
    })
}

async fn report_cli_result() -> std::process::ExitCode {
    let cli = parse_cli();
    let verbose = cli.verbose;
    match run_cli(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            output::report_error(&error, verbose);
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run_cli(mut cli: Cli) -> Result<(), RunError> {
    use RunErrorCtx as Ctx;

    output::verbose(cli.verbose, format!("API CLI v{}", env_notice::BUILD_ID));
    output::verbose(cli.verbose, format!("Gateway URL: {}", cli.url));
    output::verbose(cli.verbose, format!("Command: {:?}", cli.command));

    validate_global_qr(&cli.command, cli.qr)?;
    validate_retirement_target(&cli.command)?;
    // Reject invalid holder counts before discovery or even a version check.
    if let Commands::Secret {
        command: SecretCommands::Init(options),
    } = &mut cli.command
    {
        options.prepare().with_context(Ctx::command_dispatch())?;
    }

    // Inspect saved trust without discovery, update checks, or creating config directories.
    if let Commands::Verify {
        service: Some(service),
        print_policy,
        print_path,
        ..
    } = &cli.command
        && (*print_policy || *print_path)
    {
        let field = if *print_policy {
            service_trust::SavedField::Policy
        } else {
            service_trust::SavedField::Path
        };
        return service_trust::print_saved(&cli.url, *service, field)
            .with_context(Ctx::command_dispatch());
    }

    // Refuse before dependency checks or API client initialization can touch state.
    if let Commands::Teardown { options } = &cli.command {
        options.validate().with_context(Ctx::command_dispatch())?;
        let client = ApiClient::new(&cli.url, cli.verbose, cli.qr, cli.workdir.clone())
            .with_context(Ctx::api_client_init())?;
        return byoc::teardown::run(&client, options)
            .await
            .with_context(Ctx::command_dispatch());
    }

    // Local diagnostic: needs no API client, so it stays reachable when the
    // config directory is unavailable.
    if matches!(cli.command, Commands::Environment) {
        env_notice::print_report(cli.verbose);
        return Ok(());
    }

    // Local validation: parse caution.hcl and exit. Like `caution environment`
    // this needs no API client, session, or Docker, and it writes nothing.
    if matches!(
        &cli.command,
        Commands::Apps {
            command: AppCommands::Build { lint: true, .. }
        }
    ) {
        read_local_config_in(Path::new(".")).with_context(Ctx::command_dispatch())?;
        output::success("✓ caution.hcl is valid");
        return Ok(());
    }

    env_notice::gate(cli.verbose);

    match update_check::check(&cli.url, cli.verbose).await {
        update_check::Verdict::Current => {}
        update_check::Verdict::UpdateAvailable { latest } => output::warning(format!(
            "Newer Caution CLI available ({latest}, you have {}). {CLI_UPGRADE_HINT}",
            env!("CARGO_PKG_VERSION")
        )),
        update_check::Verdict::Unsupported { minimum } if runs_without_platform(&cli.command) => {
            output::warning(format!(
                "This Caution CLI ({}) is no longer supported; minimum is {minimum}. {CLI_UPGRADE_HINT}",
                env!("CARGO_PKG_VERSION")
            ))
        }
        update_check::Verdict::Unsupported { minimum } => {
            return Err(RunError::UnsupportedCliVersion {
                current: env!("CARGO_PKG_VERSION"),
                minimum: minimum.to_string(),
                location: std::panic::Location::caller(),
            });
        }
    }

    if !matches!(
        &cli.command,
        Commands::Secret {
            command: SecretCommands::Inspect(_) | SecretCommands::Trust(_)
        }
    ) && let Err(e) = check_dependencies(cli.verbose)
    {
        output::error(format!("Dependency check failed: {}", e));
        return Err(RunError::DependencyCheck {
            location: std::panic::Location::caller(),
            source: e.into(),
        });
    }

    match &cli.command {
        Commands::Register { .. } | Commands::Login { .. } => {
            if let Err(e) = check_gateway_connectivity(&cli.url, cli.verbose).await {
                output::error("Pre-flight check failed");
                return Err(RunError::GatewayConnectivity {
                    location: std::panic::Location::caller(),
                    source: e.into(),
                });
            }
        }
        _ => {}
    }

    output::verbose(cli.verbose, "Initializing API client...");
    let client = ApiClient::new(&cli.url, cli.verbose, cli.qr, cli.workdir.clone())
        .with_context(Ctx::api_client_init())?;
    output::verbose(cli.verbose, "API client ready");

    match cli.command {
        Commands::Register {
            invite_code,
            username,
        } => {
            let username = auth::resolve_register_username(
                username,
                std::io::IsTerminal::is_terminal(&std::io::stdin()),
                &mut std::io::stdin().lock(),
            )
            .with_context(Ctx::command_dispatch())?;
            auth::register(&client, &invite_code, &username)
                .await
                .with_context(Ctx::command_dispatch())?;
        }
        Commands::Login { qr, username } => {
            if qr {
                auth::login_qr(&client, username.as_deref())
                    .await
                    .with_context(Ctx::command_dispatch())?;
            } else {
                auth::login(&client, username)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
        }
        // Handled before API client initialization
        Commands::Environment => {}
        Commands::Logout => {
            auth::logout(&client)
                .await
                .with_context(Ctx::command_dispatch())?;
        }
        Commands::Account { command } => match command {
            AccountCommands::Id => {
                auth::print_account_id(&client)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
        },
        Commands::Init {
            bring_your_own_cloud,
            platform,
            name,
            region,
            local,
            vpc_id,
            subnet_ids,
            config,
            yes,
            share_with,
            byoc_environment,
        } => {
            if bring_your_own_cloud && platform != "aws" {
                return Err(RunError::ArgValidation {
                    detail: "Only --platform aws is currently supported for bring-your-own-compute deployments",
                    location: std::panic::Location::caller(),
                });
            }
            byoc::init(
                &client,
                bring_your_own_cloud,
                name,
                region,
                byoc::ByocInitOptions {
                    local,
                    vpc: byoc::VpcSelection { vpc_id, subnet_ids },
                    yes,
                    share_with,
                    environment: byoc_environment,
                },
                config,
            )
            .await
            .with_context(Ctx::command_dispatch())?;
        }
        Commands::Destroy {
            id,
            force,
            force_delete,
            this_is_a_ci_machine,
        } => {
            apps::crud::destroy(&client, Some(id), force, force_delete, this_is_a_ci_machine)
                .await
                .with_context(Ctx::command_dispatch())?;
        }
        Commands::Teardown { options } => {
            byoc::teardown::run(&client, &options)
                .await
                .with_context(Ctx::command_dispatch())?;
        }
        Commands::RetireEnvironment { environment } => {
            byoc::retire_environment(&client, &environment)
                .await
                .with_context(Ctx::command_dispatch())?;
        }
        Commands::Verify {
            service,
            print_policy: _,
            print_path: _,
            attestation_url,
            deployment,
            from_local,
            from_tarball,
            app_source_url,
            pcrs,
            no_cache,
            save_pcrs,
            inspect_attestation,
        } => {
            if let Some(service) = service {
                service_trust::run(&client, service, no_cache)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            } else {
                let (attestation_url, trust_path, candidate) = match deployment {
                    Some(deployment) => {
                        // Only a verification that rebuilds from this checkout
                        // needs the checkout to be at the deployment's commit.
                        let rebuilds_checkout = from_tarball.is_none()
                            && app_source_url.is_none()
                            && pcrs.is_none()
                            && !inspect_attestation;
                        let target = apps::crud::prepare_deployment_verify(
                            &client,
                            &deployment,
                            rebuilds_checkout,
                        )
                        .await
                        .with_context(Ctx::command_dispatch())?;
                        (
                            Some(target.attestation_url),
                            target.trust_path,
                            target.candidate,
                        )
                    }
                    None => (attestation_url, verify::trusted_hashes_path(None), false),
                };
                verify::verify(
                    &client,
                    attestation_url,
                    from_local,
                    from_tarball,
                    app_source_url,
                    pcrs,
                    no_cache,
                    save_pcrs,
                    inspect_attestation,
                    trust_path,
                    candidate,
                )
                .await
                .with_context(Ctx::command_dispatch())?;
            }
        }
        Commands::Apps { command } => match command {
            AppCommands::Create { name } => {
                apps::crud::create(&client, name)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            AppCommands::Sync { app_id } => {
                apps::sync::run(&client, app_id)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            AppCommands::List { all } => {
                apps::crud::list(&client, all)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            AppCommands::Get {
                id,
                deployment,
                this_is_a_ci_machine,
            } => match deployment {
                Some(deployment) => {
                    apps::crud::get_deployment(&client, id, &deployment, this_is_a_ci_machine)
                        .await
                        .with_context(Ctx::command_dispatch())?;
                }
                None => {
                    apps::crud::get(&client, id, this_is_a_ci_machine)
                        .await
                        .with_context(Ctx::command_dispatch())?;
                }
            },
            AppCommands::Destroy {
                id,
                deployment,
                force,
                force_delete,
                this_is_a_ci_machine,
            } => match deployment {
                Some(deployment) => {
                    apps::crud::destroy_deployment(
                        &client,
                        id,
                        &deployment,
                        force,
                        this_is_a_ci_machine,
                    )
                    .await
                    .with_context(Ctx::command_dispatch())?;
                }
                None => {
                    apps::crud::destroy(&client, id, force, force_delete, this_is_a_ci_machine)
                        .await
                        .with_context(Ctx::command_dispatch())?;
                }
            },
            AppCommands::Switch {
                id,
                deployment,
                force,
            } => {
                apps::crud::switch(&client, id, &deployment, force)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            // `--lint` returns before the API client is created; only real
            // builds reach this arm.
            AppCommands::Build { no_cache, .. } => {
                verify::build_local(&client, no_cache)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            AppCommands::Rename { name, id } => {
                apps::crud::rename(&client, id, name)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            AppCommands::DownloadEif(args) => {
                apps::download_eif::download_eif(&client, &args)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            AppCommands::MigrateProcfile(args) => {
                apps::migrate_procfile::migrate_procfile(&client, &args)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
        },
        Commands::SshKeys { command } => match command {
            SshKeyCommands::Add {
                key_file,
                from_agent,
                key,
                name,
            } => {
                ssh_keys::add(&client, key_file, from_agent, key, name)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            SshKeyCommands::List => {
                ssh_keys::list(&client)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            SshKeyCommands::Remove { fingerprint } => {
                ssh_keys::remove(&client, &fingerprint)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
        },
        Commands::PgpKeys { command } => match command {
            PgpKeyCommands::Add { key_file, name } => {
                pgp_keys::add(&client, key_file, name)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            PgpKeyCommands::List => {
                pgp_keys::list(&client)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            PgpKeyCommands::Remove { fingerprint } => {
                pgp_keys::remove(&client, &fingerprint)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
        },
        Commands::Cache { command } => match command {
            CacheCommands::Path => {
                cache::path(&client).with_context(Ctx::command_dispatch())?;
            }
            CacheCommands::Size => {
                cache::size(&client).with_context(Ctx::command_dispatch())?;
            }
            CacheCommands::List => {
                cache::list(&client).with_context(Ctx::command_dispatch())?;
            }
            CacheCommands::Destroy { force } => {
                cache::destroy(&client, force).with_context(Ctx::command_dispatch())?;
            }
        },
        Commands::Credentials { command } => match command {
            CredentialCommands::Add {
                platform,
                name,
                default,
                region,
            } => {
                credentials::add(&client, platform, name, default, region)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            CredentialCommands::List => {
                credentials::list(&client)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            CredentialCommands::Remove { id, force } => {
                credentials::remove(&client, &id, force)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            CredentialCommands::SetDefault { id } => {
                credentials::set_default(&client, &id)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
        },
        Commands::Capacity { command } => match command {
            CapacityCommands::Waitlist { email, vcpus } => {
                client
                    .join_capacity_waitlist(&email, vcpus)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
        },
        Commands::Secret { command } => match command {
            SecretCommands::Keygen {
                output,
                private_keyring,
                name,
                email,
                force,
                shoot_self_in_foot,
            } => {
                secrets::keygen(
                    output,
                    private_keyring,
                    name,
                    email,
                    force,
                    shoot_self_in_foot,
                )
                .with_context(Ctx::command_dispatch())?;
            }
            SecretCommands::Inspect(options) => {
                quorum_inspect::run(&client, options)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            SecretCommands::Trust(options) => {
                quorum_trust::run(&client, options).with_context(Ctx::command_dispatch())?;
            }
            SecretCommands::ImportLegacy(options) => {
                quorum_legacy::run(&client, options)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            SecretCommands::Init(options) => {
                quorum_init::run(&client, options)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            SecretCommands::Upload(options) => {
                quorum_upload::run(&client, options)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            SecretCommands::Encrypt {
                keys,
                env_file,
                bundle,
                secrets_dir,
                allow_legacy,
            } => {
                secrets::encrypt(&client, keys, env_file, bundle, secrets_dir, allow_legacy)
                    .with_context(Ctx::command_dispatch())?;
            }
            SecretCommands::Rename { id, name } => {
                secrets::rename(&client, id, name)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
            SecretCommands::Label { command } => match command {
                LabelCommands::Set { id, labels } => {
                    secrets::label_set(&client, id, labels)
                        .await
                        .with_context(Ctx::command_dispatch())?;
                }
                LabelCommands::Remove { id, keys } => {
                    secrets::label_remove(&client, id, keys)
                        .await
                        .with_context(Ctx::command_dispatch())?;
                }
            },
            SecretCommands::SendShard {
                release,
                app,
                deployment,
                bundle,
                keyring,
            } => {
                secrets::send_shard(&client, app, deployment, bundle, keyring, release)
                    .await
                    .with_context(Ctx::command_dispatch())?;
            }
        },
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    pub(crate) mod passkey_bundle {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/passkey_bundle.rs"
        ));
    }
    pub(crate) mod hybrid {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/hybrid.rs"
        ));
    }

    pub(crate) mod http_fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/http_fixture.rs"
        ));
    }

    use super::openpgp;
    use super::verify::{
        ARCHIVE_PREFLIGHT_ATTEMPTS, ArchivePreflightStatus, MAX_ATTESTATION_RESPONSE_BYTES,
        TlsConnection, TlsExpectation, TrustedHashes, TrustedTls,
        append_attestation_response_chunk, attestation_inspection_json, attestation_user_data,
        classify_app_source_refs, classify_archive_preflight, configured_enclave,
        display_user_data, dns_answer_is_absent, dns_contains_deployment_ip, git_command,
        measured_build_cache_key, persist_trusted_hashes, persist_trusted_hashes_with_backup,
        preflight_archive_urls, reproduction_uses_steve, resolve_reproduction_e2e_mode,
        tls_connection, tls_expectation_from_config, validate_attested_tls,
        verify_deprecation_warnings,
    };
    use super::{
        AccountCommands, ApiClient, AppCommands, Cli, Commands,
        CurrentBuilderFrameworkSourceErrorKind, PgpKeyCommands, PublicBuildInputs, RunError,
        deployment_target_summary, inspect_checkout_link, linked_checkout_error,
        prepare_pgp_public_key_for_upload, push_next_steps_lines,
        resolve_local_build_command_from_dir, resolve_procfile_build_command,
        runs_without_platform, signed_request_line, validate_global_qr,
    };
    use caution_config::{ConfigurationFile, E2eEncryption, E2eMode};
    use clap::Parser;
    use openpgp::cert::prelude::*;
    use openpgp::serialize::SerializeInto;
    use sha2::Digest;
    use std::collections::HashMap;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::{Path, PathBuf};
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn current_builder_source_prefers_builder_commit_and_fixed_repository() {
        let inputs: PublicBuildInputs = serde_json::from_value(serde_json::json!({
            "platform": {"commit": "1111111111111111111111111111111111111111"},
            "builder": {
                "commit": " ABCDEF0123456789ABCDEF0123456789ABCDEF01 ",
                "repo": "https://untrusted.example/attacker-controlled"
            }
        }))
        .unwrap();

        let (commit, source) = inputs
            .framework_source("https://api.example/build-inputs")
            .unwrap();

        assert_eq!(commit, "abcdef0123456789abcdef0123456789abcdef01");
        assert_eq!(
            source,
            enclave_builder::pin_archive_url_to_commit(enclave_builder::FRAMEWORK_SOURCE, &commit)
        );
    }

    #[test]
    fn current_builder_source_does_not_require_legacy_platform_with_builder() {
        let inputs: PublicBuildInputs = serde_json::from_value(serde_json::json!({
            "builder": {"commit": "2222222222222222222222222222222222222222"}
        }))
        .unwrap();

        let (commit, source) = inputs
            .framework_source("https://api.example/build-inputs")
            .unwrap();

        assert_eq!(commit, "2222222222222222222222222222222222222222");
        assert_eq!(
            source,
            enclave_builder::pin_archive_url_to_commit(enclave_builder::FRAMEWORK_SOURCE, &commit)
        );
    }

    #[test]
    fn current_builder_source_without_builder_pins_legacy_repository() {
        let inputs: PublicBuildInputs = serde_json::from_value(serde_json::json!({
            "platform": {"commit": " ABCDEF0123456789ABCDEF0123456789ABCDEF01 "}
        }))
        .unwrap();

        let (commit, source) = inputs
            .framework_source("https://api.example/build-inputs")
            .unwrap();

        assert_eq!(commit, "abcdef0123456789abcdef0123456789abcdef01");
        assert_eq!(
            source,
            "https://git.caution.co/public/platform/archive/abcdef0123456789abcdef0123456789abcdef01.tar.gz"
        );
    }

    #[test]
    fn current_builder_source_rejects_invalid_builder_commits_without_downgrade() {
        for commit in [
            "",
            "main",
            "111111111111111111111111111111111111111",
            "11111111111111111111111111111111111111111",
            "gggggggggggggggggggggggggggggggggggggggg",
            "111111111111111111111111111111111111111/",
        ] {
            let inputs: PublicBuildInputs = serde_json::from_value(serde_json::json!({
                "platform": {"commit": "1111111111111111111111111111111111111111"},
                "builder": {"commit": commit}
            }))
            .unwrap();

            let error = inputs
                .framework_source("https://api.example/build-inputs")
                .expect_err("an invalid builder commit must not downgrade to Platform");

            assert!(matches!(
                error.kind,
                CurrentBuilderFrameworkSourceErrorKind::PinFrameworkSource
            ));
        }
    }

    #[test]
    fn current_builder_source_rejects_malformed_builder_without_downgrade() {
        for builder in [
            serde_json::json!(null),
            serde_json::json!({}),
            serde_json::json!({"repo": "https://git.caution.co/public/enclave-builder"}),
            serde_json::json!({"commit": null}),
            serde_json::json!({"commit": 123}),
            serde_json::json!("not-an-object"),
            serde_json::json!([]),
            serde_json::json!(["2222222222222222222222222222222222222222"]),
        ] {
            let result = serde_json::from_value::<PublicBuildInputs>(serde_json::json!({
                "platform": {"commit": "1111111111111111111111111111111111111111"},
                "builder": builder
            }));

            assert!(
                result.is_err(),
                "a present malformed builder must fail closed"
            );
        }
    }

    #[test]
    fn current_builder_source_rejects_invalid_legacy_commits() {
        for commit in [
            "",
            "main",
            "111111111111111111111111111111111111111",
            "11111111111111111111111111111111111111111",
            "gggggggggggggggggggggggggggggggggggggggg",
            "111111111111111111111111111111111111111/",
        ] {
            let inputs: PublicBuildInputs = serde_json::from_value(serde_json::json!({
                "platform": {"commit": commit}
            }))
            .unwrap();

            let error = inputs
                .framework_source("https://api.example/build-inputs")
                .expect_err("legacy commits must also be validated before pinning");

            assert!(matches!(
                error.kind,
                CurrentBuilderFrameworkSourceErrorKind::PinFrameworkSource
            ));
        }
    }

    #[test]
    fn current_builder_source_requires_a_legacy_platform_when_builder_absent() {
        for payload in [serde_json::json!({}), serde_json::json!({"platform": null})] {
            let inputs: PublicBuildInputs = serde_json::from_value(payload).unwrap();
            let error = inputs
                .framework_source("https://api.example/build-inputs")
                .expect_err("an absent builder requires a legacy Platform commit");

            assert!(matches!(
                error.kind,
                CurrentBuilderFrameworkSourceErrorKind::MissingPlatformCommit
            ));
        }
        for platform in [
            serde_json::json!({}),
            serde_json::json!({"commit": null}),
            serde_json::json!({"commit": 123}),
        ] {
            assert!(
                serde_json::from_value::<PublicBuildInputs>(serde_json::json!({
                    "platform": platform
                }))
                .is_err()
            );
        }
    }

    #[test]
    fn the_signed_request_line_names_the_method_and_the_path_without_api() {
        assert_eq!(
            signed_request_line("POST", "/api/resources/a/deployments/b/switch"),
            "POST /resources/a/deployments/b/switch"
        );
        assert_eq!(signed_request_line("POST", "/other"), "POST /other");
    }

    #[test]
    fn reproduction_e2e_mode_preserves_explicit_config_and_manifest_fallback() {
        let config = |enabled, mode| E2eEncryption {
            enabled,
            mode,
            cors_origins: None,
            key_exchange: None,
            allow_plaintext_fallback: None,
        };
        let disabled = config(Some(false), None);
        let legacy_steve = config(Some(true), None);
        let steve = config(None, Some(E2eMode::Steve));
        let tls = config(None, Some(E2eMode::Tls));
        let unspecified = config(None, None);

        assert_eq!(
            resolve_reproduction_e2e_mode(None, true),
            Some(E2eMode::Steve)
        );
        assert_eq!(
            resolve_reproduction_e2e_mode(Some(&unspecified), true),
            Some(E2eMode::Steve)
        );
        assert_eq!(resolve_reproduction_e2e_mode(Some(&disabled), true), None);
        assert_eq!(
            resolve_reproduction_e2e_mode(Some(&steve), false),
            Some(E2eMode::Steve)
        );
        assert_eq!(
            resolve_reproduction_e2e_mode(Some(&legacy_steve), false),
            Some(E2eMode::Steve)
        );
        assert_eq!(
            resolve_reproduction_e2e_mode(Some(&tls), true),
            Some(E2eMode::Tls)
        );
    }

    #[test]
    fn only_platform_commands_are_blocked_below_the_minimum() {
        let local = |args: &[&str]| {
            let cli = Cli::try_parse_from(args).unwrap();
            runs_without_platform(&cli.command)
        };
        assert!(local(&["caution", "verify"]));
        assert!(local(&["caution", "cache", "size"]));
        assert!(local(&[
            "caution", "secret", "inspect", "--bundle", "b.json"
        ]));
        assert!(!local(&["caution", "apps", "list"]));
        assert!(!local(&["caution", "logout"]));
    }

    #[test]
    fn unsupported_cli_points_to_standalone_public_source() {
        let message = RunError::UnsupportedCliVersion {
            current: "0.2.4",
            minimum: "0.2.5".to_string(),
            location: std::panic::Location::caller(),
        }
        .to_string();
        assert!(message.contains("minimum is 0.2.5"));
        assert!(message.contains(super::CLI_UPGRADE_HINT));
        assert!(message.contains("git clone https://git.caution.co/public/cli.git caution-cli"));
        assert!(message.contains("make -C caution-cli build"));
        assert!(message.contains("make -C caution-cli install-cli"));
        assert!(!message.contains("git pull"));
    }

    #[test]
    fn environment_parses_with_alias() {
        for name in ["environment", "env"] {
            let cli = Cli::try_parse_from(["caution", name]).unwrap();
            assert!(matches!(cli.command, Commands::Environment));
        }
    }

    #[test]
    fn verify_defaults_to_local_source_and_rejects_selector_conflicts() {
        let cli = Cli::try_parse_from(["caution", "verify"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Verify {
                from_local: false,
                from_tarball: None,
                app_source_url: None,
                pcrs: None,
                ..
            }
        ));

        let selectors = [
            ("--from-local", None),
            ("--from-tarball", Some("source.tar.gz")),
            ("--app-source-url", Some("https://example.com/app.git")),
            ("--pcrs", Some("pcrs.txt")),
        ];
        for (left_index, left) in selectors.iter().enumerate() {
            for right in selectors.iter().skip(left_index + 1) {
                let mut args = vec!["caution", "verify", left.0];
                args.extend(left.1);
                args.push(right.0);
                args.extend(right.1);
                assert_eq!(
                    Cli::try_parse_from(args).err().unwrap().kind(),
                    clap::error::ErrorKind::ArgumentConflict
                );
            }
        }
    }

    #[test]
    fn inspect_attestation_rejects_verification_only_options() {
        for option in [
            vec!["--from-local"],
            vec!["--from-tarball", "source.tar.gz"],
            vec!["--app-source-url", "https://example.com/app.git"],
            vec!["--pcrs", "pcrs.txt"],
            vec!["--no-cache"],
            vec!["--save-pcrs"],
        ] {
            let mut args = vec!["caution", "verify", "--inspect-attestation"];
            args.extend(option);
            assert_eq!(
                Cli::try_parse_from(args).err().unwrap().kind(),
                clap::error::ErrorKind::ArgumentConflict
            );
        }

        let cli = Cli::try_parse_from([
            "caution",
            "verify",
            "--inspect-attestation",
            "--attestation-url",
            "https://app.example.com/attestation",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Verify {
                inspect_attestation: true,
                ..
            }
        ));
    }

    #[test]
    fn send_shard_accepts_a_deployment() {
        let cli = Cli::try_parse_from(["caution", "secret", "send-shard", "-d", "d2"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Secret {
                command: super::SecretCommands::SendShard {
                    deployment: Some(ref d),
                    ..
                }
            } if d == "d2"
        ));
    }

    #[test]
    fn apps_list_accepts_all() {
        assert!(matches!(
            Cli::try_parse_from(["caution", "apps", "list", "-a"])
                .unwrap()
                .command,
            Commands::Apps {
                command: AppCommands::List { all: true }
            }
        ));
        assert!(matches!(
            Cli::try_parse_from(["caution", "apps", "list"])
                .unwrap()
                .command,
            Commands::Apps {
                command: AppCommands::List { all: false }
            }
        ));
    }

    #[test]
    fn apps_create_accepts_name() {
        assert!(matches!(
            Cli::try_parse_from(["caution", "apps", "create", "--name", "my-app"])
                .unwrap()
                .command,
            Commands::Apps {
                command: AppCommands::Create { name: Some(ref n) }
            } if n == "my-app"
        ));
        assert!(matches!(
            Cli::try_parse_from(["caution", "apps", "create"])
                .unwrap()
                .command,
            Commands::Apps {
                command: AppCommands::Create { name: None }
            }
        ));
    }

    #[test]
    fn deployment_flags_parse() {
        let cli = Cli::try_parse_from(["caution", "verify", "-d", "d2"]).unwrap();
        assert!(
            matches!(cli.command, Commands::Verify { deployment: Some(ref d), .. } if d == "d2")
        );
        let cli = Cli::try_parse_from(["caution", "apps", "switch", "-d", "d2"]).unwrap();
        assert!(
            matches!(cli.command, Commands::Apps { command: AppCommands::Switch { ref deployment, .. } } if deployment == "d2")
        );
        let cli = Cli::try_parse_from([
            "caution",
            "apps",
            "destroy",
            "-d",
            "d2",
            "--this-is-a-ci-machine",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Apps {
                command: AppCommands::Destroy {
                    deployment: Some(_),
                    this_is_a_ci_machine: true,
                    ..
                }
            }
        ));
        let cli = Cli::try_parse_from([
            "caution",
            "apps",
            "get",
            "-d",
            "d2",
            "--this-is-a-ci-machine",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Commands::Apps {
                command: AppCommands::Get {
                    deployment: Some(_),
                    this_is_a_ci_machine: true,
                    ..
                }
            }
        ));
        assert!(
            Cli::try_parse_from(["caution", "apps", "destroy", "-d", "d2", "--force-delete"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["caution", "apps", "switch"]).is_err());
        // A deployment's endpoint comes from the platform, never from a URL flag.
        assert!(
            Cli::try_parse_from([
                "caution",
                "verify",
                "-d",
                "d2",
                "--attestation-url",
                "https://app.example.com/attestation",
            ])
            .is_err()
        );
        // The bare forms keep working.
        let cli = Cli::try_parse_from(["caution", "verify"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Verify {
                deployment: None,
                ..
            }
        ));
        let cli = Cli::try_parse_from(["caution", "apps", "destroy", "--force-delete"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Apps {
                command: AppCommands::Destroy {
                    deployment: None,
                    force_delete: true,
                    ..
                }
            }
        ));
    }

    #[test]
    fn verify_legacy_flags_have_concise_warnings() {
        assert!(verify_deprecation_warnings(false, false).is_empty());
        assert_eq!(
            verify_deprecation_warnings(true, true),
            vec![
                "--from-local is deprecated; local source is now the default",
                "--save-pcrs is deprecated; trusted state is now saved automatically",
            ]
        );
    }

    fn config_with_e2e(
        body: &str,
        domain: Option<&str>,
    ) -> Result<ConfigurationFile, caution_config::FromStrError> {
        let domain = domain
            .map(|domain| format!("domain = \"{domain}\""))
            .unwrap_or_default();
        ConfigurationFile::from_str(&format!(
            r#"
enclave "main" {{
  network {{
    ingress {{
      cidr_ipv4 = "0.0.0.0/0"
      port = 8080
    }}
    http {{
      port = 8080
      {domain}
      e2e_encryption {{
        {body}
      }}
    }}
  }}
}}
"#
        ))
    }

    #[test]
    fn tls_expectation_requires_tls_mode_and_domain() {
        let tls =
            config_with_e2e(r#"mode = "tls""#, Some("app.example.com")).expect("tls with a domain");
        assert_eq!(
            tls_expectation_from_config(&tls).unwrap(),
            Some(TlsExpectation {
                domain: "app.example.com".to_string()
            })
        );

        let steve = config_with_e2e(r#"mode = "steve""#, None).expect("steve needs no domain");
        assert_eq!(tls_expectation_from_config(&steve).unwrap(), None);

        assert!(matches!(
            config_with_e2e(r#"mode = "tls""#, None),
            Err(caution_config::FromStrError::TlsRequiresDomain { .. })
        ));

        let missing_domain = ConfigurationFile {
            caution: None,
            enclave: Some(std::collections::BTreeMap::from([(
                "main".to_string(),
                caution_config::EnclaveConfig {
                    build: None,
                    debug: None,
                    resources: None,
                    restart: None,
                    unit: None,
                    network: Some(caution_config::NetworkConfig {
                        ingress: Vec::new(),
                        egress: Vec::new(),
                        recovery_ingress: None,
                        http: Some(caution_config::HttpConfig {
                            domain: None,
                            port: 8080,
                            upstream_protocol: None,
                            e2e_encryption: Some(E2eEncryption {
                                enabled: None,
                                mode: Some(E2eMode::Tls),
                                cors_origins: None,
                                key_exchange: None,
                                allow_plaintext_fallback: None,
                            }),
                        }),
                    }),
                },
            )])),
        };
        assert!(tls_expectation_from_config(&missing_domain).is_err());
    }

    #[test]
    fn tls_connection_accepts_only_same_https_domain_or_raw_ip() {
        let same = reqwest::Url::parse("https://app.example.com/attestation").unwrap();
        assert_eq!(
            tls_connection(&same, "app.example.com").unwrap(),
            TlsConnection::AttestationResponse
        );

        let raw_ip = reqwest::Url::parse("http://192.0.2.10/attestation").unwrap();
        assert_eq!(
            tls_connection(&raw_ip, "app.example.com").unwrap(),
            TlsConnection::PinnedIp(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
        );

        for rejected in [
            "http://app.example.com/attestation",
            "https://proxy.example.net/attestation",
        ] {
            assert!(
                tls_connection(&reqwest::Url::parse(rejected).unwrap(), "app.example.com").is_err()
            );
        }
    }

    #[test]
    fn dns_absence_does_not_include_transient_errors() {
        assert!(dns_answer_is_absent(&io::Error::new(
            io::ErrorKind::NotFound,
            "missing"
        )));
        assert!(dns_answer_is_absent(&io::Error::other(
            "Name or service not known"
        )));
        assert!(!dns_answer_is_absent(&io::Error::new(
            io::ErrorKind::TimedOut,
            "resolver timed out"
        )));

        let deployment_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        assert!(!dns_contains_deployment_ip("app.example.com", deployment_ip, &[]).unwrap());
        assert!(
            dns_contains_deployment_ip(
                "app.example.com",
                deployment_ip,
                &[SocketAddr::new(deployment_ip, 443)]
            )
            .unwrap()
        );
        assert!(
            dns_contains_deployment_ip(
                "app.example.com",
                deployment_ip,
                &[SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
                    443
                )]
            )
            .is_err()
        );
    }

    #[test]
    fn tls_metadata_is_strict_and_binds_the_live_fingerprint() {
        let expected = TlsExpectation {
            domain: "app.example.com".to_string(),
        };
        let certfp = "ab".repeat(32);
        let metadata = |mode: &str, domain: &str, fingerprint: &str| {
            serde_json::to_vec(&serde_json::json!({
                "tls": { "mode": mode, "domain": domain, "certfp": fingerprint }
            }))
            .unwrap()
        };

        assert_eq!(
            validate_attested_tls(
                &expected,
                &metadata("tls", "app.example.com", &certfp),
                &certfp
            )
            .unwrap(),
            TrustedTls {
                domain: "app.example.com".to_string(),
                certfp: certfp.clone(),
            }
        );

        for invalid in [
            metadata("steve", "app.example.com", &certfp),
            metadata("tls", "other.example.com", &certfp),
            metadata("tls", "app.example.com", &certfp.to_uppercase()),
            metadata("tls", "app.example.com", "abcd"),
            serde_json::to_vec(&serde_json::json!({
                "tls": {
                    "mode": "tls",
                    "domain": "app.example.com",
                    "certfp": certfp,
                    "extra": true
                }
            }))
            .unwrap(),
        ] {
            assert!(validate_attested_tls(&expected, &invalid, &"ab".repeat(32)).is_err());
        }
        assert!(
            validate_attested_tls(
                &expected,
                &metadata("tls", "app.example.com", &"ab".repeat(32)),
                &"cd".repeat(32)
            )
            .is_err()
        );
    }

    #[test]
    fn attestation_user_data_handles_optional_and_wrong_payload_shapes() {
        let key = serde_cbor::Value::Text("user_data".to_string());
        let bytes = serde_cbor::Value::Bytes(b"metadata".to_vec());
        let payload = serde_cbor::Value::Map([(key.clone(), bytes)].into_iter().collect());
        assert_eq!(
            attestation_user_data(&payload).unwrap(),
            Some(&b"metadata"[..])
        );

        let missing = serde_cbor::Value::Map(Default::default());
        assert_eq!(attestation_user_data(&missing).unwrap(), None);
        let null = serde_cbor::Value::Map(
            [(key.clone(), serde_cbor::Value::Null)]
                .into_iter()
                .collect(),
        );
        assert_eq!(attestation_user_data(&null).unwrap(), None);
        let wrong = serde_cbor::Value::Map(
            [(key, serde_cbor::Value::Text("metadata".to_string()))]
                .into_iter()
                .collect(),
        );
        assert!(attestation_user_data(&wrong).is_err());
        assert!(attestation_user_data(&serde_cbor::Value::Null).is_err());
    }

    #[test]
    fn user_data_display_escapes_utf8_and_hex_encodes_other_bytes() {
        assert_eq!(
            display_user_data(b"line\nnext"),
            (false, "line\\nnext".to_string())
        );
        assert_eq!(display_user_data(&[0xff, 0x00]), (true, "ff00".to_string()));
    }

    #[test]
    fn inspection_json_is_explicitly_unverified_and_separates_manifest() {
        let payload = serde_cbor::Value::Map(
            [(
                serde_cbor::Value::Text("user_data".to_string()),
                serde_cbor::Value::Bytes(b"metadata".to_vec()),
            )]
            .into_iter()
            .collect(),
        );
        let manifest = serde_json::json!({"app_source": {"commit": "abc"}});
        let output: serde_json::Value = serde_json::from_str(
            &attestation_inspection_json(b"nonce", &payload, Some(&manifest)).unwrap(),
        )
        .unwrap();

        assert_eq!(output["verification"], "not_performed");
        assert_eq!(output["challenge_nonce"], "bm9uY2U=");
        assert_eq!(
            output["attestation_payload"]["user_data"],
            "base64:bWV0YWRhdGE="
        );
        assert_eq!(output["response_metadata"]["manifest"], manifest);
    }

    #[test]
    fn attestation_response_limit_accepts_boundary_and_rejects_excess() {
        let mut body = vec![0; MAX_ATTESTATION_RESPONSE_BYTES - 1];
        append_attestation_response_chunk(&mut body, &[0]).unwrap();
        assert_eq!(body.len(), MAX_ATTESTATION_RESPONSE_BYTES);
        assert!(append_attestation_response_chunk(&mut body, &[0]).is_err());

        let mut oversized = vec![0; MAX_ATTESTATION_RESPONSE_BYTES + 1];
        assert!(append_attestation_response_chunk(&mut oversized, &[]).is_err());
    }

    fn trusted_hashes<'a>(pcr: &'a str, tls: Option<TrustedTls>) -> TrustedHashes<'a> {
        TrustedHashes {
            pcr0: pcr,
            pcr1: pcr,
            pcr2: pcr,
            verified_at: "2026-08-05T00:00:00Z".to_string(),
            tls,
        }
    }

    #[test]
    fn trusted_state_is_atomic_compatible_and_removes_stale_tls() {
        let work_dir = tempdir().unwrap();
        let path = work_dir.path().join(".caution/trusted_hashes.json");
        assert!(
            persist_trusted_hashes(&path, &trusted_hashes("first", None))
                .unwrap()
                .is_none()
        );

        let tls = TrustedTls {
            domain: "app.example.com".to_string(),
            certfp: "ab".repeat(32),
        };
        let first_backup =
            persist_trusted_hashes(&path, &trusted_hashes("second", Some(tls.clone())))
                .unwrap()
                .unwrap();
        let second_backup = persist_trusted_hashes(&path, &trusted_hashes("third", None))
            .unwrap()
            .unwrap();

        assert_ne!(first_backup, second_backup);
        let canonical: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(canonical["pcr0"], "third");
        assert!(canonical.get("tls").is_none());
        assert_eq!(canonical["pcr1"], "third"); // send-shard reads these top-level fields

        let previous: serde_json::Value =
            serde_json::from_slice(&std::fs::read(second_backup).unwrap()).unwrap();
        assert_eq!(previous["pcr0"], "second");
        assert_eq!(previous["tls"]["domain"], tls.domain);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(first_backup).unwrap())
                .unwrap()["pcr0"],
            "first"
        );
    }

    #[test]
    fn trusted_state_backup_failure_preserves_the_canonical_file() {
        let work_dir = tempdir().unwrap();
        let state_dir = work_dir.path().join(".caution");
        std::fs::create_dir(&state_dir).unwrap();
        let path = state_dir.join("trusted_hashes.json");
        std::fs::write(&path, b"original").unwrap();

        assert!(
            persist_trusted_hashes_with_backup(&path, &trusted_hashes("new", None), |_, _| Err(
                io::Error::new(io::ErrorKind::PermissionDenied, "injected")
            ))
            .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn trusted_state_rejects_symlinks_without_touching_the_target() {
        use std::os::unix::fs::symlink;

        let work_dir = tempdir().unwrap();
        let state_dir = work_dir.path().join(".caution");
        std::fs::create_dir(&state_dir).unwrap();
        let target = work_dir.path().join("victim.json");
        std::fs::write(&target, b"do not replace").unwrap();
        let state = state_dir.join("trusted_hashes.json");
        symlink(&target, &state).unwrap();

        assert!(persist_trusted_hashes(&state, &trusted_hashes("new", None)).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"do not replace");

        let linked_dir = work_dir.path().join("linked");
        symlink(&state_dir, &linked_dir).unwrap();
        assert!(
            persist_trusted_hashes(
                &linked_dir.join("trusted_hashes.json"),
                &trusted_hashes("new", None)
            )
            .is_err()
        );

        let directory_state = work_dir.path().join("directory-state");
        std::fs::create_dir(&directory_state).unwrap();
        assert!(persist_trusted_hashes(&directory_state, &trusted_hashes("new", None)).is_err());
        assert!(directory_state.is_dir());
    }

    #[test]
    fn deployment_trust_is_kept_apart_from_the_app_trust() {
        use super::verify::ensure_state_dirs;

        let work_dir = tempdir().unwrap();
        let app = Path::new(".caution/trusted_hashes.json");
        let deployment = Path::new(".caution/deployments/d2/trusted_hashes.json");

        // The app's own state file needs nothing created above its directory.
        ensure_state_dirs(work_dir.path(), app).unwrap();
        assert!(!work_dir.path().join(".caution").exists());

        ensure_state_dirs(work_dir.path(), deployment).unwrap();
        persist_trusted_hashes(&work_dir.path().join(app), &trusted_hashes("app", None)).unwrap();
        persist_trusted_hashes(
            &work_dir.path().join(deployment),
            &trusted_hashes("d2", None),
        )
        .unwrap();
        // Verifying the deployment leaves the app's trust alone.
        let pcr0 = |path: &Path| {
            serde_json::from_slice::<serde_json::Value>(
                &std::fs::read(work_dir.path().join(path)).unwrap(),
            )
            .unwrap()["pcr0"]
                .clone()
        };
        assert_eq!(pcr0(app), "app");
        assert_eq!(pcr0(deployment), "d2");

        ensure_state_dirs(work_dir.path(), deployment).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn deployment_trust_never_follows_a_symlinked_state_directory() {
        use super::verify::ensure_state_dirs;
        use std::os::unix::fs::symlink;

        let work_dir = tempdir().unwrap();
        let elsewhere = work_dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let deployment = Path::new(".caution/deployments/d2/trusted_hashes.json");

        let linked_state = work_dir.path().join("linked-state");
        std::fs::create_dir(&linked_state).unwrap();
        symlink(&elsewhere, linked_state.join(".caution")).unwrap();
        assert!(ensure_state_dirs(&linked_state, deployment).is_err());

        let linked_deployments = work_dir.path().join("linked-deployments");
        std::fs::create_dir_all(linked_deployments.join(".caution")).unwrap();
        symlink(&elsewhere, linked_deployments.join(".caution/deployments")).unwrap();
        assert!(ensure_state_dirs(&linked_deployments, deployment).is_err());

        let file_state = work_dir.path().join("file-state");
        std::fs::create_dir(&file_state).unwrap();
        std::fs::write(file_state.join(".caution"), b"not a directory").unwrap();
        assert!(ensure_state_dirs(&file_state, deployment).is_err());

        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    }

    #[test]
    fn reproduction_steve_cache_binding_follows_effective_mode() {
        let config = |enabled, mode| E2eEncryption {
            enabled,
            mode,
            cors_origins: None,
            key_exchange: None,
            allow_plaintext_fallback: None,
        };
        let disabled = config(Some(false), None);
        let legacy_steve = config(Some(true), None);
        let steve = config(None, Some(E2eMode::Steve));
        let tls = config(None, Some(E2eMode::Tls));

        assert!(reproduction_uses_steve(Some(&steve), false));
        assert!(reproduction_uses_steve(Some(&legacy_steve), false));
        assert!(!reproduction_uses_steve(Some(&tls), true));
        assert!(!reproduction_uses_steve(Some(&disabled), true));
        assert!(reproduction_uses_steve(None, true));
        assert!(!reproduction_uses_steve(None, false));
    }

    fn test_api_client() -> ApiClient {
        ApiClient {
            base_url: "http://localhost".to_string(),
            client: reqwest::Client::new(),
            config_path: PathBuf::new(),
            deployment_path: None,
            verbose: false,
            qr: false,
            access_token: None,
            workdir: None,
            waiting: None,
        }
    }

    #[test]
    fn save_config_tightens_an_existing_world_readable_session_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.json");
        std::fs::write(&config_path, "x".repeat(4096)).unwrap();
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let client = ApiClient {
            config_path: config_path.clone(),
            ..test_api_client()
        };
        client
            .save_config("session".to_string(), "2099-01-01T00:00:00Z".to_string())
            .unwrap();

        let mode = std::fs::metadata(&config_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // The longer previous contents are fully replaced, not left as a tail.
        assert_eq!(client.load_config().unwrap().session_id, "session");
    }

    #[test]
    fn hosted_generation_timeout_is_scoped_to_the_operation_request() {
        let client = test_api_client();
        let request = client
            .signed_operation_request(reqwest::Method::POST, "/api/quorum-bundles/from-org-users")
            .build()
            .unwrap();
        assert_eq!(
            request.timeout(),
            Some(&std::time::Duration::from_secs(125))
        );
        for path in [
            "/auth/qr-sign/begin",
            "/auth/qr-sign/status",
            "/api/quorum-bundles",
        ] {
            let request = client
                .signed_operation_request(reqwest::Method::POST, path)
                .build()
                .unwrap();
            assert_eq!(request.timeout(), None, "{path}");
        }
    }

    #[tokio::test]
    async fn hosted_generation_deadline_starts_on_send_and_covers_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let request = http_fixture::read_headers_async(&mut socket).await.unwrap();
            assert!(request.starts_with(b"POST /api/quorum-bundles/from-org-users HTTP/1.1\r\n"));
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n")
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });
        let mut client = test_api_client();
        client.base_url = ["http://", &address.to_string()].concat();
        let mut request = client
            .signed_operation_request(reqwest::Method::POST, "/api/quorum-bundles/from-org-users")
            .build()
            .unwrap();
        // Shorten only the test deadline; exercise reqwest's actual send/body timer.
        *request.timeout_mut() = Some(std::time::Duration::from_millis(100));
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        let response = client.client.execute(request).await.unwrap();
        assert!(response.bytes().await.unwrap_err().is_timeout());
        server.abort();
    }

    async fn serve_preflight_responses(
        responses: Vec<(reqwest::StatusCode, Option<String>)>,
    ) -> (String, tokio::task::JoinHandle<usize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut requests = 0;
            for (status, location) in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0_u8; 1024];
                let _ = socket.read(&mut request).await.unwrap();
                requests += 1;

                let code = status.as_u16().to_string();
                let mut response = [
                    "HTTP/1.1 ",
                    code.as_str(),
                    " ",
                    status.canonical_reason().unwrap_or(""),
                    "\r\nContent-Length: 0\r\nConnection: close\r\n",
                ]
                .concat();
                if let Some(location) = location {
                    response.push_str("Location: ");
                    response.push_str(&location);
                    response.push_str("\r\n");
                }
                response.push_str("\r\n");
                socket.write_all(response.as_bytes()).await.unwrap();
            }
            requests
        });
        let address = address.to_string();
        (
            ["http://", address.as_str(), "/archive.tar.gz"].concat(),
            handle,
        )
    }

    #[test]
    fn cli_parses_account_id_command() {
        let cli = Cli::try_parse_from(["caution", "account", "id"]).unwrap();

        assert!(matches!(
            cli.command,
            Commands::Account {
                command: AccountCommands::Id
            }
        ));
    }

    #[test]
    fn cli_parses_apps_build_lint() {
        let cli = Cli::try_parse_from(["caution", "apps", "build", "--lint"]).unwrap();

        assert!(matches!(
            cli.command,
            Commands::Apps {
                command: AppCommands::Build { lint: true, .. }
            }
        ));
    }

    #[test]
    fn cli_parses_apps_build_without_lint() {
        let cli = Cli::try_parse_from(["caution", "apps", "build", "--no-cache"]).unwrap();

        assert!(matches!(
            cli.command,
            Commands::Apps {
                command: AppCommands::Build {
                    no_cache: true,
                    lint: false,
                }
            }
        ));
    }

    #[test]
    fn read_local_config_in_parses_valid_caution_hcl() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("caution.hcl"),
            "enclave \"main\" {\n  unit \"default\" {\n    command = \"/app/start\"\n  }\n}\n",
        )
        .unwrap();

        assert!(super::read_local_config_in(dir.path()).is_ok());
    }

    #[test]
    fn read_local_config_in_rejects_invalid_caution_hcl() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("caution.hcl"), "this is not hcl {{").unwrap();

        assert!(matches!(
            super::read_local_config_in(dir.path()),
            Err(super::ReadConfigError::ParseHcl { .. })
        ));
    }

    #[test]
    fn read_local_config_in_reports_missing_config() {
        let dir = tempfile::tempdir().unwrap();

        assert!(matches!(
            super::read_local_config_in(dir.path()),
            Err(super::ReadConfigError::ConfigNotFound { .. })
        ));
    }

    #[test]
    fn cli_parses_pgp_key_add_command() {
        let cli = Cli::try_parse_from([
            "caution",
            "pgp-keys",
            "add",
            "public-key.asc",
            "--name",
            "Work key",
        ])
        .unwrap();

        assert!(matches!(
            cli.command,
            Commands::PgpKeys {
                command: PgpKeyCommands::Add {
                    key_file,
                    name: Some(name),
                }
            } if key_file.as_path() == std::path::Path::new("public-key.asc") && name == "Work key"
        ));
    }

    #[test]
    fn cli_parses_pgp_key_remove_command() {
        let cli = Cli::try_parse_from([
            "caution",
            "pgp-keys",
            "remove",
            "0123456789ABCDEF0123456789ABCDEF01234567",
        ])
        .unwrap();

        assert!(matches!(
            cli.command,
            Commands::PgpKeys {
                command: PgpKeyCommands::Remove { fingerprint }
            } if fingerprint == "0123456789ABCDEF0123456789ABCDEF01234567"
        ));
    }

    #[test]
    fn pgp_key_upload_preparation_rejects_private_material() {
        let (cert, _revocation) = CertBuilder::new()
            .add_userid("private@example.org")
            .add_signing_subkey()
            .generate()
            .unwrap();
        let private_key = String::from_utf8(cert.as_tsk().armored().to_vec().unwrap()).unwrap();

        let error = prepare_pgp_public_key_for_upload(&private_key).unwrap_err();
        assert!(error.to_string().contains("private key material"));
    }

    #[test]
    fn resolve_procfile_build_command_prefers_explicit_build_over_containerfile() {
        let work_dir = tempdir().unwrap();
        std::fs::write(work_dir.path().join("Containerfile"), "").unwrap();

        let command = resolve_procfile_build_command(
            "\
build: docker build -f Custom.Containerfile .\n\
containerfile: Missing.Containerfile\n",
            work_dir.path(),
        )
        .unwrap();

        assert_eq!(command, "docker build -f Custom.Containerfile .");
    }

    #[test]
    fn resolve_procfile_build_command_uses_explicit_containerfile() {
        let work_dir = tempdir().unwrap();
        std::fs::write(work_dir.path().join("Custom.Containerfile"), "").unwrap();
        let command = resolve_procfile_build_command(
            "containerfile: Custom.Containerfile\n",
            work_dir.path(),
        )
        .unwrap();

        assert_eq!(command, "docker build -f Custom.Containerfile .");
    }

    #[test]
    fn resolve_procfile_build_command_prefers_explicit_containerfile_over_auto_detected_containerfile()
     {
        let work_dir = tempdir().unwrap();
        std::fs::write(work_dir.path().join("Custom.Containerfile"), "").unwrap();
        std::fs::write(work_dir.path().join("Containerfile"), "").unwrap();
        std::fs::write(work_dir.path().join("Dockerfile"), "").unwrap();

        let command = resolve_procfile_build_command(
            "containerfile: Custom.Containerfile\n",
            work_dir.path(),
        )
        .unwrap();

        assert_eq!(command, "docker build -f Custom.Containerfile .");
    }

    #[test]
    fn resolve_procfile_build_command_rejects_empty_explicit_containerfile() {
        let work_dir = tempdir().unwrap();
        let err = resolve_procfile_build_command("containerfile:\n", work_dir.path()).unwrap_err();

        assert!(
            err.to_string().contains("empty containerfile"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resolve_procfile_build_command_rejects_missing_explicit_containerfile() {
        let work_dir = tempdir().unwrap();
        let err = resolve_procfile_build_command(
            "containerfile: Missing.Containerfile\n",
            work_dir.path(),
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("missing file"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resolve_local_build_command_without_procfile_prefers_containerfile() {
        let work_dir = tempdir().unwrap();
        std::fs::write(work_dir.path().join("Containerfile"), "").unwrap();
        std::fs::write(work_dir.path().join("Dockerfile"), "").unwrap();

        let command = resolve_local_build_command_from_dir(work_dir.path(), true).unwrap();

        assert_eq!(command, "docker build -f Containerfile .");
    }

    #[test]
    fn resolve_local_build_command_without_procfile_falls_back_to_dockerfile() {
        let work_dir = tempdir().unwrap();
        std::fs::write(work_dir.path().join("Dockerfile"), "").unwrap();

        let command = resolve_local_build_command_from_dir(work_dir.path(), true).unwrap();

        assert_eq!(command, "docker build -f Dockerfile .");
    }

    #[test]
    fn resolve_local_build_command_without_build_files_returns_placeholder() {
        let work_dir = tempdir().unwrap();

        let command = resolve_local_build_command_from_dir(work_dir.path(), true).unwrap();

        assert_eq!(command, "echo 'Please configure your configuration file'");
    }

    #[test]
    fn git_url_to_archive_urls_skips_archive_guessing_for_ssh_scheme_urls() {
        let client = test_api_client();
        let commit = "50e2608f857ee2c9777b89af0f9af02ffba9999d";

        let urls = client
            .git_url_to_archive_urls(
                "ssh://git@git.caution.co/public/demo-pq-enclave-binding.git",
                commit,
            )
            .unwrap();

        assert!(urls.is_empty());
    }

    #[test]
    fn git_command_disables_interactive_ssh_prompts() {
        let cmd = git_command(&[
            "ls-remote",
            "ssh://git@git.caution.co/public/demo-pq-enclave-binding.git",
        ]);
        let envs: HashMap<_, _> = cmd
            .get_envs()
            .filter_map(|(key, value)| Some((key.to_str()?, value?.to_str()?)))
            .collect();

        assert_eq!(envs.get("GIT_TERMINAL_PROMPT"), Some(&"0"));
        assert_eq!(envs.get("GIT_ASKPASS"), Some(&"true"));

        let ssh_command = envs
            .get("GIT_SSH_COMMAND")
            .expect("git SSH fallback must not be able to prompt through /dev/tty");
        assert!(ssh_command.contains("BatchMode=yes"));
        assert!(ssh_command.contains("StrictHostKeyChecking=accept-new"));
    }

    #[test]
    fn generated_config_hcl_parses_as_valid_configuration_file() {
        for byoc in [false, true] {
            let hcl = ApiClient::generate_config_hcl("git@git.caution.co:public/repo.git", byoc);
            let config = ConfigurationFile::from_str(&hcl);
            assert!(
                config.is_ok(),
                "generated HCL should parse for byoc={byoc}: {:?}",
                config.err()
            );
            assert!(hcl.contains("key_exchange = \"x25519\""));
        }
    }

    #[test]
    fn configured_enclave_accepts_non_default_label() {
        let config = ConfigurationFile::from_str(
            r#"
enclave "main" {
  resources {
    cpu = 2
    memory_mb = 2048
  }
}
"#,
        )
        .unwrap();

        let enclave = configured_enclave(&config).expect("single enclave");
        assert_eq!(enclave.resources.as_ref().unwrap().memory_mb, 2048);
    }

    #[test]
    fn measured_build_cache_key_changes_with_configuration() {
        let e2e_enabled = ConfigurationFile::from_str(
            r#"
enclave "default" {
  network {
    ingress {
      cidr_ipv4 = "0.0.0.0/0"
      port = 8080
    }
    http {
      port = 8080
      e2e_encryption {
        enabled = true
      }
    }
  }
}
"#,
        )
        .unwrap();
        let e2e_disabled = ConfigurationFile::from_str(
            r#"
enclave "default" {
  network {
    ingress {
      cidr_ipv4 = "0.0.0.0/0"
      port = 8080
    }
    http {
      port = 8080
      e2e_encryption {
        enabled = false
      }
    }
  }
}
"#,
        )
        .unwrap();

        let e2e_enabled_key =
            measured_build_cache_key("deadbeef", &e2e_enabled, Some("steve-v1"), None).unwrap();
        let e2e_disabled_key =
            measured_build_cache_key("deadbeef", &e2e_disabled, None, None).unwrap();
        assert_ne!(e2e_enabled_key, e2e_disabled_key);
    }

    #[test]
    fn local_cache_keys_bind_steve_only_for_e2e() {
        let e2e_config = ConfigurationFile::from_str(
            r#"
enclave "default" {
  network {
    ingress {
      cidr_ipv4 = "0.0.0.0/0"
      port = 8080
    }
    http {
      port = 8080
      e2e_encryption {
        enabled = true
      }
    }
  }
}
"#,
        )
        .unwrap();

        let e2e_v1 =
            measured_build_cache_key("deadbeef", &e2e_config, Some("steve-v1"), None).unwrap();
        let e2e_v2 =
            measured_build_cache_key("deadbeef", &e2e_config, Some("steve-v2"), None).unwrap();
        assert_ne!(e2e_v1, e2e_v2);

        let plain = measured_build_cache_key("deadbeef", &e2e_config, None, None).unwrap();
        let config_json = serde_json::to_vec(&e2e_config).unwrap();
        assert_eq!(
            plain,
            format!(
                "deadbeef-config-{}",
                hex::encode(sha2::Sha256::digest(&config_json))
            )
        );
    }

    #[test]
    fn push_next_steps_includes_commit_only_when_config_created() {
        let created = push_next_steps_lines(true).join("\n");
        assert!(created.contains("git add caution.hcl\n"));
        assert!(created.contains("git commit -m"));
        assert!(!created.contains("deployment.json"));
        assert!(created.contains("git push caution HEAD:main"));

        let existing = push_next_steps_lines(false).join("\n");
        assert!(!existing.contains("git add"));
        assert!(!existing.contains("git commit"));
        assert!(!existing.contains("deployment.json"));
        assert!(existing.contains("git push caution HEAD:main"));
    }

    #[test]
    fn create_config_file_in_dir_writes_byoc_template() {
        let work_dir = tempdir().unwrap();
        let client = test_api_client();

        let created = client
            .create_config_file_in_dir_if_needed(work_dir.path(), true)
            .unwrap();
        assert!(created);
        assert!(
            !client
                .create_config_file_in_dir_if_needed(work_dir.path(), true)
                .unwrap()
        );

        let hcl = std::fs::read_to_string(work_dir.path().join("caution.hcl")).unwrap();
        assert!(hcl.contains("caution {"));
        assert!(hcl.contains("type         = \"aws\""));
        assert!(hcl.contains("region       = \"us-east-1\""));
        ConfigurationFile::from_str(&hcl).unwrap();
    }

    #[test]
    fn create_config_file_in_dir_preserves_existing_config() {
        for byoc in [false, true] {
            let work_dir = tempdir().unwrap();
            let config_path = work_dir.path().join("caution.hcl");
            let existing = "# Custom deployment configuration\n";
            std::fs::write(&config_path, existing).unwrap();

            let created = test_api_client()
                .create_config_file_in_dir_if_needed(work_dir.path(), byoc)
                .unwrap();

            assert!(!created);
            assert_eq!(std::fs::read_to_string(config_path).unwrap(), existing);
        }
    }

    #[test]
    fn create_config_file_in_dir_writes_managed_template() {
        let work_dir = tempdir().unwrap();
        let created = test_api_client()
            .create_config_file_in_dir_if_needed(work_dir.path(), false)
            .unwrap();

        assert!(created);
        let hcl = std::fs::read_to_string(work_dir.path().join("caution.hcl")).unwrap();
        assert!(!hcl.contains("type         = \"aws\""));
        ConfigurationFile::from_str(&hcl).unwrap();
    }

    fn init_test_git_repo(path: &Path) {
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(path)
                .arg("init")
                .output()
                .unwrap()
                .status
                .success()
        );
    }

    #[test]
    fn linked_checkout_preflight_matrix() {
        use crate::apps::crud::relink_candidate;
        let state_id = "550e8400-e29b-41d4-a716-446655440000";
        let remote_id = "123e4567-e89b-12d3-a456-426614174000";
        let work_dir = tempdir().unwrap();
        init_test_git_repo(work_dir.path());
        let deployment_path = work_dir.path().join(".caution/deployment.json");
        let fresh = inspect_checkout_link(&deployment_path, work_dir.path(), None).unwrap();
        assert!(!fresh.blocks_managed_creation());
        assert!(!fresh.blocks_explicit_byoc_creation());
        assert_eq!(relink_candidate(&fresh).unwrap(), None);

        let provider = ConfigurationFile::from_str(
            "caution {\n provider {\n type = \"aws\"\n region = \"us-east-1\"\n }\n }\n\
             enclave \"main\" {\n unit \"default\" {\n command = \"/app\"\n }\n }",
        )
        .unwrap();
        let provider_only =
            inspect_checkout_link(&deployment_path, work_dir.path(), Some(&provider)).unwrap();
        assert!(provider_only.blocks_managed_creation());
        assert!(!provider_only.blocks_explicit_byoc_creation());
        let provider_error = linked_checkout_error(&provider_only);
        assert!(provider_error.contains("caution init --byoc"));
        assert!(!provider_error.contains("apps destroy"));

        std::fs::create_dir_all(deployment_path.parent().unwrap()).unwrap();
        std::fs::write(
            &deployment_path,
            format!(r#"{{"resource_id":"{}"}}"#, state_id),
        )
        .unwrap();
        let valid_state = inspect_checkout_link(&deployment_path, work_dir.path(), None).unwrap();
        assert!(valid_state.blocks_managed_creation());
        assert!(!valid_state.blocks_explicit_byoc_creation());
        assert_eq!(
            relink_candidate(&valid_state).unwrap(),
            Some((state_id.to_string(), false))
        );

        std::fs::write(&deployment_path, "not json").unwrap();
        let malformed_state =
            inspect_checkout_link(&deployment_path, work_dir.path(), None).unwrap();
        assert!(malformed_state.blocks_managed_creation());
        assert!(malformed_state.blocks_explicit_byoc_creation());
        assert!(relink_candidate(&malformed_state).is_err());

        std::fs::write(&deployment_path, r#"{"resource_id":"not-a-uuid"}"#).unwrap();
        let invalid_state = inspect_checkout_link(&deployment_path, work_dir.path(), None).unwrap();
        assert!(relink_candidate(&invalid_state).is_err());

        std::fs::remove_file(&deployment_path).unwrap();
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(work_dir.path())
                .args([
                    "remote",
                    "add",
                    "caution",
                    &format!("git@example.test:{}.git", remote_id),
                ])
                .output()
                .unwrap()
                .status
                .success()
        );
        let remote = inspect_checkout_link(&deployment_path, work_dir.path(), None).unwrap();
        assert!(remote.blocks_managed_creation());
        assert!(remote.blocks_explicit_byoc_creation());
        assert!(linked_checkout_error(&remote).contains("git push caution HEAD:main"));
        assert_eq!(
            relink_candidate(&remote).unwrap(),
            Some((remote_id.to_string(), true))
        );

        std::fs::create_dir_all(deployment_path.parent().unwrap()).unwrap();
        std::fs::write(&deployment_path, "not json").unwrap();
        let malformed_state_with_remote =
            inspect_checkout_link(&deployment_path, work_dir.path(), None).unwrap();
        assert_eq!(
            relink_candidate(&malformed_state_with_remote).unwrap(),
            Some((remote_id.to_string(), true))
        );

        std::fs::write(
            &deployment_path,
            format!(r#"{{"resource_id":"{}"}}"#, state_id),
        )
        .unwrap();
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(work_dir.path())
                .args([
                    "remote",
                    "set-url",
                    "caution",
                    "git@example.test:not-an-id.git"
                ])
                .output()
                .unwrap()
                .status
                .success()
        );
        let state_precedes_remote =
            inspect_checkout_link(&deployment_path, work_dir.path(), None).unwrap();
        assert_eq!(
            relink_candidate(&state_precedes_remote).unwrap(),
            Some((state_id.to_string(), false))
        );

        std::fs::remove_file(&deployment_path).unwrap();
        let invalid_remote =
            inspect_checkout_link(&deployment_path, work_dir.path(), None).unwrap();
        assert!(relink_candidate(&invalid_remote).is_err());
    }

    #[tokio::test]
    async fn relink_api_failures_preserve_local_state() {
        let resource_id = "550e8400-e29b-41d4-a716-446655440000";

        for status in [
            reqwest::StatusCode::NOT_FOUND,
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let work_dir = tempdir().unwrap();
            let deployment_path = work_dir.path().join("deployment.json");
            let deployment = format!(r#"{{"resource_id":"{}"}}"#, resource_id);
            std::fs::write(&deployment_path, &deployment).unwrap();

            let (url, server) = serve_preflight_responses(vec![(status, None)]).await;
            let base_url = url.trim_end_matches("/archive.tar.gz").to_string();
            let config_path = work_dir.path().join("config.json");
            std::fs::write(
                &config_path,
                serde_json::json!({
                    "session_id": "test-session",
                    "expires_at": "2099-01-01T00:00:00Z",
                    "server_url": &base_url,
                })
                .to_string(),
            )
            .unwrap();

            let client = ApiClient {
                base_url,
                config_path,
                deployment_path: Some(deployment_path.clone()),
                ..test_api_client()
            };
            let checkout_link = super::CheckoutLink {
                deployment_file_exists: true,
                resource_id: Some(resource_id.to_string()),
                caution_remote: None,
                byoc_provider: false,
            };

            let error = crate::apps::crud::try_relink(&client, &checkout_link)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("refusing to create a successor"));
            assert_eq!(
                std::fs::read_to_string(&deployment_path).unwrap(),
                deployment
            );
            assert_eq!(server.await.unwrap(), 1);
        }
    }

    #[test]
    fn canonical_destroy_requires_an_app_and_preserves_explicit_options() {
        assert!(Cli::try_parse_from(["caution", "destroy"]).is_err());
        assert!(matches!(
            Cli::try_parse_from([
                "caution",
                "destroy",
                "app-id",
                "--force",
                "--force-delete",
                "--this-is-a-ci-machine",
            ])
            .unwrap()
            .command,
            Commands::Destroy {
                id,
                force: true,
                force_delete: true,
                this_is_a_ci_machine: true,
            } if id == "app-id"
        ));
        assert!(Cli::try_parse_from(["caution", "destroy", "app-id", "-d", "deployment"]).is_err());
    }

    #[test]
    fn teardown_legacy_flags_parse_only_for_actionable_refusal() {
        for args in [
            vec!["caution", "teardown"],
            vec!["caution", "teardown", "--byoc"],
            vec!["caution", "teardown", "--local"],
            vec![
                "caution",
                "teardown",
                "--bring-your-own-compute",
                "--local",
                "--force",
                "--platform",
                "aws",
            ],
        ] {
            let Commands::Teardown { options } = Cli::try_parse_from(args).unwrap().command else {
                panic!("expected the legacy teardown command");
            };
            assert!(options.validate().is_err());
        }
        let help = Cli::try_parse_from(["caution", "teardown", "--help"])
            .err()
            .unwrap()
            .to_string();
        assert!(help.contains("full legacy BYOC environment cleanup"));
        assert!(help.contains("--environment"));
        assert!(help.contains("--confirm-plan"));
        assert!(!help.contains("--local"));
    }

    #[test]
    fn environment_commands_have_distinct_targets_and_contracts() {
        let environment = uuid::Uuid::from_u128(2);
        let selected = environment.to_string();
        let Commands::Teardown { options } =
            Cli::try_parse_from(["caution", "teardown", "--environment", &selected])
                .unwrap()
                .command
        else {
            panic!("expected the guarded legacy cleanup command");
        };
        assert_eq!(options.validate().unwrap(), environment);
        assert!(matches!(
            Cli::try_parse_from(["caution", "retire-environment", "--environment", &selected])
                .unwrap()
                .command,
            Commands::RetireEnvironment { environment: id } if id == environment
        ));

        let help = Cli::try_parse_from(["caution", "retire-environment", "--help"])
            .err()
            .unwrap()
            .to_string();
        assert!(help.contains("without deleting cloud resources"));
        assert!(help.contains("registered v2 environment UUID"));
        assert!(!help.contains("--force"));
        assert!(!help.contains("--confirm-plan"));
        assert!(Cli::try_parse_from(["caution", "destroy", "--environment", &selected]).is_err());
        assert!(Cli::try_parse_from(["caution", "teardown", "app-id"]).is_err());
        assert!(Cli::try_parse_from(["caution", "retire-environment", &selected]).is_err());
    }

    #[test]
    fn retirement_requires_an_explicit_non_nil_target_and_refuses_legacy_flags() {
        assert!(Cli::try_parse_from(["caution", "retire-environment"]).is_err());
        assert!(
            Cli::try_parse_from([
                "caution",
                "retire-environment",
                "--environment",
                "not-a-uuid"
            ])
            .is_err()
        );
        let nil = Cli::try_parse_from([
            "caution",
            "retire-environment",
            "--environment",
            "00000000-0000-0000-0000-000000000000",
        ])
        .unwrap();
        assert!(matches!(
            crate::validate_retirement_target(&nil.command),
            Err(RunError::ArgValidation { .. })
        ));
        let selected = uuid::Uuid::from_u128(2).to_string();
        let digest = "a".repeat(64);
        for unsupported in [
            vec!["--byoc"],
            vec!["--bring-your-own-compute"],
            vec!["--platform", "aws"],
            vec!["--local"],
            vec!["--force"],
            vec!["-f"],
            vec!["--confirm-environment", &selected],
            vec!["--confirm-account", "123456789012"],
            vec!["--confirm-plan", &digest],
        ] {
            let mut args = vec!["caution", "retire-environment", "--environment", &selected];
            args.extend(unsupported);
            assert!(Cli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn legacy_cleanup_validates_scope_and_all_three_execution_confirmations() {
        let selected = uuid::Uuid::from_u128(2).to_string();
        let other = uuid::Uuid::from_u128(3).to_string();
        let digest = "a".repeat(64);
        let confirmations = [
            "--confirm-environment",
            &selected,
            "--confirm-account",
            "123456789012",
            "--confirm-plan",
            &digest,
        ];
        let mut args = vec!["caution", "teardown", "--environment", &selected];
        args.extend(confirmations);
        let Commands::Teardown { options } = Cli::try_parse_from(args).unwrap().command else {
            panic!("expected the guarded legacy cleanup command");
        };
        assert_eq!(options.validate().unwrap().to_string(), selected);

        for invalid in [
            vec!["--confirm-environment", &selected],
            vec!["--confirm-account", "123456789012"],
            vec!["--confirm-plan", &digest],
            vec![
                "--confirm-environment",
                &selected,
                "--confirm-account",
                "123456789012",
            ],
            vec![
                "--confirm-environment",
                &selected,
                "--confirm-plan",
                &digest,
            ],
            vec![
                "--confirm-account",
                "123456789012",
                "--confirm-plan",
                &digest,
            ],
            vec![
                "--confirm-environment",
                &other,
                "--confirm-account",
                "123456789012",
                "--confirm-plan",
                &digest,
            ],
            vec![
                "--confirm-environment",
                &selected,
                "--confirm-account",
                "not-an-account",
                "--confirm-plan",
                &digest,
            ],
            vec![
                "--confirm-environment",
                &selected,
                "--confirm-account",
                "123456789012",
                "--confirm-plan",
                "not-a-digest",
            ],
            vec!["--byoc"],
            vec!["--bring-your-own-compute"],
            vec!["--platform", "aws"],
            vec!["--local"],
            vec!["--force"],
            vec!["-f"],
        ] {
            let mut args = vec!["caution", "teardown", "--environment", &selected];
            args.extend(invalid);
            let Commands::Teardown { options } = Cli::try_parse_from(args).unwrap().command else {
                panic!("expected the guarded legacy cleanup command");
            };
            assert!(options.validate().is_err());
        }
        for invalid in ["not-a-uuid", "00000000-0000-0000-0000-000000000000"] {
            match Cli::try_parse_from(["caution", "teardown", "--environment", invalid]) {
                Ok(Cli {
                    command: Commands::Teardown { options },
                    ..
                }) => {
                    assert!(options.validate().is_err());
                }
                Err(_) => {}
                Ok(_) => panic!("expected the guarded legacy cleanup command"),
            }
        }
    }

    #[test]
    fn byoc_yes_and_target_help_are_explicit() {
        assert!(matches!(
            Cli::try_parse_from(["caution", "init", "--byoc", "--yes"])
                .unwrap()
                .command,
            Commands::Init { yes: true, .. }
        ));
        assert!(Cli::try_parse_from(["caution", "init", "--yes"]).is_err());
        assert!(
            Cli::try_parse_from([
                "caution",
                "init",
                "--byoc",
                "--config",
                "credentials.json",
                "--yes"
            ])
            .is_err()
        );
        assert_eq!(
            deployment_target_summary("BYOC", "123456789012", "us-east-1"),
            "Deployment target: capacity=BYOC, aws_account=123456789012, region=us-east-1"
        );
        let error = crate::byoc::aws_credentials_error("production", "caution init --byoc");
        assert!(
            error.contains("aws configure export-credentials --profile production --format env")
        );
    }

    // Sample `git ls-remote` output: "<sha>\t<ref>" lines.
    const LS_REMOTE: &str = "\
1111111111111111111111111111111111111111\tHEAD\n\
1111111111111111111111111111111111111111\trefs/heads/main\n\
2222222222222222222222222222222222222222\trefs/heads/deploy-tests\n\
3333333333333333333333333333333333333333\trefs/tags/v1.0\n";

    #[test]
    fn archive_preflight_classifies_pass_failure_retry_and_exhaustion() {
        for (status, attempt, expected) in [
            (reqwest::StatusCode::OK, 1, ArchivePreflightStatus::Passed),
            (
                reqwest::StatusCode::NOT_FOUND,
                1,
                ArchivePreflightStatus::Missing,
            ),
            (
                reqwest::StatusCode::GONE,
                1,
                ArchivePreflightStatus::Missing,
            ),
            (
                reqwest::StatusCode::FOUND,
                1,
                ArchivePreflightStatus::Failed,
            ),
            (
                reqwest::StatusCode::METHOD_NOT_ALLOWED,
                1,
                ArchivePreflightStatus::Failed,
            ),
            (
                reqwest::StatusCode::REQUEST_TIMEOUT,
                1,
                ArchivePreflightStatus::Retry,
            ),
            (
                reqwest::StatusCode::TOO_MANY_REQUESTS,
                1,
                ArchivePreflightStatus::Retry,
            ),
            (
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                1,
                ArchivePreflightStatus::Retry,
            ),
            (
                reqwest::StatusCode::SERVICE_UNAVAILABLE,
                2,
                ArchivePreflightStatus::Failed,
            ),
        ] {
            assert_eq!(
                classify_archive_preflight(status, attempt, ARCHIVE_PREFLIGHT_ATTEMPTS),
                expected
            );
        }
    }

    #[tokio::test]
    async fn archive_preflight_falls_back_and_follows_redirects() {
        let (target, target_server) =
            serve_preflight_responses(vec![(reqwest::StatusCode::OK, None)]).await;
        let (mirror, mirror_server) =
            serve_preflight_responses(vec![(reqwest::StatusCode::FOUND, Some(target))]).await;
        let (primary, primary_server) =
            serve_preflight_responses(vec![(reqwest::StatusCode::SERVICE_UNAVAILABLE, None)]).await;
        let client = test_api_client();

        preflight_archive_urls(&client, "Framework source", &[primary, mirror])
            .await
            .unwrap();

        assert_eq!(primary_server.await.unwrap(), 1);
        assert_eq!(mirror_server.await.unwrap(), 1);
        assert_eq!(target_server.await.unwrap(), 1);
    }

    #[tokio::test]
    async fn archive_preflight_retries_transient_primary_before_mirror() {
        let (primary, primary_server) = serve_preflight_responses(vec![
            (reqwest::StatusCode::SERVICE_UNAVAILABLE, None),
            (reqwest::StatusCode::OK, None),
        ])
        .await;
        let mirror = "http://127.0.0.1:1/archive.tar.gz".to_string();
        let client = test_api_client();

        preflight_archive_urls(&client, "Framework source", &[primary, mirror])
            .await
            .unwrap();

        assert_eq!(primary_server.await.unwrap(), 2);
    }

    #[tokio::test]
    async fn archive_preflight_retries_a_single_unmapped_url() {
        let (url, server) = serve_preflight_responses(vec![
            (reqwest::StatusCode::SERVICE_UNAVAILABLE, None),
            (reqwest::StatusCode::OK, None),
        ])
        .await;
        let client = test_api_client();

        preflight_archive_urls(&client, "Enclave source", &[url])
            .await
            .unwrap();

        assert_eq!(server.await.unwrap(), 2);
    }

    #[tokio::test]
    async fn archive_preflight_follows_redirect_for_single_url() {
        // Regression: a single forge URL that redirects (e.g. GitHub → codeload)
        // must still pass. Disabling redirects for single URLs misclassified the
        // 3xx as Failed and hard-failed the preflight with "archive is not
        // available on the remote."
        let (target, target_server) =
            serve_preflight_responses(vec![(reqwest::StatusCode::OK, None)]).await;
        let (primary, primary_server) =
            serve_preflight_responses(vec![(reqwest::StatusCode::FOUND, Some(target))]).await;
        let client = test_api_client();

        preflight_archive_urls(&client, "Enclave source", &[primary])
            .await
            .unwrap();

        assert_eq!(primary_server.await.unwrap(), 1);
        assert_eq!(target_server.await.unwrap(), 1);
    }

    #[test]
    fn preflight_fails_when_branch_absent_from_remote() {
        // The reported regression: branch was never pushed.
        let result = classify_app_source_refs(
            LS_REMOTE,
            "6d1c5d3550cdaf45411052e7194bdcd34c41dac4",
            Some("deploy-tests-missing"),
        );
        assert_eq!(result, Err("deploy-tests-missing".to_string()));
    }

    #[test]
    fn preflight_passes_when_branch_present() {
        // Branch exists even though the deployed commit is an older,
        // non-tip commit on that branch — reachable, proceed.
        let result = classify_app_source_refs(
            LS_REMOTE,
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            Some("deploy-tests"),
        );
        assert_eq!(result, Ok(true));
    }

    #[test]
    fn preflight_passes_when_commit_is_ref_tip_without_branch_hint() {
        // No branch in the manifest, but the commit is a current ref tip.
        let result =
            classify_app_source_refs(LS_REMOTE, "2222222222222222222222222222222222222222", None);
        assert_eq!(result, Ok(true));
    }

    #[test]
    fn preflight_inconclusive_when_commit_not_tip_without_branch_hint() {
        // No branch hint and the commit isn't a ref tip; can't prove it's gone
        // (may be deep in history), so stay inconclusive and let the fetch decide.
        let result =
            classify_app_source_refs(LS_REMOTE, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", None);
        assert_eq!(result, Ok(false));
    }

    #[test]
    fn preflight_matches_short_commit_against_full_ref_sha() {
        // Manifests may carry an abbreviated commit; it should still match the
        // full SHA advertised by ls-remote.
        let result = classify_app_source_refs(LS_REMOTE, "3333333", None);
        assert_eq!(result, Ok(true));
    }

    #[test]
    fn preflight_dangerously_short_commit_does_not_false_match() {
        // A 1-char commit prefixes "1111..." but must NOT be treated as a ref
        // tip — below the 7-char minimum it's not matchable.
        let result = classify_app_source_refs(LS_REMOTE, "1", None);
        assert_eq!(result, Ok(false));
    }

    #[test]
    fn preflight_empty_commit_is_inconclusive_not_a_match() {
        // An empty commit must never match a ref tip (would otherwise prefix-match
        // every line). No branch hint => inconclusive.
        let result = classify_app_source_refs(LS_REMOTE, "", None);
        assert_eq!(result, Ok(false));
    }

    #[test]
    fn preflight_blank_ls_remote_line_does_not_false_match() {
        // A malformed/blank line yields an empty sha field; it must not match the
        // commit and flip an inconclusive result to reachable.
        let listing = "\n   \n\t\n";
        let result =
            classify_app_source_refs(listing, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef", None);
        assert_eq!(result, Ok(false));
    }

    #[test]
    fn preflight_empty_branch_name_absent_bails() {
        // Defensive: Some("") builds refs/heads/ which won't be present, so it is
        // reported absent rather than silently passing.
        let result = classify_app_source_refs(LS_REMOTE, "1111111", Some(""));
        assert_eq!(result, Err("".to_string()));
    }

    // --- WebAuthn phase 1: `caution login --username` -------------------

    #[test]
    fn login_parses_username_flag() {
        let cli = Cli::try_parse_from(["caution", "login", "--username", "alice"]).unwrap();
        match cli.command {
            Commands::Login { qr, username } => {
                assert!(!qr);
                assert_eq!(username.as_deref(), Some("alice"));
            }
            other => panic!("expected Commands::Login, got {:?}", other),
        }
    }

    #[test]
    fn login_without_username_flag_leaves_it_unset_for_interactive_prompt() {
        let cli = Cli::try_parse_from(["caution", "login"]).unwrap();
        match cli.command {
            Commands::Login { qr, username } => {
                assert!(!qr);
                // `login()` falls back to `prompt_for_login_username()` when this is `None`.
                assert_eq!(username, None);
            }
            other => panic!("expected Commands::Login, got {:?}", other),
        }
    }

    #[test]
    fn login_username_flag_combines_with_qr() {
        let cli = Cli::try_parse_from(["caution", "login", "--qr", "--username", "bob"]).unwrap();
        match cli.command {
            Commands::Login { qr, username } => {
                assert!(qr);
                assert_eq!(username.as_deref(), Some("bob"));
            }
            other => panic!("expected Commands::Login, got {:?}", other),
        }
    }

    #[test]
    fn register_rejects_qr_flag() {
        let cli =
            Cli::try_parse_from(["caution", "register", "--qr", "--invite-code", "abc"]).unwrap();
        let err = validate_global_qr(&cli.command, cli.qr)
            .expect_err("register --qr must be rejected, not silently fall back to a local key");
        assert!(matches!(err, RunError::ArgValidation { .. }));
    }

    #[test]
    fn register_without_qr_is_allowed() {
        let cli = Cli::try_parse_from(["caution", "register", "--invite-code", "abc"]).unwrap();
        assert!(validate_global_qr(&cli.command, cli.qr).is_ok());
    }

    #[test]
    fn global_qr_requires_username_for_login() {
        // --qr now requires --username on login
        let result = Cli::try_parse_from(["caution", "login", "--qr"]);
        assert!(result.is_err());
        let err_str = match result {
            Err(error) => error.to_string(),
            Ok(_) => unreachable!(),
        };
        assert!(err_str.contains("--username") || err_str.contains("MissingRequiredArgument"));
    }

    #[test]
    fn ssh_key_identity_extracts_type_and_data_without_comment() {
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMatchingKeyMaterial user@example";
        assert_eq!(
            ApiClient::ssh_key_identity(key),
            Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMatchingKeyMaterial".to_string())
        );
    }

    #[test]
    fn ssh_key_identity_handles_extra_whitespace() {
        let key = "  ssh-rsa   AAAAB3NzaC1yc2EAAAADAQABAAABAQ...  comment  ";
        assert_eq!(
            ApiClient::ssh_key_identity(key),
            Some("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ...".to_string())
        );
    }

    #[test]
    fn ssh_key_identity_rejects_malformed_keys() {
        assert_eq!(ApiClient::ssh_key_identity("not-a-valid-key"), None);
        assert_eq!(ApiClient::ssh_key_identity(""), None);
        assert_eq!(ApiClient::ssh_key_identity("ssh-ed25519"), None);
    }
}
