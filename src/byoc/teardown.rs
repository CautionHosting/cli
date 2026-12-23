// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Guarded legacy cleanup. The API freezes ownership, while only a local Docker
//! subprocess receives customer AWS credentials and performs cloud deletion.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use dterror::{BoxError, CtxError, Location, ResultExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{ApiClient, output};

const CONTAINER_RECEIPT: &str = "/run/caution/receipt.json";

/// Explicit scope and independent confirmations. Legacy selectors never infer scope.
#[derive(clap::Args, Debug, Default)]
pub(crate) struct Options {
    #[arg(
        long,
        help = "Organization-owned cloud credential UUID from caution credentials list"
    )]
    environment: Option<Uuid>,
    #[arg(
        long,
        help = "Confirm the full selected environment UUID to execute cleanup"
    )]
    confirm_environment: Option<Uuid>,
    #[arg(
        long,
        help = "Confirm the exact 12-digit AWS account to execute cleanup"
    )]
    confirm_account: Option<String>,
    #[arg(long, help = "Confirm the fresh preview SHA256 to execute cleanup")]
    confirm_plan: Option<String>,
    #[arg(long = "byoc", alias = "bring-your-own-compute", hide = true)]
    bring_your_own_cloud: bool,
    #[arg(long, hide = true)]
    platform: Option<String>,
    #[arg(long, hide = true)]
    local: bool,
    #[arg(short, long, hide = true)]
    force: bool,
}

impl Options {
    /// Refuse obsolete selectors and incomplete confirmations before any effects.
    pub(crate) fn validate(&self) -> Result<Uuid, TeardownError> {
        if self.bring_your_own_cloud || self.platform.is_some() || self.local || self.force {
            return Err(refused(
                "Legacy --byoc/--platform/--local/--force are refused. Use caution destroy <app-id> for app resources, or teardown --environment <credential UUID> for an explicit cleanup preview",
            ));
        }
        let selected = self.environment.filter(|id| !id.is_nil()).ok_or_else(|| refused("Select --environment <organization-owned cloud credential UUID> from caution credentials list. No scope is inferred from the checkout"))?;
        match (
            &self.confirm_environment,
            &self.confirm_account,
            &self.confirm_plan,
        ) {
            (None, None, None) => {}
            (Some(environment), Some(account), Some(plan))
                if *environment == selected && valid_account(account) && valid_digest(plan) => {}
            _ => {
                return Err(refused(
                    "Execution requires matching --confirm-environment UUID, --confirm-account 12digits, and --confirm-plan SHA256 together. No retirement request was sent",
                ));
            }
        }
        Ok(selected)
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum TeardownError {
    #[error("BYOC cleanup failed during {operation}. Recovery files are retained [{location}]")]
    Operation {
        operation: &'static str,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error("{message} [{location}]")]
    Refused {
        message: &'static str,
        #[location]
        location: Location,
    },
    #[error(
        "BYOC cleanup API returned {status}. No cloud cleanup was performed by this request [{location}]"
    )]
    Api {
        status: reqwest::StatusCode,
        #[location]
        location: Location,
    },
}

#[track_caller]
fn refused(message: &'static str) -> TeardownError {
    TeardownError::Refused {
        message,
        location: std::panic::Location::caller(),
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Receipt {
    schema_version: u64,
    provider: String,
    environment_id: Uuid,
    organization_id: Uuid,
    account_id: String,
    region: String,
    deployment_id: String,
    vpc_id: String,
    subnet_ids: Vec<String>,
    launch_template_id: String,
    state: String,
    app_ids: Vec<Uuid>,
    #[serde(
        default = "default_network_owned",
        skip_serializing_if = "is_network_owned"
    )]
    network_owned: bool,
}

fn default_network_owned() -> bool {
    true
}

fn is_network_owned(owned: &bool) -> bool {
    *owned
}

fn valid_account(account: &str) -> bool {
    account.len() == 12 && account.bytes().all(|byte| byte.is_ascii_digit())
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_aws_id(id: &str, prefix: &str) -> bool {
    id.strip_prefix(prefix).is_some_and(|suffix| {
        matches!(suffix.len(), 8 | 17)
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

#[tracing::instrument(skip_all, err)]
fn validate_receipt(receipt: &Receipt, selected: Uuid) -> Result<(), TeardownError> {
    if receipt.schema_version != 1 || receipt.provider != "aws" {
        return Err(refused(
            "Unsupported cleanup receipt schema or provider. No cloud cleanup or retirement request was started",
        ));
    }
    if selected.is_nil()
        || receipt.environment_id != selected
        || receipt.organization_id.is_nil()
        || !valid_account(&receipt.account_id)
        || receipt.region.is_empty()
        || receipt.region.len() > 64
        || !receipt
            .region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        || receipt.deployment_id.len() != 16
        || !receipt
            .deployment_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || !matches!(receipt.state.as_str(), "active" | "revoked")
        || !valid_aws_id(&receipt.vpc_id, "vpc-")
        || !valid_aws_id(&receipt.launch_template_id, "lt-")
        || receipt.subnet_ids.is_empty()
        || receipt
            .subnet_ids
            .iter()
            .any(|id| !valid_aws_id(id, "subnet-"))
        || receipt.subnet_ids.windows(2).any(|pair| pair[0] >= pair[1])
        || receipt.app_ids.iter().any(Uuid::is_nil)
        || receipt.app_ids.windows(2).any(|pair| pair[0] >= pair[1])
    {
        return Err(refused(
            "Malformed or mismatched cleanup scope. No cloud cleanup was started",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    manifest: serde_json::Value,
    plan_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u64,
    provider: String,
    environment_id: Uuid,
    organization_id: Uuid,
    account_id: String,
    region: String,
    deployment_id: String,
    vpc_id: String,
    subnet_ids: Vec<String>,
    launch_template_id: String,
    app_ids: Vec<Uuid>,
    resources: Vec<Resource>,
    blockers: Vec<String>,
    preserved_objects: Vec<PreservedObject>,
    #[serde(default = "default_network_owned")]
    network_owned: bool,
    #[serde(default)]
    retained_network: Vec<Resource>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreservedObject {
    bucket: String,
    key: String,
    version_id: Option<String>,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resource {
    kind: String,
    id: String,
    region: String,
    scope_id: String,
    organization_id: Uuid,
    ownership_tags: serde_json::Value,
    details: serde_json::Value,
}

/// Match the engine's sorted compact JSON with Python ensure_ascii=True.
#[tracing::instrument(skip_all, err)]
fn manifest_digest(value: &serde_json::Value) -> Result<String, TeardownError> {
    use TeardownErrorCtx as Ctx;
    use std::fmt::Write as _;
    let serialized = serde_json::to_string(value)
        .with_context(Ctx::operation("canonicalize cleanup manifest"))?;
    let mut canonical = String::with_capacity(serialized.len());
    for character in serialized.chars() {
        if character.is_ascii() && character != '\u{7f}' {
            canonical.push(character);
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                write!(canonical, "\\u{unit:04x}").expect("writing to String is infallible");
            }
        }
    }
    Ok(hex::encode(Sha256::digest(canonical.as_bytes())))
}

#[tracing::instrument(skip_all, err)]
fn validate_plan(plan: &Plan, receipt: &Receipt) -> Result<Manifest, TeardownError> {
    let manifest: Manifest = serde_json::from_value(plan.manifest.clone()).map_err(|_| {
        refused(
            "Cleanup engine returned an invalid manifest schema. No retirement request was sent",
        )
    })?;
    if !valid_digest(&plan.plan_sha256)
        || plan.plan_sha256 != manifest_digest(&plan.manifest)?
        || manifest.schema_version != 1
        || manifest.provider != receipt.provider
        || manifest.environment_id != receipt.environment_id
        || manifest.organization_id != receipt.organization_id
        || manifest.account_id != receipt.account_id
        || manifest.region != receipt.region
        || manifest.deployment_id != receipt.deployment_id
        || manifest.vpc_id != receipt.vpc_id
        || manifest.subnet_ids != receipt.subnet_ids
        || manifest.network_owned != receipt.network_owned
        || manifest.launch_template_id != receipt.launch_template_id
        || manifest.app_ids != receipt.app_ids
        || (manifest.network_owned && !manifest.retained_network.is_empty())
        || manifest.retained_network.iter().any(|resource| {
            resource.region != receipt.region
                || resource.scope_id != receipt.deployment_id
                || resource.organization_id != receipt.organization_id
                || !matches!(
                    resource.kind.as_str(),
                    "vpc"
                        | "subnet"
                        | "internet-gateway"
                        | "route-table"
                        | "network-acl"
                        | "security-group"
                )
                || resource.id.is_empty()
                || resource.id.chars().any(char::is_control)
                || !resource.ownership_tags.is_object()
                || !resource.details.is_object()
                || manifest.resources.iter().any(|destructive| {
                    destructive.kind == resource.kind && destructive.id == resource.id
                })
        })
        || manifest.resources.iter().any(|resource| {
            resource.region != receipt.region
                || resource.scope_id != receipt.deployment_id
                || resource.organization_id != receipt.organization_id
                || resource.kind.is_empty()
                || (!manifest.network_owned
                    && matches!(
                        resource.kind.as_str(),
                        "vpc" | "subnet" | "internet-gateway" | "route-table" | "network-acl"
                    ))
                || !matches!(
                    resource.kind.as_str(),
                    "asg"
                        | "instance"
                        | "launch-template"
                        | "volume"
                        | "profile"
                        | "role"
                        | "eip"
                        | "network-interface"
                        | "security-group"
                        | "route-table"
                        | "subnet"
                        | "internet-gateway"
                        | "vpc"
                        | "object"
                        | "delete-marker"
                        | "bucket"
                        | "user"
                        | "policy"
                )
                || resource.id.is_empty()
                || resource.kind.chars().any(char::is_control)
                || resource.id.chars().any(char::is_control)
                || !resource.ownership_tags.is_object()
                || !resource.details.is_object()
        })
        || manifest.preserved_objects.iter().any(|object| {
            object.bucket != format!("caution-{}-images", receipt.deployment_id)
                || object.key.is_empty()
                || object.reason.is_empty()
                || object.version_id.as_ref().is_some_and(String::is_empty)
        })
    {
        return Err(refused(
            "Cleanup engine manifest scope or canonical digest does not match. No retirement request was sent",
        ));
    }
    Ok(manifest)
}

#[tracing::instrument(skip_all)]
fn print_manifest(manifest: &Manifest) {
    if !manifest.network_owned {
        output::warning(
            "Customer-provided VPC and subnets will be retained. Cleanup removes only owned deployment resources, not the entire network.",
        );
    }
    for resource in &manifest.retained_network {
        output::status(format!(
            "  Retained {}: {} ({})",
            resource.kind, resource.id, resource.region
        ));
    }
    output::status(
        "Destructive resource manifest (credential details and arbitrary AWS tags omitted):",
    );
    for resource in &manifest.resources {
        output::status(format!(
            "  {}: {} ({})",
            resource.kind, resource.id, resource.region
        ));
        if let Some(defaults) = resource
            .details
            .get("implicit_defaults")
            .and_then(serde_json::Value::as_array)
        {
            for default in defaults {
                if let (Some(kind), Some(id)) = (
                    default.get("kind").and_then(serde_json::Value::as_str),
                    default.get("id").and_then(serde_json::Value::as_str),
                ) {
                    output::status(format!(
                        "    implicit default: {} {}",
                        kind.escape_default(),
                        id.escape_default()
                    ));
                }
            }
        }
    }
    output::status(format!(
        "Resources: {}. Blockers: {}. Preserved objects: {}. Digest covers the full engine manifest, including hidden dependency details.",
        manifest.resources.len(),
        manifest.blockers.len(),
        manifest.preserved_objects.len()
    ));
    for blocker in &manifest.blockers {
        output::warning(format!("  Blocker: {}", blocker.escape_default()));
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    provider: String,
    environment_id: Uuid,
    organization_id: Uuid,
    account_id: String,
    region: String,
    state: String,
    deleted: Vec<serde_json::Value>,
    failures: Vec<serde_json::Value>,
}

/// Process-only seam: production executes Docker without a shell, tests exercise
/// the same HTTP and receipt workflow without cloud access.
trait Runner {
    fn run(
        &self,
        receipt_path: &Path,
        receipt: &Receipt,
        options: &Options,
        execute: bool,
    ) -> Result<Output, TeardownError>;
}

struct CustomerCredentials {
    access_key: std::ffi::OsString,
    secret_key: std::ffi::OsString,
    session_token: Option<std::ffi::OsString>,
}

impl CustomerCredentials {
    fn from_environment() -> Result<Self, TeardownError> {
        let key = std::env::var_os("AWS_ACCESS_KEY_ID").filter(|value| !value.is_empty());
        let secret = std::env::var_os("AWS_SECRET_ACCESS_KEY").filter(|value| !value.is_empty());
        let (Some(access_key), Some(secret_key)) = (key, secret) else {
            return Err(refused(
                "Export explicit local AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (and AWS_SESSION_TOKEN for temporary credentials) before cleanup. Metadata, platform credentials, and server secrets are never used",
            ));
        };
        Ok(Self {
            access_key,
            secret_key,
            session_token: std::env::var_os("AWS_SESSION_TOKEN").filter(|value| !value.is_empty()),
        })
    }
}

struct DockerRunner {
    executable: std::path::PathBuf,
    credentials: CustomerCredentials,
    image_id: String,
}

impl DockerRunner {
    fn new(
        executable: std::path::PathBuf,
        credentials: CustomerCredentials,
    ) -> Result<Self, TeardownError> {
        let image_id = resolve_cleanup_image(&executable)?;
        Ok(Self {
            executable,
            credentials,
            image_id,
        })
    }
}

#[tracing::instrument(skip_all, err)]
fn resolve_cleanup_image(executable: &Path) -> Result<String, TeardownError> {
    use TeardownErrorCtx as Ctx;
    // Never fall back to a stale cached tag after a failed update. The approved
    // tag is refreshed once, then both phases use only its immutable image ID.
    let pull = Command::new(executable)
        .args(["pull", super::BYOC_PROVISIONER_IMAGE])
        .output()
        .with_context(Ctx::operation("pull approved cleanup image"))?;
    if !pull.status.success() {
        return Err(refused(
            "Could not refresh the approved cleanup image. Cached images are not used. Cleanup was not started. Docker diagnostics are not printed because they may contain credentials",
        ));
    }
    let inspection = Command::new(executable)
        .args([
            "image",
            "inspect",
            "--format",
            "{{.Id}}",
            super::BYOC_PROVISIONER_IMAGE,
        ])
        .output()
        .with_context(Ctx::operation("inspect immutable cleanup image ID"))?;
    if !inspection.status.success() {
        return Err(refused(
            "Could not inspect the approved cleanup image. Cleanup was not started",
        ));
    }
    let image_id = std::str::from_utf8(&inspection.stdout)
        .map_err(|_| refused("Docker returned an invalid immutable image ID"))?
        .trim();
    if !image_id.strip_prefix("sha256:").is_some_and(valid_digest) {
        return Err(refused(
            "Docker did not return a full immutable sha256 cleanup image ID. Cleanup was not started",
        ));
    }
    Ok(image_id.to_owned())
}

#[tracing::instrument(skip_all, err)]
fn docker_command(
    runner: &DockerRunner,
    receipt_path: &Path,
    receipt: &Receipt,
    options: &Options,
    execute: bool,
) -> Result<Command, TeardownError> {
    if receipt_path.to_string_lossy().contains(',') {
        return Err(refused(
            "Cleanup receipt path contains an unsupported mount delimiter",
        ));
    }
    let mut command = Command::new(&runner.executable);
    command
        .args([
            "run",
            "--rm",
            "--pull=never",
            "--entrypoint",
            "python3",
            "--mount",
        ])
        .arg(format!(
            "type=bind,src={},dst={CONTAINER_RECEIPT},readonly",
            receipt_path.display()
        ))
        .args([
            "-e",
            "AWS_ACCESS_KEY_ID",
            "-e",
            "AWS_SECRET_ACCESS_KEY",
            "-e",
            "AWS_EC2_METADATA_DISABLED=true",
        ])
        .arg("-e")
        .arg(format!("AWS_REGION={}", receipt.region))
        .arg("-e")
        .arg(format!("AWS_DEFAULT_REGION={}", receipt.region))
        .env("AWS_ACCESS_KEY_ID", &runner.credentials.access_key)
        .env("AWS_SECRET_ACCESS_KEY", &runner.credentials.secret_key);
    if let Some(token) = &runner.credentials.session_token {
        command
            .args(["-e", "AWS_SESSION_TOKEN"])
            .env("AWS_SESSION_TOKEN", token);
    }
    command
        .arg(&runner.image_id)
        .args([
            "/app/environment_cleanup.py",
            "--receipt",
            CONTAINER_RECEIPT,
            "--environment",
        ])
        .arg(receipt.environment_id.to_string());
    if execute {
        let (Some(environment), Some(account), Some(plan)) = (
            &options.confirm_environment,
            &options.confirm_account,
            &options.confirm_plan,
        ) else {
            return Err(refused("All three execution confirmations are required"));
        };
        command
            .arg("--execute")
            .arg("--confirm-environment")
            .arg(environment.to_string())
            .arg("--confirm-account")
            .arg(account)
            .arg("--confirm-plan")
            .arg(plan);
    }
    Ok(command)
}

impl Runner for DockerRunner {
    #[tracing::instrument(skip_all, err)]
    fn run(
        &self,
        receipt_path: &Path,
        receipt: &Receipt,
        options: &Options,
        execute: bool,
    ) -> Result<Output, TeardownError> {
        use TeardownErrorCtx as Ctx;
        docker_command(self, receipt_path, receipt, options, execute)?
            .output()
            .with_context(Ctx::operation("run local AWS cleanup container"))
    }
}

#[tracing::instrument(skip_all, err)]
fn private_directory(path: &Path) -> Result<(), TeardownError> {
    use TeardownErrorCtx as Ctx;
    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink() || !metadata.is_dir())
    {
        return Err(refused(
            "Cleanup recovery directory must be a real private directory, not a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => {
                return Err(error)
                    .with_context(Ctx::operation("create cleanup recovery directory"));
            }
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(Ctx::operation("secure cleanup recovery directory"))?;
    }
    #[cfg(not(unix))]
    return Err(refused(
        "Private cleanup recovery storage is unsupported on this platform",
    ));
    Ok(())
}

#[tracing::instrument(skip_all, err)]
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), TeardownError> {
    use TeardownErrorCtx as Ctx;
    let directory = path
        .parent()
        .ok_or_else(|| refused("Cleanup receipt has no parent directory"))?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)
        .with_context(Ctx::operation("create private cleanup artifact"))?;
    temporary
        .write_all(bytes)
        .with_context(Ctx::operation("write private cleanup artifact"))?;
    temporary
        .flush()
        .with_context(Ctx::operation("flush cleanup artifact"))?;
    temporary
        .as_file()
        .sync_all()
        .with_context(Ctx::operation("sync cleanup artifact"))?;
    temporary
        .persist(path)
        .map_err(|error| error.error)
        .with_context(Ctx::operation("atomically persist cleanup artifact"))?;
    fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .with_context(Ctx::operation("sync cleanup recovery directory"))?;
    Ok(())
}

#[tracing::instrument(skip_all, err)]
fn cleanup_directory(
    config_root: &Path,
    selected: Uuid,
) -> Result<std::path::PathBuf, TeardownError> {
    let cleanup_root = config_root.join("byoc-cleanup");
    private_directory(&cleanup_root)?;
    let directory = cleanup_root.join(selected.to_string());
    private_directory(&directory)?;
    Ok(directory)
}

#[tracing::instrument(skip_all, err)]
fn retain_preview_failure(
    config_root: &Path,
    receipt: &Receipt,
    result: &Output,
) -> Result<(), TeardownError> {
    use TeardownErrorCtx as Ctx;
    let directory = cleanup_directory(config_root, receipt.environment_id)?;
    write_private(
        &directory.join("preview-receipt.json"),
        &serde_json::to_vec(receipt)
            .with_context(Ctx::operation("serialize failed preview receipt"))?,
    )?;
    write_private(&directory.join("preview-output.json"), &result.stdout)?;
    write_private(&directory.join("preview-diagnostic.log"), &result.stderr)?;
    output::status(format!(
        "Private failed-preview receipt and diagnostics retained at {}",
        directory.display()
    ));
    Ok(())
}

/// Refusal bodies are untrusted, including a proxy's content-length header.
async fn bounded_refusal_body(mut response: reqwest::Response) -> Option<serde_json::Value> {
    const LIMIT: usize = 65536;
    let mut bytes = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) if chunk.len() <= LIMIT - bytes.len() => {
                bytes.extend_from_slice(&chunk)
            }
            Ok(None) => return serde_json::from_slice(&bytes).ok(),
            Ok(Some(_)) | Err(_) => return None,
        }
    }
}

#[tracing::instrument(skip_all, err)]
async fn fetch_receipt(request: reqwest::RequestBuilder) -> Result<Receipt, TeardownError> {
    use TeardownErrorCtx as Ctx;
    let response = request
        .timeout(Duration::from_secs(60))
        .send()
        .await
        .with_context(Ctx::operation("request selected environment receipt"))?;
    if !response.status().is_success() {
        let status = response.status();
        // Never print an arbitrary server body. Only recognized categories and
        // parsed UUIDs from the owner-authorized blocker response are displayed.
        if status == reqwest::StatusCode::CONFLICT
            && let Some(body) = bounded_refusal_body(response).await
        {
            match body["code"].as_str() {
                Some("byoc_teardown_invalid_config") => output::warning(
                    "The selected credential has an unreadable or unsupported legacy configuration. Repair its scope metadata before cleanup",
                ),
                Some("byoc_teardown_preview_changed") => output::warning(
                    "Environment scope changed since preview. No retirement was committed by this request. Review a fresh preview",
                ),
                _ => {}
            }
            if body["code"] == "byoc_teardown_blocked"
                && let Some(blockers) = body["blockers"].as_array()
            {
                for blocker in blockers.iter().take(128) {
                    let Some(app) = blocker["app_id"]
                        .as_str()
                        .and_then(|id| Uuid::parse_str(id).ok())
                    else {
                        continue;
                    };
                    let action = match blocker["reason"].as_str() {
                        Some("app_not_destroyed") => "destroy this app first with caution destroy",
                        Some("deployment_cleanup_pending") => {
                            "retry deployment cleanup with caution destroy until cleanup succeeds"
                        }
                        Some("build_in_progress") => "wait for the active build to finish",
                        Some("deployment_in_progress") => {
                            "wait for the active deployment to finish"
                        }
                        Some("ambiguous_app_scope") => {
                            "repair this app's ambiguous legacy scope before cleanup"
                        }
                        _ => continue,
                    };
                    output::warning(format!("App {app}: {action}"));
                }
            }
        }
        return Err(TeardownError::Api {
            status,
            location: std::panic::Location::caller(),
        });
    }
    let bytes = response
        .bytes()
        .await
        .with_context(Ctx::operation("read cleanup receipt"))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| refused("Malformed cleanup API receipt. Response bodies are not printed"))
}

/// Run a read-only cloud inventory by default. Execution freezes the selected
/// credential only after fresh inventory and all confirmations match.
#[tracing::instrument(skip_all, err)]
pub(crate) async fn run(client: &ApiClient, options: &Options) -> Result<(), TeardownError> {
    use TeardownErrorCtx as Ctx;
    options.validate()?;
    if client.access_token().is_some() {
        return Err(refused(
            "Environment cleanup requires an authenticated user session. Unset CAUTION_ACCESS_TOKEN and log in. Organization access tokens are not accepted",
        ));
    }
    let auth = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::operation("authenticate environment owner"))?;
    let root = client
        .config_path
        .parent()
        .ok_or_else(|| refused("Missing CLI config directory"))?;
    let runner = DockerRunner::new("docker".into(), CustomerCredentials::from_environment()?)?;
    output::status(format!(
        "Immutable cleanup engine image: {}",
        runner.image_id
    ));
    workflow(client, auth.session_id(), options, root, &runner).await
}

#[tracing::instrument(skip_all, err)]
async fn workflow(
    client: &ApiClient,
    session: &str,
    options: &Options,
    config_root: &Path,
    runner: &impl Runner,
) -> Result<(), TeardownError> {
    use TeardownErrorCtx as Ctx;
    let selected = options.validate()?;
    if client.access_token().is_some() || session.is_empty() {
        return Err(refused(
            "Environment cleanup requires an authenticated user session, not an organization access token",
        ));
    }
    let url = format!("{}/api/byoc/teardown/{selected}", client.base_url);
    let preview = fetch_receipt(client.client.get(&url).header("X-Session-ID", session)).await?;
    validate_receipt(&preview, selected)?;
    if options
        .confirm_account
        .as_ref()
        .is_some_and(|account| *account != preview.account_id)
    {
        return Err(refused(
            "AWS account confirmation does not match the API-owned scope. No retirement request was sent",
        ));
    }
    let temporary =
        tempfile::tempdir().with_context(Ctx::operation("create private preview directory"))?;
    let preview_path = temporary.path().join("receipt.json");
    write_private(
        &preview_path,
        &serde_json::to_vec(&preview).with_context(Ctx::operation("serialize preview receipt"))?,
    )?;
    let result = runner.run(&preview_path, &preview, options, false)?;
    if !result.status.success() {
        retain_preview_failure(config_root, &preview, &result)?;
        return Err(refused(
            "Cloud cleanup preview failed. No retirement request was sent. Container output is not printed because it may contain credentials",
        ));
    }
    let plan_result: Result<Plan, TeardownError> =
        serde_json::from_slice(&result.stdout).map_err(|_| {
            refused("Cleanup engine returned an invalid preview. No retirement request was sent")
        });
    let (plan, manifest) = match plan_result
        .and_then(|plan| validate_plan(&plan, &preview).map(|manifest| (plan, manifest)))
    {
        Ok(valid) => valid,
        Err(error) => {
            retain_preview_failure(config_root, &preview, &result)?;
            return Err(error);
        }
    };
    output::warning(format!(
        "DESTRUCTIVE legacy BYOC cleanup inventory\nEnvironment: {}\nOrganization: {}\nProvider: {}\nAWS account: {}\nRegion: {}\nDeployment: {}\nCredential state: {}",
        preview.environment_id,
        preview.organization_id,
        preview.provider,
        preview.account_id,
        preview.region,
        preview.deployment_id,
        preview.state
    ));
    print_manifest(&manifest);
    output::status(format!("Plan SHA256: {}", plan.plan_sha256));
    let Some(confirmed_plan) = &options.confirm_plan else {
        output::status(format!(
            "Read-only preview. To execute, rerun with --environment {selected} --confirm-environment {selected} --confirm-account {} --confirm-plan {}. A fresh preview must still match.",
            preview.account_id, plan.plan_sha256
        ));
        return Ok(());
    };
    if *confirmed_plan != plan.plan_sha256 {
        return Err(refused(
            "Fresh cleanup plan differs from --confirm-plan. No retirement request was sent. Review a new preview",
        ));
    }
    if !manifest.blockers.is_empty() || !manifest.preserved_objects.is_empty() {
        return Err(refused(
            "Cleanup inventory has blockers. No retirement request was sent. Destroy dependent apps or resolve ownership/dependency blockers first",
        ));
    }
    let directory = cleanup_directory(config_root, selected)?;
    let receipt = fetch_receipt(client.client.post(&url).header("X-Session-ID", session)
        .json(&serde_json::json!({"confirm_environment": selected, "confirm_account": preview.account_id, "reviewed_receipt": preview}))).await?;
    validate_receipt(&receipt, selected)?;
    let mut expected = preview;
    expected.state = "revoked".into();
    if receipt != expected {
        return Err(refused(
            "Frozen cleanup receipt differs from the selected preview. Cloud cleanup was not started. Retry the same environment",
        ));
    }
    let receipt_path = directory.join("receipt.json");
    write_private(
        &receipt_path,
        &serde_json::to_vec(&receipt)
            .with_context(Ctx::operation("serialize frozen cleanup receipt"))?,
    )?;
    output::status(format!(
        "Platform access frozen. Cloud cleanup is not yet complete. Recovery receipt: {}",
        receipt_path.display()
    ));
    let result = runner.run(&receipt_path, &receipt, options, true)?;
    write_private(&directory.join("report.json"), &result.stdout)?;
    write_private(&directory.join("diagnostic.log"), &result.stderr)?;
    let report: Report = serde_json::from_slice(&result.stdout).map_err(|_| refused("Cleanup engine returned an invalid report. Cleanup is NOT confirmed complete. Private receipt and diagnostic files are retained for retry"))?;
    if report.provider != receipt.provider
        || report.environment_id != receipt.environment_id
        || report.organization_id != receipt.organization_id
        || report.account_id != receipt.account_id
        || report.region != receipt.region
        || !matches!(report.state.as_str(), "completed" | "partial_failure")
    {
        return Err(refused(
            "Cleanup report scope does not match the selected environment. Cleanup is NOT confirmed complete. Private recovery files are retained",
        ));
    }
    if !result.status.success() || report.state != "completed" || !report.failures.is_empty() {
        return Err(refused(
            "Cloud cleanup failed or partially failed. Cleanup is NOT complete. Retain the private receipt and report, obtain a fresh preview, then retry the same environment with all confirmations",
        ));
    }
    output::success(format!(
        "Cloud cleanup completed for environment {selected}. {} deletion results recorded. Private receipt and report retained at {}. Local .caution secrets and recovery files were not removed.",
        report.deleted.len(),
        directory.display()
    ));
    if !receipt.network_owned {
        output::warning(
            "Customer-provided VPC and subnets were retained. The entire network was not removed.",
        );
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    const ENV: Uuid = Uuid::from_u128(2);
    const ORG: Uuid = Uuid::from_u128(1);
    const CANARY: &str = "customer-secret-canary";

    fn receipt() -> Receipt {
        Receipt {
            schema_version: 1,
            provider: "aws".into(),
            environment_id: ENV,
            organization_id: ORG,
            account_id: "123456789012".into(),
            region: "us-east-1".into(),
            deployment_id: "0123456789abcdef".into(),
            vpc_id: "vpc-0123456789abcdef0".into(),
            subnet_ids: vec!["subnet-0123456789abcdef0".into()],
            launch_template_id: "lt-0123456789abcdef0".into(),
            state: "active".into(),
            app_ids: vec![Uuid::from_u128(3)],
            network_owned: true,
        }
    }

    fn manifest() -> serde_json::Value {
        serde_json::json!({
            "schema_version": 1, "provider":"aws", "environment_id":ENV,
            "organization_id":ORG, "account_id":"123456789012", "region":"us-east-1",
            "deployment_id":"0123456789abcdef", "app_ids":[Uuid::from_u128(3)],
            "vpc_id":"vpc-0123456789abcdef0", "subnet_ids":["subnet-0123456789abcdef0"],
            "launch_template_id":"lt-0123456789abcdef0",
            "resources":[{"kind":"user", "id":"caution-provisioner-0123456789abcdef",
                "region":"us-east-1", "scope_id":"0123456789abcdef", "organization_id":ORG,
                "ownership_tags":{}, "details":{"access_keys":[CANARY]}}],
            "blockers":[], "preserved_objects":[]
        })
    }

    fn customer_network_manifest() -> serde_json::Value {
        let mut value = manifest();
        value["network_owned"] = serde_json::json!(false);
        value["retained_network"] = serde_json::json!([
            {"kind":"vpc", "id":"vpc-0123456789abcdef0", "region":"us-east-1",
             "scope_id":"0123456789abcdef", "organization_id":ORG,
             "ownership_tags":{"Name":"customer-vpc", "customer-private-tag":CANARY},
             "details":{"VpcId":"vpc-0123456789abcdef0", "OwnerId":"123456789012",
                "CidrBlock":"10.0.0.0/16", "State":"available", "Tags":[
                    {"Key":"Name", "Value":"customer-vpc"},
                    {"Key":"customer-private-tag", "Value":CANARY}]}},
            {"kind":"subnet", "id":"subnet-0123456789abcdef0", "region":"us-east-1",
             "scope_id":"0123456789abcdef", "organization_id":ORG,
             "ownership_tags":{"Name":"customer-subnet"},
             "details":{"SubnetId":"subnet-0123456789abcdef0", "VpcId":"vpc-0123456789abcdef0",
                "OwnerId":"123456789012", "CidrBlock":"10.0.1.0/24", "State":"available",
                "Tags":[{"Key":"Name", "Value":"customer-subnet"}]}}
        ]);
        value
    }

    fn options(execute: bool) -> Options {
        Options {
            environment: Some(ENV),
            confirm_environment: execute.then_some(ENV),
            confirm_account: execute.then(|| "123456789012".into()),
            confirm_plan: execute.then(|| manifest_digest(&manifest()).unwrap()),
            ..Options::default()
        }
    }

    struct Fixture {
        directory: tempfile::TempDir,
        client: ApiClient,
        runner: DockerRunner,
        server: tokio::task::JoinHandle<()>,
        scope: Arc<Mutex<Receipt>>,
    }

    impl Fixture {
        async fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let events = directory.path().join("events");
            fs::write(&events, "").unwrap();
            let scope = Arc::new(Mutex::new(receipt()));
            let handler_scope = scope.clone();
            let router = axum::Router::new().fallback(move |request: axum::extract::Request| {
                let scope = handler_scope.clone();
                let events = events.clone();
                async move {
                    assert_eq!(request.uri().path(), format!("/api/byoc/teardown/{ENV}"));
                    assert_eq!(request.headers()["X-Session-ID"], "test-session");
                    let method = request.method().clone();
                    let body = axum::body::to_bytes(request.into_body(), 4096).await.unwrap();
                    assert!(!String::from_utf8_lossy(&body).contains(CANARY));
                    fs::OpenOptions::new().append(true).open(&events).unwrap()
                        .write_all(format!("{method}\n").as_bytes()).unwrap();
                    let mut scope = scope.lock().unwrap();
                    if method == reqwest::Method::POST {
                        if events.with_file_name("post-scope-drift").exists() {
                            scope.app_ids.push(Uuid::from_u128(4));
                            return (axum::http::StatusCode::CONFLICT, axum::Json(serde_json::json!({"code":"byoc_teardown_preview_changed"}))).into_response();
                        }
                        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap(), serde_json::json!({"confirm_environment":ENV,"confirm_account":"123456789012","reviewed_receipt":*scope}));
                        scope.state = "revoked".into();
                    }
                    let mut response = scope.clone();
                    if method == reqwest::Method::POST && events.with_file_name("post-response-drift").exists() {
                        response.app_ids.push(Uuid::from_u128(4));
                    }
                    axum::Json(response).into_response()
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base_url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap();
            });
            let executable = directory.path().join("mock-docker");
            let script = format!(
                r#"#!/usr/bin/python3
import json, os, pathlib, sys
root = pathlib.Path({root})
args = sys.argv[1:]
approved = {approved}
if args[:2] == ['image', 'ls']:
    assert args == ['image', 'ls', '--quiet', '--no-trunc', approved]
    with (root/'image-events').open('a') as events:
        events.write('LOOKUP\n')
    sys.stderr.write('{canary}')
    if (root/'image-present').read_text() == 'yes':
        print((root/'image-id').read_text())
    sys.exit(int((root/'lookup-status').read_text()))
if args[:1] == ['pull']:
    assert args == ['pull', approved]
    with (root/'image-events').open('a') as events:
        events.write('PULL\n')
    status = int((root/'pull-status').read_text())
    if status == 0:
        (root/'image-present').write_text('yes')
        if (root/'pulled-image-id').exists():
            (root/'image-id').write_text((root/'pulled-image-id').read_text())
    sys.stderr.write('{canary}')
    sys.exit(status)
if args[:2] == ['image', 'inspect']:
    assert args == ['image', 'inspect', '--format', '{{{{.Id}}}}', approved]
    with (root/'image-events').open('a') as events:
        events.write('INSPECT\n')
    print((root/('inspect-output' if (root/'inspect-output').exists() else 'image-id')).read_text())
    sys.stderr.write('{canary}')
    sys.exit(int((root/'inspect-status').read_text()))
assert args[:5] == ['run', '--rm', '--pull=never', '--entrypoint', 'python3']
assert '/app/environment_cleanup.py' in args
image_id = args[args.index('/app/environment_cleanup.py')-1]
assert image_id == (root/'expected-image-id').read_text()
assert approved not in args
with (root/'run-images').open('a') as images:
    images.write(image_id+'\n')
assert args[args.index('--receipt')+1] == '/run/caution/receipt.json'
assert args[args.index('--environment')+1] == '{environment}'
assert '{canary}' not in ' '.join(args)
assert os.environ['AWS_ACCESS_KEY_ID'] == 'local-access'
assert os.environ['AWS_SECRET_ACCESS_KEY'] == '{canary}'
assert os.environ['AWS_SESSION_TOKEN'] == 'local-token'
assert 'AWS_SESSION_TOKEN' in args
assert 'AWS_EC2_METADATA_DISABLED=true' in args
mount = args[args.index('--mount')+1]
assert mount.endswith(',dst=/run/caution/receipt.json,readonly')
receipt_path = pathlib.Path(mount.split(',src=',1)[1].split(',dst=',1)[0])
assert receipt_path.stat().st_mode & 0o777 == 0o600
scope = json.loads(receipt_path.read_text())
if (root/'require-customer-network').exists():
    assert scope['network_owned'] is False
execute = '--confirm-plan' in args
if not execute and (root/'mutate-tag').exists():
    (root/'image-id').write_text('sha256:'+'b'*64)
with (root/'events').open('a') as events:
    events.write('EXECUTE\n' if execute else 'PREVIEW\n')
if execute:
    assert '--execute' in args
    assert scope['state'] == 'revoked'
    assert (root/'events').read_text().splitlines()[-2] == 'POST'
    assert receipt_path == root/'byoc-cleanup'/'{environment}'/'receipt.json'
    assert args[args.index('--confirm-environment')+1] == '{environment}'
    assert args[args.index('--confirm-account')+1] == '123456789012'
sys.stderr.write('{canary}')
sys.stdout.write((root/('report-output' if execute else 'plan-output')).read_text())
sys.exit(int((root/('execute-status' if execute else 'preview-status')).read_text()))
"#,
                root = serde_json::to_string(&directory.path()).unwrap(),
                approved = serde_json::to_string(super::super::BYOC_PROVISIONER_IMAGE).unwrap(),
                environment = ENV,
                canary = CANARY
            );
            fs::write(&executable, script).unwrap();
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
            let image_id = format!("sha256:{}", "a".repeat(64));
            for (name, value) in [
                ("image-id", image_id.as_str()),
                ("expected-image-id", image_id.as_str()),
                ("image-present", "yes"),
                ("lookup-status", "0"),
                ("pull-status", "0"),
                ("inspect-status", "0"),
                ("image-events", ""),
            ] {
                fs::write(directory.path().join(name), value).unwrap();
            }
            let client = ApiClient {
                base_url,
                client: reqwest::Client::new(),
                config_path: directory.path().join("config.json"),
                deployment_path: None,
                verbose: false,
                qr: false,
                access_token: None,
                workdir: None,
                waiting: None,
            };
            let runner = DockerRunner::new(
                executable,
                CustomerCredentials {
                    access_key: "local-access".into(),
                    secret_key: CANARY.into(),
                    session_token: Some("local-token".into()),
                },
            )
            .unwrap();
            let fixture = Self {
                directory,
                client,
                runner,
                server,
                scope,
            };
            fixture.set_plan(manifest());
            fixture.set_report("completed", 0);
            fs::write(fixture.path("preview-status"), "0").unwrap();
            fixture
        }

        fn path(&self, name: &str) -> PathBuf {
            self.directory.path().join(name)
        }

        fn set_plan(&self, manifest: serde_json::Value) {
            let hash = manifest_digest(&manifest).unwrap();
            fs::write(
                self.path("plan-output"),
                serde_json::json!({"manifest":manifest,"plan_sha256":hash}).to_string(),
            )
            .unwrap();
        }

        fn set_report(&self, state: &str, status: i32) {
            fs::write(self.path("report-output"), serde_json::json!({"provider":"aws","environment_id":ENV,"organization_id":ORG,"account_id":"123456789012","region":"us-east-1","state":state,"deleted":[],"failures": if state == "completed" {vec![]} else {vec![CANARY]}}).to_string()).unwrap();
            fs::write(self.path("execute-status"), status.to_string()).unwrap();
        }

        async fn run(&self, options: &Options) -> Result<(), TeardownError> {
            workflow(
                &self.client,
                "test-session",
                options,
                self.directory.path(),
                &self.runner,
            )
            .await
        }

        fn events(&self) -> String {
            fs::read_to_string(self.path("events")).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    #[tokio::test]
    async fn cleanup_uses_one_immutable_image_even_if_approved_tag_changes() {
        let fixture = Fixture::new().await;
        assert_eq!(
            fs::read_to_string(fixture.path("image-events")).unwrap(),
            "PULL\nINSPECT\n"
        );
        fs::write(fixture.path("mutate-tag"), "yes").unwrap();
        fixture.run(&options(true)).await.unwrap();
        let resolved = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            fs::read_to_string(fixture.path("run-images")).unwrap(),
            format!("{resolved}\n{resolved}\n")
        );
        assert_eq!(
            fs::read_to_string(fixture.path("image-id")).unwrap(),
            format!("sha256:{}", "b".repeat(64))
        );
        assert_eq!(
            fs::read_to_string(fixture.path("image-events")).unwrap(),
            "PULL\nINSPECT\n"
        );
    }

    #[tokio::test]
    async fn approved_image_is_always_refreshed_and_update_failure_refuses_cached_image() {
        let fixture = Fixture::new().await;
        fs::write(fixture.path("image-events"), "").unwrap();
        let refreshed = format!("sha256:{}", "b".repeat(64));
        fs::write(fixture.path("pulled-image-id"), &refreshed).unwrap();
        assert_eq!(
            resolve_cleanup_image(&fixture.runner.executable).unwrap(),
            refreshed
        );
        assert_eq!(
            fs::read_to_string(fixture.path("image-events")).unwrap(),
            "PULL\nINSPECT\n"
        );
        fs::write(fixture.path("image-events"), "").unwrap();
        fs::write(fixture.path("image-present"), "yes").unwrap();
        fs::write(fixture.path("pull-status"), "1").unwrap();
        let error = resolve_cleanup_image(&fixture.runner.executable).unwrap_err();
        assert!(!format!("{error:?}").contains(CANARY));
        assert_eq!(
            fs::read_to_string(fixture.path("image-events")).unwrap(),
            "PULL\n"
        );
        assert_eq!(fixture.events(), "");
    }

    #[tokio::test]
    async fn image_inspection_must_return_a_full_immutable_sha256_id() {
        let fixture = Fixture::new().await;
        for malformed in [
            "latest".to_string(),
            "sha256:abc".to_string(),
            format!("sha256:{}", "G".repeat(64)),
            format!("sha256:{}\nsha256:{}", "a".repeat(64), "b".repeat(64)),
            CANARY.into(),
        ] {
            fs::write(fixture.path("inspect-output"), malformed).unwrap();
            let error = resolve_cleanup_image(&fixture.runner.executable).unwrap_err();
            assert!(!format!("{error:?}").contains(CANARY));
        }
        assert_eq!(fixture.events(), "");
        assert!(!fixture.path("run-images").exists());
    }

    #[tokio::test]
    async fn preview_gets_inventory_and_runs_readonly_container_without_post() {
        let fixture = Fixture::new().await;
        fixture.run(&options(false)).await.unwrap();
        assert_eq!(fixture.events(), "GET\nPREVIEW\n");
        assert!(!fixture.path("byoc-cleanup").exists());
    }

    #[tokio::test]
    async fn organization_tokens_are_refused_before_any_http_or_process() {
        let mut fixture = Fixture::new().await;
        fixture.client.access_token = Some("organization-token".into());
        assert!(fixture.run(&options(true)).await.is_err());
        assert!(run(&fixture.client, &options(false)).await.is_err());
        assert_eq!(fixture.events(), "");
    }

    #[tokio::test]
    async fn confirmations_and_provider_fail_closed_before_post() {
        let fixture = Fixture::new().await;
        let mut incomplete = options(true);
        incomplete.confirm_account = None;
        assert!(fixture.run(&incomplete).await.is_err());
        assert_eq!(fixture.events(), "");
        let mut mismatch = options(true);
        mismatch.confirm_account = Some("999999999999".into());
        assert!(fixture.run(&mismatch).await.is_err());
        assert_eq!(fixture.events(), "GET\n");
        fixture.scope.lock().unwrap().provider = "gcp".into();
        assert!(fixture.run(&options(true)).await.is_err());
        assert_eq!(fixture.events(), "GET\nGET\n");
    }

    #[tokio::test]
    async fn fresh_plan_drift_is_refused_before_freeze() {
        let fixture = Fixture::new().await;
        let mut changed = manifest();
        changed["preserved_objects"] = serde_json::json!([{"bucket":"caution-0123456789abcdef-images", "key":"new-object", "version_id":null, "reason":"unknown namespace"}]);
        fixture.set_plan(changed);
        assert!(fixture.run(&options(true)).await.is_err());
        assert_eq!(fixture.events(), "GET\nPREVIEW\n");
        assert_eq!(fixture.scope.lock().unwrap().state, "active");
    }

    #[tokio::test]
    async fn changed_scope_is_rejected_by_freeze_before_cloud_execution() {
        let fixture = Fixture::new().await;
        fs::write(fixture.path("post-scope-drift"), "yes").unwrap();
        assert!(fixture.run(&options(true)).await.is_err());
        assert_eq!(fixture.events(), "GET\nPREVIEW\nPOST\n");
        assert_eq!(fixture.scope.lock().unwrap().state, "active");
        assert!(
            !fixture
                .path(&format!("byoc-cleanup/{ENV}/receipt.json"))
                .exists()
        );
    }

    #[tokio::test]
    async fn mismatched_frozen_receipt_is_still_refused_before_cloud_execution() {
        let fixture = Fixture::new().await;
        fs::write(fixture.path("post-response-drift"), "yes").unwrap();
        assert!(fixture.run(&options(true)).await.is_err());
        assert_eq!(fixture.events(), "GET\nPREVIEW\nPOST\n");
        assert!(
            !fixture
                .path(&format!("byoc-cleanup/{ENV}/receipt.json"))
                .exists()
        );
    }

    #[tokio::test]
    async fn post_precedes_execution_and_completed_report_is_required() {
        let fixture = Fixture::new().await;
        fixture.run(&options(true)).await.unwrap();
        assert_eq!(fixture.events(), "GET\nPREVIEW\nPOST\nEXECUTE\n");
        let saved = fixture.path(&format!("byoc-cleanup/{ENV}/receipt.json"));
        assert_eq!(
            fs::metadata(&saved).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            serde_json::from_slice::<Receipt>(&fs::read(saved).unwrap())
                .unwrap()
                .state,
            "revoked"
        );
    }

    #[tokio::test]
    async fn customer_network_flag_reaches_preview_execution_and_replay() {
        let f = Fixture::new().await;
        f.scope.lock().unwrap().network_owned = false;
        fs::write(f.path("require-customer-network"), "").unwrap();
        let value = customer_network_manifest();
        f.set_plan(value.clone());
        let mut confirmed = options(true);
        confirmed.confirm_plan = Some(manifest_digest(&value).unwrap());
        for _ in 0..2 {
            f.run(&confirmed).await.unwrap();
            let saved = f.path(&format!("byoc-cleanup/{ENV}/receipt.json"));
            let value: serde_json::Value =
                serde_json::from_slice(&fs::read(saved).unwrap()).unwrap();
            assert_eq!(value["network_owned"], false);
            assert_eq!(value.as_object().unwrap().len(), 13);
        }
        assert_eq!(
            f.events(),
            "GET\nPREVIEW\nPOST\nEXECUTE\nGET\nPREVIEW\nPOST\nEXECUTE\n"
        );
    }

    #[tokio::test]
    async fn retained_network_snapshot_drift_is_refused_before_retirement() {
        let f = Fixture::new().await;
        f.scope.lock().unwrap().network_owned = false;
        let mut value = customer_network_manifest();
        let mut confirmed = options(true);
        confirmed.confirm_plan = Some(manifest_digest(&value).unwrap());
        value["retained_network"][0]["details"]["CidrBlock"] = "10.1.0.0/16".into();
        f.set_plan(value);
        assert!(f.run(&confirmed).await.is_err());
        assert_eq!(f.events(), "GET\nPREVIEW\n");
        assert_eq!(f.scope.lock().unwrap().state, "active");
    }

    #[tokio::test]
    async fn customer_network_destructive_rows_are_refused_before_retirement_without_overlap() {
        for (kind, id) in [
            ("vpc", "vpc-aaaaaaaa"),
            ("subnet", "subnet-aaaaaaaa"),
            ("internet-gateway", "igw-aaaaaaaa"),
            ("route-table", "rtb-aaaaaaaa"),
            ("network-acl", "acl-aaaaaaaa"),
        ] {
            let f = Fixture::new().await;
            f.scope.lock().unwrap().network_owned = false;
            let mut value = customer_network_manifest();
            value["resources"][0]["kind"] = kind.into();
            value["resources"][0]["id"] = id.into();
            value["resources"][0]["ownership_tags"] = serde_json::json!({
                "caution:deployment-id":"0123456789abcdef", "caution:organization-id":ORG
            });
            assert!(
                value["retained_network"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|retained| { retained["kind"] != kind || retained["id"] != id })
            );
            let mut confirmed = options(true);
            confirmed.confirm_plan = Some(manifest_digest(&value).unwrap());
            f.set_plan(value);
            assert!(f.run(&confirmed).await.is_err(), "must preserve {kind}");
            assert_eq!(f.events(), "GET\nPREVIEW\n", "must not retire for {kind}");
            assert_eq!(f.scope.lock().unwrap().state, "active");
        }
    }

    #[test]
    fn customer_network_still_allows_owned_builder_security_group_cleanup() {
        let mut receipt = receipt();
        receipt.network_owned = false;
        let mut value = customer_network_manifest();
        value["resources"][0]["kind"] = "security-group".into();
        value["resources"][0]["id"] = "sg-aaaaaaaa".into();
        value["resources"][0]["ownership_tags"] = serde_json::json!({
            "caution:deployment-id":"0123456789abcdef", "caution:organization-id":ORG
        });
        let plan = Plan {
            plan_sha256: manifest_digest(&value).unwrap(),
            manifest: value,
        };
        assert!(validate_plan(&plan, &receipt).is_ok());
    }

    #[tokio::test]
    async fn customer_network_with_legacy_owned_manifest_is_refused_before_retirement() {
        let f = Fixture::new().await;
        f.scope.lock().unwrap().network_owned = false;
        assert!(f.run(&options(true)).await.is_err());
        assert_eq!(f.events(), "GET\nPREVIEW\n");
        assert_eq!(f.scope.lock().unwrap().state, "active");
    }

    #[tokio::test]
    async fn partial_failure_retains_private_diagnostics_and_retries_revoked_scope() {
        let fixture = Fixture::new().await;
        fixture.set_report("partial_failure", 1);
        let error = fixture.run(&options(true)).await.unwrap_err();
        assert!(error.to_string().contains("NOT complete"));
        assert!(!format!("{error:?}").contains(CANARY));
        let report = fixture.path(&format!("byoc-cleanup/{ENV}/report.json"));
        assert!(fs::read_to_string(&report).unwrap().contains(CANARY));
        assert_eq!(
            fs::metadata(report).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fixture.set_report("completed", 0);
        fixture.run(&options(true)).await.unwrap();
        assert_eq!(
            fixture.events(),
            "GET\nPREVIEW\nPOST\nEXECUTE\nGET\nPREVIEW\nPOST\nEXECUTE\n"
        );
    }

    #[tokio::test]
    async fn engine_drift_nonzero_and_mismatched_reports_are_never_success() {
        let fixture = Fixture::new().await;
        fixture.set_report("completed", 1);
        assert!(fixture.run(&options(true)).await.is_err());
        fixture.set_report("completed", 0);
        let mut report: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.path("report-output")).unwrap()).unwrap();
        report["account_id"] = "999999999999".into();
        fs::write(fixture.path("report-output"), report.to_string()).unwrap();
        assert!(fixture.run(&options(true)).await.is_err());
    }

    #[tokio::test]
    async fn untrusted_process_failure_does_not_leak_output() {
        let fixture = Fixture::new().await;
        fs::write(fixture.path("preview-status"), "1").unwrap();
        fs::write(fixture.path("plan-output"), CANARY).unwrap();
        let error = fixture.run(&options(true)).await.unwrap_err();
        assert!(!format!("{error:?}").contains(CANARY));
        assert_eq!(fixture.events(), "GET\nPREVIEW\n");
        let diagnostic = fixture.path(&format!("byoc-cleanup/{ENV}/preview-diagnostic.log"));
        assert_eq!(
            fs::metadata(&diagnostic).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_to_string(diagnostic).unwrap(), CANARY);
        assert!(
            fixture
                .path(&format!("byoc-cleanup/{ENV}/preview-receipt.json"))
                .is_file()
        );
    }

    #[test]
    fn canonical_digest_matches_python_ascii_unicode_and_sorted_keys() {
        let value = serde_json::json!({"z":"é😀\u{7f}","a":["x",1]});
        assert_eq!(
            manifest_digest(&value).unwrap(),
            "7092f30b63bc61b343865908f63d3f85087ac58436f1f435885a8f7a793bfaf8"
        );
    }

    #[tokio::test]
    async fn manifest_scope_digest_and_blockers_are_checked_before_post() {
        let fixture = Fixture::new().await;
        let mut wrong_scope = manifest();
        wrong_scope["account_id"] = "999999999999".into();
        fixture.set_plan(wrong_scope);
        assert!(fixture.run(&options(true)).await.is_err());
        let mut blocked = manifest();
        blocked["blockers"] = serde_json::json!(["live dependent app"]);
        let mut confirmation = options(true);
        confirmation.confirm_plan = Some(manifest_digest(&blocked).unwrap());
        fixture.set_plan(blocked);
        assert!(fixture.run(&confirmation).await.is_err());
        assert_eq!(fixture.events(), "GET\nPREVIEW\nGET\nPREVIEW\n");
        let mut forged = serde_json::json!({"manifest":manifest(),"plan_sha256":"a".repeat(64)});
        fs::write(fixture.path("plan-output"), forged.to_string()).unwrap();
        assert!(fixture.run(&options(true)).await.is_err());
        forged["manifest"] = CANARY.into();
        fs::write(fixture.path("plan-output"), forged.to_string()).unwrap();
        let error = fixture.run(&options(true)).await.unwrap_err();
        assert!(!format!("{error:?}").contains(CANARY));
        assert!(!fixture.events().contains("POST"));
    }

    #[test]
    fn receipt_network_ownership_preserves_exact_legacy_bytes() {
        let old = r#"{"schema_version":1,"provider":"aws","environment_id":"00000000-0000-0000-0000-000000000002","organization_id":"00000000-0000-0000-0000-000000000001","account_id":"123456789012","region":"us-east-1","deployment_id":"0123456789abcdef","vpc_id":"vpc-0123456789abcdef0","subnet_ids":["subnet-0123456789abcdef0"],"launch_template_id":"lt-0123456789abcdef0","state":"active","app_ids":["00000000-0000-0000-0000-000000000003"]}"#;
        let parsed: Receipt = serde_json::from_str(old).unwrap();
        assert_eq!(parsed, receipt());
        assert_eq!(serde_json::to_string(&parsed).unwrap(), old);
        let mut value: serde_json::Value = serde_json::from_str(old).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 12);
        for owned in [true, false] {
            value["network_owned"] = serde_json::json!(owned);
            let parsed: Receipt = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(parsed.network_owned, owned);
            assert!(validate_receipt(&parsed, ENV).is_ok());
            if owned {
                assert_eq!(serde_json::to_string(&parsed).unwrap(), old);
            } else {
                assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
            }
        }
        for invalid in [
            serde_json::json!(null),
            serde_json::json!("false"),
            serde_json::json!(0),
            serde_json::json!([]),
            serde_json::json!({}),
        ] {
            value["network_owned"] = invalid;
            assert!(serde_json::from_value::<Receipt>(value.clone()).is_err());
            assert!(serde_json::from_str::<Receipt>(&value.to_string()).is_err());
        }
    }

    #[test]
    fn manifest_network_ownership_must_match_receipt_including_legacy_default() {
        for owned in [true, false] {
            let mut receipt = receipt();
            receipt.network_owned = owned;
            for supplied in [None, Some(true), Some(false)] {
                let mut value = manifest();
                if let Some(supplied) = supplied {
                    value["network_owned"] = serde_json::json!(supplied);
                }
                let plan = Plan {
                    plan_sha256: manifest_digest(&value).unwrap(),
                    manifest: value,
                };
                assert_eq!(
                    validate_plan(&plan, &receipt).is_ok(),
                    owned == supplied.unwrap_or(true)
                );
            }
        }
        for invalid in [
            serde_json::json!(null),
            serde_json::json!("false"),
            serde_json::json!(0),
            serde_json::json!([]),
            serde_json::json!({}),
        ] {
            let mut value = manifest();
            value["network_owned"] = invalid;
            let plan = Plan {
                plan_sha256: manifest_digest(&value).unwrap(),
                manifest: value,
            };
            assert!(validate_plan(&plan, &receipt()).is_err());
        }
    }

    #[test]
    fn retained_network_rows_require_matching_scope_and_disjoint_destructive_resources() {
        let mut receipt = receipt();
        receipt.network_owned = false;
        for kind in [
            "vpc",
            "subnet",
            "internet-gateway",
            "route-table",
            "network-acl",
            "security-group",
        ] {
            let mut value = customer_network_manifest();
            value["retained_network"][0]["kind"] = kind.into();
            let plan = Plan {
                plan_sha256: manifest_digest(&value).unwrap(),
                manifest: value,
            };
            assert!(validate_plan(&plan, &receipt).is_ok());
        }
        for (field, invalid) in [
            ("region", serde_json::json!("eu-west-1")),
            ("scope_id", serde_json::json!("fedcba9876543210")),
            ("organization_id", serde_json::json!(Uuid::from_u128(99))),
            ("kind", serde_json::json!("instance")),
            ("id", serde_json::json!("")),
            ("id", serde_json::json!("vpc-01234567\n")),
            ("ownership_tags", serde_json::json!([])),
            ("details", serde_json::json!(null)),
        ] {
            let mut value = customer_network_manifest();
            value["retained_network"][0][field] = invalid;
            let plan = Plan {
                plan_sha256: manifest_digest(&value).unwrap(),
                manifest: value,
            };
            assert!(
                validate_plan(&plan, &receipt).is_err(),
                "must reject {field}"
            );
        }
        let mut value = customer_network_manifest();
        let retained = value["retained_network"][0].clone();
        value["resources"].as_array_mut().unwrap().push(retained);
        let plan = Plan {
            plan_sha256: manifest_digest(&value).unwrap(),
            manifest: value,
        };
        assert!(validate_plan(&plan, &receipt).is_err());
        let mut value = customer_network_manifest();
        value["network_owned"] = true.into();
        receipt.network_owned = true;
        let plan = Plan {
            plan_sha256: manifest_digest(&value).unwrap(),
            manifest: value,
        };
        assert!(validate_plan(&plan, &receipt).is_err());
    }

    #[test]
    fn legacy_selectors_and_invalid_receipts_are_refused() {
        for options in [
            Options {
                force: true,
                ..options(false)
            },
            Options {
                local: true,
                ..options(false)
            },
            Options {
                bring_your_own_cloud: true,
                ..options(false)
            },
            Options {
                platform: Some("aws".into()),
                ..options(false)
            },
        ] {
            assert!(options.validate().is_err());
        }
        for field in [
            "schema_version",
            "environment_id",
            "organization_id",
            "account_id",
            "deployment_id",
            "vpc_id",
            "subnet_ids",
            "launch_template_id",
            "state",
            "app_ids",
        ] {
            let mut value = serde_json::to_value(receipt()).unwrap();
            value[field] = match field {
                "schema_version" => 2.into(),
                "environment_id" | "organization_id" => Uuid::nil().to_string().into(),
                "app_ids" => serde_json::json!([Uuid::from_u128(4), Uuid::from_u128(3)]),
                "subnet_ids" => serde_json::json!(["subnet-01234567", "subnet-01234567"]),
                _ => "invalid".into(),
            };
            let invalid: Receipt = serde_json::from_value(value).unwrap();
            assert!(validate_receipt(&invalid, ENV).is_err(), "{field}");
        }
    }
}
