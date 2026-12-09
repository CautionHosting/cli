// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Shared BYOC environments. Bootstrap credentials stay in the local Docker process.
//! Only delegated environment handoffs are registered, and app requests are journaled
//! before provisioning so an interrupted request never allocates a successor app.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use dterror::{BoxError, CtxError, Location, ResultExt};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{BYOC_PROVISIONER_IMAGE, ByocInitOptions, detect_aws_credentials};
use crate::{ApiClient, CheckoutLink, output};

const PROVISIONING_TIMEOUT: Duration = Duration::from_secs(20 * 60);
/// How long environment registration keeps retrying while AWS activates a new key.
#[cfg(not(test))]
const ACCESS_PENDING_DEADLINE: Duration = Duration::from_secs(5 * 60);
#[cfg(test)]
const ACCESS_PENDING_DEADLINE: Duration = Duration::from_millis(200);
#[cfg(not(test))]
const ACCESS_PENDING_RETRY_DELAY: Duration = Duration::from_secs(15);
#[cfg(test)]
const ACCESS_PENDING_RETRY_DELAY: Duration = Duration::from_millis(1);
const JOURNAL_NAME: &str = "byoc-init-v2.json";

mod private_network;
#[cfg(unix)]
mod recovery;
use private_network::PrivateNetwork;

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum SharedInitError {
    #[error("shared BYOC operation failed: {operation}; recovery state was retained [{location}]")]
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
        "Environment retirement refused: dependent apps remain. Run caution destroy <id> first for each app: {commands} [{location}]"
    )]
    DependentApps {
        commands: String,
        #[location]
        location: Location,
    },
    #[error(
        "shared BYOC API returned {status} during {operation}; retry the same init command, local recovery state was retained [{location}]"
    )]
    Api {
        operation: &'static str,
        status: reqwest::StatusCode,
        /// The API asked to retry later (`Retry-After`), as opposed to a proxy error.
        retry_after: bool,
        #[location]
        location: Location,
    },
}

#[track_caller]
#[tracing::instrument(skip_all)]
fn refused(message: &'static str) -> SharedInitError {
    SharedInitError::Refused {
        message,
        location: std::panic::Location::caller(),
    }
}

/// Deliberately never include credential-bearing payloads in diagnostics.
struct SecretHandoff(String);

impl fmt::Debug for SecretHandoff {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretHandoff([REDACTED])")
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
struct Environment {
    id: Uuid,
    organization_id: Uuid,
    account_id: String,
    region: String,
    bucket: String,
    state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_network: Option<PrivateNetwork>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
struct AppRequest {
    id: Uuid,
    environment_id: Uuid,
    resource_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    share_with: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    private_network: Option<PrivateNetwork>,
}

#[derive(Debug, Deserialize)]
struct AppLink {
    environment_id: Uuid,
    network_id: Uuid,
    status: String,
}

// Configuration may contain application secrets, so it is neither retained nor Debugged.
#[derive(Deserialize)]
struct App {
    id: Uuid,
    resource_name: String,
    git_url: String,
    state: String,
    byoc: AppLink,
}

#[derive(Debug, Deserialize, Serialize)]
struct PendingInit {
    server_url: String,
    organization_id: Uuid,
    request: AppRequest,
    region: String,
    bootstrap: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    local: bool,
}

/// Metadata only. Never deserialize delegated secrets into a Debug-derived value.
#[derive(Deserialize)]
struct HandoffMetadata {
    schema_version: u64,
    kind: String,
    organization_id: Uuid,
    environment_id: Uuid,
    aws_region: String,
    #[serde(default)]
    private_network: Option<PrivateNetwork>,
}

#[tracing::instrument(skip_all, err)]
pub(super) fn uses_v2(
    client: &ApiClient,
    source_directory: &Path,
    config_path: Option<&Path>,
    options: &ByocInitOptions,
) -> Result<bool, SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    let (private, _) = private_network::requested(source_directory, options)?;
    if private.is_some() {
        validate_options(options, private.as_ref())?;
        return Ok(true);
    }
    if options.share_with.is_some() || options.environment.is_some() {
        validate_options(options, None)?;
        return Ok(true);
    }
    let legacy = options.local || options.vpc.vpc_id.is_some() || options.vpc.subnet_ids.is_some();
    let Some(path) = config_path else {
        return Ok(!legacy);
    };
    // Preserve v1's authentication-before-reading-credentials contract.
    client
        .require_existing_authenticated_config()
        .with_context(Ctx::operation("authenticate config import"))?;
    let handoff = fs::read_to_string(path).with_context(Ctx::operation("read config import"))?;
    if handoff
        .trim_start()
        .starts_with("-----BEGIN PGP MESSAGE-----")
    {
        // Ciphertext has no inspectable schema. An explicit environment selector
        // opts into v2; without it legacy encrypted imports remain unchanged.
        return Ok(false);
    }
    let metadata: serde_json::Value = serde_json::from_str(&handoff).map_err(|_| {
        refused("Invalid config import metadata; credential contents were redacted")
    })?;
    let v2 = metadata
        .get("schema_version")
        .and_then(|value| value.as_u64())
        == Some(2);
    if v2 {
        validate_options(options, None)?;
    }
    Ok(v2)
}

#[tracing::instrument(skip_all, err)]
fn validate_options(
    options: &ByocInitOptions,
    private: Option<&PrivateNetwork>,
) -> Result<(), SharedInitError> {
    if let Some(private) = private {
        return private.validate();
    }
    if options.local {
        return Err(refused(
            "--local is unsupported for shared BYOC v2: apps are provisioned by the server",
        ));
    }
    if options.vpc.vpc_id.is_some() || options.vpc.subnet_ids.is_some() {
        return Err(refused(
            "--vpc-id and --subnet-ids are legacy-only and cannot be used with shared BYOC v2. Import an existing schema-v1 handoff with --config instead",
        ));
    }
    Ok(())
}

#[tracing::instrument(skip_all, err)]
fn select_environment<'a>(
    environments: &'a [Environment],
    organization_id: Uuid,
    selected: Option<Uuid>,
    region: Option<&str>,
) -> Result<Option<&'a Environment>, SharedInitError> {
    let mut active = environments.iter().filter(|environment| {
        environment.organization_id == organization_id && environment.state == "active"
    });
    let environment = if let Some(selected) = selected {
        Some(
            active
                .find(|environment| environment.id == selected)
                .ok_or_else(|| {
                    refused(
                        "The selected BYOC environment is not active in your primary organization",
                    )
                })?,
        )
    } else {
        let first = active.next();
        if active.next().is_some() {
            return Err(refused(
                "Multiple active BYOC environments exist. Select one with --byoc-environment=<environment UUID> or --share-with=<app UUID>",
            ));
        }
        first
    };
    if let Some(environment) = environment
        && region.is_some_and(|region| region != environment.region)
    {
        return Err(refused(
            "--region does not match the selected BYOC environment",
        ));
    }
    Ok(environment)
}

#[tracing::instrument(skip_all, err)]
fn private_dir(path: &Path) -> Result<(), SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    fs::create_dir_all(path).with_context(Ctx::operation("create private recovery directory"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .with_context(Ctx::operation("secure private recovery directory"))?;
    }
    Ok(())
}

/// Publish a complete journal atomically without replacing another init's identity.
#[tracing::instrument(skip_all, err)]
fn persist_pending(path: &Path, pending: &PendingInit) -> Result<(), SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    let parent = path
        .parent()
        .ok_or_else(|| refused("Missing BYOC journal directory"))?;
    private_dir(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(Ctx::operation("create init journal"))?;
    serde_json::to_writer_pretty(&mut temporary, pending)
        .with_context(Ctx::operation("serialize init journal"))?;
    temporary
        .flush()
        .with_context(Ctx::operation("flush init journal"))?;
    temporary
        .as_file()
        .sync_all()
        .with_context(Ctx::operation("sync init journal"))?;
    temporary
        .persist_noclobber(path)
        .map_err(|error| error.error)
        .with_context(Ctx::operation(
            "publish init journal without replacing an existing identity",
        ))?;
    fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .with_context(Ctx::operation("sync init journal directory"))?;
    Ok(())
}

#[tracing::instrument(skip_all, err)]
fn load_pending(path: &Path) -> Result<Option<PendingInit>, SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    let contents = match fs::read(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(Ctx::operation("read existing init journal")),
    };
    serde_json::from_slice(&contents)
        .map(Some)
        .with_context(Ctx::operation("parse existing init journal"))
}

#[tracing::instrument(skip_all, err)]
fn validate_resume(
    pending: &PendingInit,
    server_url: &str,
    organization_id: Uuid,
    name: &str,
    selected: Option<Uuid>,
    share_with: Option<Uuid>,
    region: Option<&str>,
) -> Result<(), SharedInitError> {
    if let Some(private) = &pending.request.private_network {
        private.validate()?;
    }
    if pending.server_url != server_url
        || pending.organization_id != organization_id
        || pending.request.resource_name != name
        || selected.is_some_and(|id| id != pending.request.environment_id)
        || share_with.is_some_and(|id| Some(id) != pending.request.share_with)
        || region.is_some_and(|region| region != pending.region)
    {
        return Err(refused(
            "The pending BYOC init has different server, organization, app name, environment, region, or sharing input. Retry the original command, do not replace its saved app ID",
        ));
    }
    Ok(())
}

#[tracing::instrument(skip_all, err)]
fn validate_checkout(
    link: &CheckoutLink,
    pending: Option<&PendingInit>,
) -> Result<(), SharedInitError> {
    if !link.is_linked() {
        return Ok(());
    }
    if let Some(pending) = pending
        && (link.resource_id.as_deref() == Some(pending.request.id.to_string().as_str())
            || !link.deployment_file_exists)
    {
        return Ok(());
    }
    Err(refused(
        "This checkout already has an app link. Use caution init to relink it, or a fresh checkout for shared BYOC creation. The existing link was not changed",
    ))
}

#[tracing::instrument(skip_all, err)]
async fn response_json<T: serde::de::DeserializeOwned>(
    request: reqwest::RequestBuilder,
    operation: &'static str,
) -> Result<T, SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    let response = request
        .timeout(PROVISIONING_TIMEOUT)
        .send()
        .await
        .with_context(Ctx::operation(operation))?;
    if !response.status().is_success() {
        // Do not echo arbitrary API response bodies, which may reflect credentials.
        return Err(SharedInitError::Api {
            operation,
            status: response.status(),
            retry_after: response
                .headers()
                .contains_key(reqwest::header::RETRY_AFTER),
            location: std::panic::Location::caller(),
        });
    }
    response.json().await.map_err(|_| refused("The shared BYOC API returned an invalid response; response contents were redacted and recovery state was retained"))
}

#[tracing::instrument(skip_all, err)]
async fn environments(
    client: &ApiClient,
    session: &str,
) -> Result<Vec<Environment>, SharedInitError> {
    response_json(
        client
            .client
            .get(format!("{}/api/byoc/environments", client.base_url))
            .header("X-Session-ID", session),
        "list BYOC environments",
    )
    .await
}

/// Local bootstrap is an owner capability, not an inference from visible environments
/// or RBAC rules. Check the authenticated user's organization before reading AWS
/// credentials, creating recovery files, or reusing a retained delegated key.
#[tracing::instrument(skip_all, err)]
async fn require_bootstrap_owner(
    client: &ApiClient,
    session: &str,
    organization_id: Uuid,
) -> Result<(), SharedInitError> {
    if client.access_token().is_some() {
        return Err(refused(
            "Only an authenticated organization owner can bootstrap a BYOC environment. Ask an owner to register one, then retry against the registered environment",
        ));
    }
    #[derive(Deserialize)]
    struct Identity {
        organization_id: Option<Uuid>,
        organization_role: Option<String>,
    }
    let identity: Identity = response_json(
        client
            .client
            .get(format!("{}/api/users/me", client.base_url))
            .header("X-Session-ID", session),
        "verify environment bootstrap owner",
    )
    .await?;
    if identity.organization_id != Some(organization_id)
        || identity.organization_role.as_deref() != Some("owner")
    {
        return Err(refused(
            "Only an authenticated owner of this organization can bootstrap a BYOC environment. Ask an owner to register one, then retry against the registered environment",
        ));
    }
    Ok(())
}

#[tracing::instrument(skip_all, err)]
async fn source_app(client: &ApiClient, session: &str, id: Uuid) -> Result<App, SharedInitError> {
    let app: App = match response_json(
        client
            .client
            .get(format!("{}/api/byoc/apps/{id}", client.base_url))
            .header("X-Session-ID", session),
        "read shared source app",
    )
    .await
    {
        Err(SharedInitError::Api { status, .. }) if status == reqwest::StatusCode::NOT_FOUND => {
            return Err(refused(
                "--share-with app not found. It takes the ID of a shared-environment BYOC app in your organization, not a network ID, a legacy BYOC app or a fully managed app",
            ));
        }
        result => result?,
    };
    if app.id != id {
        return Err(refused(
            "The BYOC source app response has an unexpected identity",
        ));
    }
    Ok(app)
}

#[tracing::instrument(skip_all, err)]
fn handoff_metadata(handoff: &SecretHandoff) -> Result<Option<HandoffMetadata>, SharedInitError> {
    if handoff
        .0
        .trim_start()
        .starts_with("-----BEGIN PGP MESSAGE-----")
    {
        return Ok(None);
    }
    let metadata: HandoffMetadata = serde_json::from_str(&handoff.0).map_err(|_| {
        refused("Invalid schema-v2 environment handoff metadata; credential contents were redacted")
    })?;
    if let Some(network) = &metadata.private_network {
        network.validate()?;
    }
    if metadata.schema_version != 2 || metadata.kind != "byoc_environment" {
        return Err(refused(
            "Expected schema_version 2 and kind byoc_environment",
        ));
    }
    Ok(Some(metadata))
}

#[tracing::instrument(skip_all, err)]
async fn register_environment(
    client: &ApiClient,
    session: &str,
    organization_id: Uuid,
    environment_id: Option<Uuid>,
    region: Option<&str>,
    handoff: SecretHandoff,
) -> Result<Environment, SharedInitError> {
    let metadata = handoff_metadata(&handoff)?;
    if let Some(metadata) = &metadata
        && (metadata.organization_id != organization_id
            || environment_id.is_some_and(|id| id != metadata.environment_id)
            || region.is_some_and(|region| region != metadata.aws_region))
    {
        return Err(refused(
            "Environment handoff does not match the pending organization, environment, or region",
        ));
    }
    let content_type = if handoff
        .0
        .trim_start()
        .starts_with("-----BEGIN PGP MESSAGE-----")
    {
        "text/plain"
    } else {
        "application/json"
    };
    // AWS can take minutes to activate a new environment key's policies. The
    // API answers 503 with Retry-After until then, so retry the same handoff
    // with fresh requests. Any other 503 (a proxy, a restart) fails at once.
    let started = std::time::Instant::now();
    let environment: Environment = loop {
        let result = response_json(
            client
                .client
                .post(format!("{}/api/byoc/environments", client.base_url))
                .header("X-Session-ID", session)
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .body(handoff.0.clone()),
            "register BYOC environment",
        )
        .await;
        match result {
            Err(SharedInitError::Api {
                status,
                retry_after: true,
                ..
            }) if status == reqwest::StatusCode::SERVICE_UNAVAILABLE => {
                // A refusal that outlasts propagation is not going to clear.
                if started.elapsed() >= ACCESS_PENDING_DEADLINE {
                    return Err(refused(
                        "AWS still refuses the new environment key after about 5 minutes. Check that the environment bucket belongs to this AWS account and that no policy denies the key, then retry the same init command; recovery state was retained",
                    ));
                }
                output::status("Waiting for AWS to activate the new environment's access...");
                tokio::time::sleep(ACCESS_PENDING_RETRY_DELAY).await;
            }
            result => break result?,
        }
    };
    if environment_id.is_some_and(|id| id != environment.id)
        || environment.organization_id != organization_id
        || region.is_some_and(|region| region != environment.region)
        || environment.state != "active"
    {
        return Err(refused(
            "Registered BYOC environment response does not match the saved request",
        ));
    }
    if let Some(metadata) = metadata {
        private_network::require_match(
            metadata.private_network.as_ref(),
            environment.private_network.as_ref(),
        )?;
    }
    Ok(environment)
}

#[tracing::instrument(skip_all, err)]
fn bootstrap_directory(
    client: &ApiClient,
    environment_id: Uuid,
) -> Result<PathBuf, SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    let parent = client
        .config_path
        .parent()
        .ok_or_else(|| refused("Missing CLI config directory"))?;
    // Resolve OS-managed aliases such as macOS /var before appending our
    // managed components, which must still be opened without symlinks.
    let parent = fs::canonicalize(parent)
        .with_context(Ctx::operation("resolve CLI configuration directory"))?;
    let directory = parent
        .join("byoc-environments")
        .join(environment_id.to_string());
    Ok(directory)
}

#[cfg(unix)]
#[tracing::instrument(skip_all, err)]
fn bootstrap(
    client: &ApiClient,
    pending: &PendingInit,
    listed: &[Environment],
    yes: bool,
) -> Result<Option<recovery::GeneratedHandoff>, SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    let directory = bootstrap_directory(client, pending.request.environment_id)?;
    let recovery = match recovery::Recovery::open(&directory)?.read()? {
        Ok(retained) => return Ok(Some(retained)),
        Err(recovery) => recovery,
    };
    let docker_mount = recovery.docker_mount()?;
    output::status(
        "No registered environment exists. An organization owner must bootstrap delegated AWS access.",
    );
    output::status(format!(
        "Private bootstrap recovery directory: {}",
        directory.display()
    ));
    if !yes
        && !crate::prompt::confirm(
            "Create the environment IAM policies and artifact bucket? [y/N]: ",
        )
        .with_context(Ctx::operation("confirm environment bootstrap"))?
    {
        return Ok(None);
    }
    let (access_key, secret_key, _, token) = detect_aws_credentials().ok_or_else(|| refused(
        "AWS bootstrap credentials are required only when registering a new environment. Ask your organization owner to register one, then retry without local AWS credentials"
    ))?;
    private_network::bootstrap_if_available(
        listed,
        pending,
        || {
            private_network::verified_bootstrap_account(
                &access_key,
                &secret_key,
                token.as_deref(),
                &pending.region,
            )
        },
        || {
            let image = private_network::bootstrap_image(pending.local);
            if !pending.local {
                let pull = Command::new("docker")
                    .args(["pull", image])
                    .output()
                    .with_context(Ctx::operation("pull environment bootstrap image"))?;
                if !pull.status.success() {
                    return Err(refused(
                        "Could not pull the BYOC environment bootstrap image",
                    ));
                }
            }
            // Pass credentials by environment name, not process-list-visible argument values.
            let mut docker = Command::new("docker");
            docker
                .args([
                    "run",
                    "--rm",
                    "--env",
                    "AWS_ACCESS_KEY_ID",
                    "--env",
                    "AWS_SECRET_ACCESS_KEY",
                ])
                .env("AWS_ACCESS_KEY_ID", &access_key)
                .env("AWS_SECRET_ACCESS_KEY", &secret_key)
                .args([
                    "--env",
                    "BYOC_SCHEMA_VERSION=2",
                    "--env",
                    "OUTPUT_DIR=/out",
                    "--env",
                    "OUTPUT_FILE=/out/credentials.json",
                    "--env",
                    "ENVIRONMENT_STATE_DIR=/out/environment-state",
                ])
                .arg("--env")
                .arg(format!("ORGANIZATION_ID={}", pending.organization_id))
                .arg("--env")
                .arg(format!("ENVIRONMENT_ID={}", pending.request.environment_id))
                .arg("--env")
                .arg(format!("AWS_REGION={}", pending.region))
                .arg("--volume")
                .arg(docker_mount);
            #[cfg(unix)]
            {
                docker.arg("--user").arg(format!(
                    "{}:{}",
                    rustix::process::geteuid().as_raw(),
                    rustix::process::getegid().as_raw()
                ));
            }
            if let Some(token) = token.as_deref() {
                docker
                    .args(["--env", "AWS_SESSION_TOKEN"])
                    .env("AWS_SESSION_TOKEN", token);
            }
            private_network::bootstrap_placement(
                &mut docker,
                pending.request.private_network.as_ref(),
            );
            recovery.verify_named_directory()?;
            let result = docker
                .arg(image)
                .output()
                .with_context(Ctx::operation("run environment bootstrap container"))?;
            // The trusted named mount must still identify the held recovery
            // directory before importing anything, even after a failed container.
            recovery.verify_named_directory()?;
            // Neither stdout nor stderr is forwarded, including failure output. Older
            // images and SDK exceptions can print generated or bootstrap credentials.
            if !result.status.success() {
                return Err(refused(
                    "Environment bootstrap failed. Private recovery files were retained. Retry the same command with the same environment ID",
                ));
            }
            match recovery.read()? {
                Ok(generated) => Ok(Some(generated)),
                Err(_) => Err(refused(
                    "The bootstrap container did not produce a private environment handoff; recovery state was retained",
                )),
            }
        },
    )
}

#[tracing::instrument(skip_all, err)]
async fn bootstrap_and_register(
    client: &ApiClient,
    session: &str,
    pending: &PendingInit,
    listed: &[Environment],
    yes: bool,
) -> Result<Option<Environment>, SharedInitError> {
    require_bootstrap_owner(client, session, pending.organization_id).await?;
    #[cfg(unix)]
    {
        let Some(mut generated) = bootstrap(client, pending, listed, yes)? else {
            return Ok(None);
        };
        // Keep the opened source and directory lock until registration is both
        // successful and identity-checked. Failed registrations retain the key.
        let handoff = SecretHandoff(std::mem::take(&mut generated.secret.0));
        let metadata = handoff_metadata(&handoff)?.ok_or_else(|| {
            refused("Generated bootstrap handoff must expose its immutable placement")
        })?;
        private_network::require_match(
            pending.request.private_network.as_ref(),
            metadata.private_network.as_ref(),
        )?;
        let environment = register_environment(
            client,
            session,
            pending.organization_id,
            Some(pending.request.environment_id),
            Some(&pending.region),
            handoff,
        )
        .await?;
        private_network::require_match(
            pending.request.private_network.as_ref(),
            environment.private_network.as_ref(),
        )?;
        generated.remove_registered()?;
        Ok(Some(environment))
    }
    #[cfg(not(unix))]
    {
        let _ = (yes, listed);
        Err(refused(
            "Automatic BYOC bootstrap requires a Unix Docker client. Import a customer-generated environment handoff with --config instead",
        ))
    }
}

#[tracing::instrument(skip_all, err)]
async fn create_app(
    client: &ApiClient,
    session: &str,
    request: &AppRequest,
) -> Result<App, SharedInitError> {
    let app: App = match response_json(
        client
            .client
            .post(format!("{}/api/byoc/apps", client.base_url))
            .header("X-Session-ID", session)
            .json(request),
        "provision shared BYOC app",
    )
    .await
    {
        // A plan refusal is not retryable as is: the organization needs a plan
        // (or a free app slot) first. Its environment stays registered.
        Err(SharedInitError::Api { status, .. })
            if status == reqwest::StatusCode::PAYMENT_REQUIRED =>
        {
            return Err(refused(
                "BYOC needs an active plan with a free app slot. Choose or upgrade a plan under Billing in the dashboard, then rerun the same init command",
            ));
        }
        result => result?,
    };
    if app.id != request.id || app.byoc.environment_id != request.environment_id {
        return Err(refused(
            "BYOC app response does not match the persisted app and environment IDs",
        ));
    }
    if app.git_url.is_empty() {
        return Err(refused(
            "BYOC app response is missing its git URL; retry the same request",
        ));
    }
    Ok(app)
}

#[tracing::instrument(skip_all, err)]
fn create_app_config(
    client: &ApiClient,
    directory: &Path,
    region: &str,
) -> Result<bool, SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    let path = directory.join("caution.hcl");
    let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => {
            return Err(error).with_context(Ctx::operation("create BYOC app configuration"));
        }
    };
    let source = client
        .detect_source_url()
        .unwrap_or_else(|| "git@git.caution.co:public/repo.git".to_string());
    let quoted_region = serde_json::to_string(region)
        .with_context(Ctx::operation("encode BYOC environment region"))?;
    let generated = ApiClient::generate_config_hcl(&source, true).replacen(
        "    region       = \"us-east-1\"",
        &format!("    region       = {quoted_region}"),
        1,
    );
    file.write_all(generated.as_bytes())
        .with_context(Ctx::operation("write BYOC app configuration"))?;
    output::success("Created caution.hcl with the registered environment region");
    Ok(true)
}

#[tracing::instrument(skip_all, err)]
pub(super) async fn init(
    client: &ApiClient,
    name: String,
    region: Option<String>,
    options: ByocInitOptions,
    config_path: Option<&Path>,
    link: &CheckoutLink,
) -> Result<(), SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    let (private, configured_region) = private_network::requested(Path::new("."), &options)?;
    if region
        .as_ref()
        .zip(configured_region.as_ref())
        .is_some_and(|(flag, configured)| flag != configured)
    {
        return Err(refused(
            "--region must match caution.hcl private placement region",
        ));
    }
    let region = region.or(configured_region);
    validate_options(&options, private.as_ref())?;
    let deployment_path = client
        .get_deployment_path()
        .with_context(Ctx::operation("locate deployment state"))?;
    let journal_path = deployment_path.with_file_name(JOURNAL_NAME);
    let existing = load_pending(&journal_path)?;
    if let Some(pending) = &existing {
        if private.is_some() {
            private_network::require_match(
                pending.request.private_network.as_ref(),
                private.as_ref(),
            )?;
        }
        if pending.local != options.local {
            return Err(refused(
                "Retry with the original --local image selection; pending bootstrap identity was retained",
            ));
        }
    }
    validate_checkout(link, existing.as_ref())?;
    let auth = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::operation("authenticate shared BYOC init"))?;
    let organization_id = crate::auth::primary_organization_id(client, auth.session_id())
        .await
        .with_context(Ctx::operation("resolve primary organization"))?;
    let organization_id = Uuid::parse_str(&organization_id)
        .with_context(Ctx::operation("parse primary organization UUID"))?;
    let handoff = config_path
        .map(|path| fs::read_to_string(path).map(SecretHandoff))
        .transpose()
        .with_context(Ctx::operation("read environment handoff"))?;
    let metadata = handoff
        .as_ref()
        .map(handoff_metadata)
        .transpose()?
        .flatten();
    if let Some(metadata) = &metadata {
        if private.is_some() {
            private_network::require_match(private.as_ref(), metadata.private_network.as_ref())?;
        }
        if let Some(pending) = &existing {
            private_network::require_match(
                pending.request.private_network.as_ref(),
                metadata.private_network.as_ref(),
            )?;
        }
    }
    if let Some(metadata) = &metadata
        && metadata.organization_id != organization_id
    {
        return Err(refused(
            "The environment handoff belongs to a different organization",
        ));
    }
    let mut selected = options.environment;
    if let Some(metadata) = &metadata {
        if selected.is_some_and(|id| id != metadata.environment_id) {
            return Err(refused(
                "--byoc-environment does not match the handoff environment ID",
            ));
        }
        selected = Some(metadata.environment_id);
    }
    let share_with = options.share_with.or_else(|| {
        existing
            .as_ref()
            .and_then(|pending| pending.request.share_with)
    });
    if let Some(source) = share_with {
        let app = source_app(client, auth.session_id(), source).await?;
        if selected.is_some_and(|id| id != app.byoc.environment_id) {
            return Err(refused(
                "--share-with source app and --byoc-environment select different environments",
            ));
        }
        selected = Some(app.byoc.environment_id);
    }
    let mut listed = environments(client, auth.session_id()).await?;
    if let Some(pending) = &existing {
        validate_resume(
            pending,
            &client.base_url,
            organization_id,
            &name,
            selected,
            options.share_with,
            region.as_deref(),
        )?;
    }
    let imported = if let Some(handoff) = handoff {
        let expected_environment = selected.or_else(|| {
            existing
                .as_ref()
                .map(|pending| pending.request.environment_id)
        });
        let expected_region = region
            .as_deref()
            .or_else(|| existing.as_ref().map(|pending| pending.region.as_str()))
            .or_else(|| {
                metadata
                    .as_ref()
                    .map(|metadata| metadata.aws_region.as_str())
            });
        let environment = register_environment(
            client,
            auth.session_id(),
            organization_id,
            expected_environment,
            expected_region,
            handoff,
        )
        .await?;
        if let Some(pending) = &existing {
            private_network::require_match(
                pending.request.private_network.as_ref(),
                environment.private_network.as_ref(),
            )?;
        } else if private.is_some() {
            private_network::require_match(private.as_ref(), environment.private_network.as_ref())?;
        }
        selected = Some(environment.id);
        listed.retain(|listed| listed.id != environment.id);
        listed.push(environment.clone());
        Some(environment)
    } else {
        None
    };
    let pending = if let Some(pending) = existing {
        validate_resume(
            &pending,
            &client.base_url,
            organization_id,
            &name,
            selected,
            options.share_with,
            region.as_deref(),
        )?;
        if let Some(metadata) = &metadata
            && metadata.aws_region != pending.region
        {
            return Err(refused(
                "Environment handoff region differs from the pending request",
            ));
        }
        pending
    } else {
        let imported_region = imported
            .as_ref()
            .map(|environment| environment.region.as_str());
        if region
            .as_deref()
            .zip(imported_region)
            .is_some_and(|(left, right)| left != right)
        {
            return Err(refused("--region does not match the environment handoff"));
        }
        let requested_region = region.as_deref().or(imported_region);
        let registered = private_network::select(
            &listed,
            organization_id,
            selected,
            requested_region,
            private.as_ref(),
        )?;
        let registered = registered.as_ref();
        let environment_id = registered
            .map(|environment| environment.id)
            .or(selected)
            .unwrap_or_else(Uuid::new_v4);
        let bootstrap = registered.is_none();
        if bootstrap && private.is_some() && !options.local {
            return Err(refused(
                "Private bootstrap requires --local with the updated provisioner source until a qualified private-capable image is published; the public production image pin is unchanged",
            ));
        }
        if bootstrap {
            require_bootstrap_owner(client, auth.session_id(), organization_id).await?;
        }
        let resolved_region = registered
            .map(|environment| environment.region.clone())
            .or_else(|| requested_region.map(str::to_string))
            .or_else(|| detect_aws_credentials().and_then(|(_, _, region, _)| region))
            .unwrap_or_else(|| "us-west-2".to_string());
        let pending = PendingInit {
            server_url: client.base_url.clone(),
            organization_id,
            request: AppRequest {
                id: Uuid::new_v4(),
                environment_id,
                resource_name: name,
                share_with,
                private_network: registered
                    .and_then(|environment| environment.private_network.clone())
                    .or_else(|| private.clone()),
            },
            region: resolved_region,
            bootstrap,
            local: options.local,
        };
        persist_pending(&journal_path, &pending)?;
        pending
    };
    output::status(format!(
        "BYOC app request: {} (saved before provisioning)",
        pending.request.id
    ));
    let environment = if let Some(environment) = listed
        .iter()
        .find(|environment| environment.id == pending.request.environment_id)
    {
        select_environment(
            &listed,
            organization_id,
            Some(environment.id),
            Some(&pending.region),
        )?;
        environment.clone()
    } else if pending.bootstrap {
        let Some(environment) =
            bootstrap_and_register(client, auth.session_id(), &pending, &listed, options.yes)
                .await?
        else {
            output::status("Aborted. The saved IDs will be reused on retry.");
            return Ok(());
        };
        environment
    } else {
        return Err(refused(
            "The pending BYOC environment is no longer registered. Recovery state was retained",
        ));
    };
    private_network::require_match(
        pending.request.private_network.as_ref(),
        environment.private_network.as_ref(),
    )?;
    let app = create_app(client, auth.session_id(), &pending.request).await?;
    // Re-inspect after the long request so an unrelated link is never overwritten.
    let current_link = crate::inspect_checkout_link(deployment_path, Path::new("."), None)
        .with_context(Ctx::operation("recheck checkout identity"))?;
    if current_link != *link
        || current_link
            .caution_remote
            .as_deref()
            .is_some_and(|remote| remote != app.git_url)
    {
        return Err(refused(
            "Checkout identity changed or its remote points to another app. The provisioned app and recovery state were retained, but the local link was not overwritten",
        ));
    }
    client
        .save_deployment(&app.id.to_string())
        .with_context(Ctx::operation("save BYOC app link"))?;
    client
        .set_git_remote(&app.git_url)
        .with_context(Ctx::operation("set BYOC app git remote"))?;
    let created = create_app_config(client, Path::new("."), &environment.region)?;
    output::success(format!("Shared BYOC app created: {}", app.resource_name));
    output::status(format!("ID: {}", app.id));
    output::status(format!("State: {}", app.state));
    output::status(format!("Environment: {}", app.byoc.environment_id));
    output::status(format!(
        "Network: {} ({})",
        app.byoc.network_id, app.byoc.status
    ));
    output::status(crate::deployment_target_summary(
        "BYOC",
        &environment.account_id,
        &environment.region,
    ));
    crate::print_push_next_steps(created);
    // Keep the nonsecret journal and private bootstrap recovery for explicit,
    // stable retries and owner-controlled recovery, never in a blanket .env.
    Ok(())
}

/// Retirement inventory is separate from init's environment selection contract.
/// Historical app IDs describe the namespace, not necessarily live dependencies.
#[derive(Debug, Deserialize)]
struct RetirementEnvironment {
    #[serde(flatten)]
    environment: Environment,
    iam_user: String,
    runtime_boundary_arn: String,
    builder_boundary_arn: String,
    app_ids: Vec<Uuid>,
}

#[derive(Debug, Deserialize)]
struct RetirementPreview {
    provider: String,
    environment_id: Uuid,
    organization_id: Uuid,
    account_id: String,
    region: String,
    state: String,
    dependent_app_ids: Vec<Uuid>,
    environment: RetirementEnvironment,
}

#[derive(Deserialize)]
struct RetirementReceipt {
    provider: String,
    environment_id: Uuid,
    organization_id: Uuid,
    account_id: String,
    region: String,
    state: String,
    environments: Vec<RetirementEnvironment>,
    legacy_scopes: Vec<serde_json::Value>,
}

#[tracing::instrument(skip_all, err)]
fn validate_retirement_preview(
    selected: &Uuid,
    preview: &RetirementPreview,
) -> Result<(), SharedInitError> {
    if preview.provider != "aws" {
        return Err(refused(
            "Unsupported BYOC retirement provider. No retirement request was sent",
        ));
    }
    let row = &preview.environment.environment;
    if selected.is_nil()
        || preview.environment_id != *selected
        || row.id != *selected
        || preview.organization_id.is_nil()
        || row.organization_id != preview.organization_id
        || preview.account_id.len() != 12
        || !preview.account_id.bytes().all(|byte| byte.is_ascii_digit())
        || row.account_id != preview.account_id
        || row.region != preview.region
        || row.state != preview.state
        || !matches!(preview.state.as_str(), "active" | "revoked")
        || [
            preview.region.as_str(),
            row.bucket.as_str(),
            preview.environment.iam_user.as_str(),
            preview.environment.runtime_boundary_arn.as_str(),
            preview.environment.builder_boundary_arn.as_str(),
        ]
        .iter()
        .any(|value| value.trim().is_empty() || value.chars().any(char::is_control))
        || preview.environment.app_ids.iter().any(Uuid::is_nil)
        || preview.dependent_app_ids.iter().any(Uuid::is_nil)
    {
        return Err(refused(
            "Malformed or mismatched selected environment retirement preview. No retirement request was sent",
        ));
    }
    if !preview.dependent_app_ids.is_empty() {
        return Err(SharedInitError::DependentApps {
            commands: preview
                .dependent_app_ids
                .iter()
                .map(|id| format!("caution destroy {id}"))
                .collect::<Vec<_>>()
                .join(", "),
            location: std::panic::Location::caller(),
        });
    }
    Ok(())
}

fn retirement_namespace_preview(preview: &RetirementPreview) -> String {
    let reviewed_apps = if preview.environment.app_ids.is_empty() {
        "(none)".to_string()
    } else {
        preview
            .environment
            .app_ids
            .iter()
            .map(Uuid::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    format!(
        "Environment namespace preview (not an AWS deletion inventory):\nProvider: {}\nOrganization: {}\nAccount/project: {}\nRegion: {}\nEnvironment: {}\nBucket: {}\nIAM user: {}\nReviewed app IDs (exact retirement scope): {}\nActual AWS deletion preview is a separate cleanup stage.",
        preview.provider,
        preview.organization_id,
        preview.account_id,
        preview.region,
        preview.environment_id,
        preview.environment.environment.bucket,
        preview.environment.iam_user,
        reviewed_apps,
    )
}

#[tracing::instrument(skip_all, err)]
fn validate_environment_confirmation(
    environment: &Uuid,
    confirmation: &str,
) -> Result<(), SharedInitError> {
    if confirmation != environment.to_string() {
        return Err(refused(
            "Full environment UUID confirmation did not match. No environment retirement request was sent",
        ));
    }
    Ok(())
}

#[tracing::instrument(skip_all, err)]
fn validate_cleanup_receipt(
    preview: &RetirementPreview,
    value: &serde_json::Value,
) -> Result<(), SharedInitError> {
    let invalid = || {
        refused(
            "Environment retirement receipt is invalid or incomplete. Do not run AWS cleanup. Retry retirement for the same environment",
        )
    };
    let receipt: RetirementReceipt =
        serde_json::from_value(value.clone()).map_err(|_| invalid())?;
    if receipt.provider != preview.provider
        || receipt.environment_id != preview.environment_id
        || receipt.organization_id != preview.organization_id
        || receipt.account_id != preview.account_id
        || receipt.region != preview.region
        || receipt.state != "revoked"
        || !receipt.legacy_scopes.is_empty()
    {
        return Err(invalid());
    }
    let [environment] = receipt.environments.as_slice() else {
        return Err(invalid());
    };
    let row = &environment.environment;
    let original = &preview.environment;
    if row.id != preview.environment_id
        || row.organization_id != preview.organization_id
        || row.account_id != preview.account_id
        || row.region != preview.region
        || row.state != "revoked"
        || row.bucket != original.environment.bucket
        || row.private_network != original.environment.private_network
        || environment.iam_user != original.iam_user
        || environment.runtime_boundary_arn != original.runtime_boundary_arn
        || environment.builder_boundary_arn != original.builder_boundary_arn
        || environment.app_ids != original.app_ids
    {
        return Err(invalid());
    }
    Ok(())
}

#[tracing::instrument(skip_all, err)]
fn save_cleanup_receipt(
    directory: &Path,
    receipt: &serde_json::Value,
) -> Result<PathBuf, SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    private_dir(directory)?;
    let path = directory.join("receipt.json");
    let mut temporary = tempfile::NamedTempFile::new_in(directory)
        .with_context(Ctx::operation("create private environment cleanup receipt"))?;
    serde_json::to_writer_pretty(&mut temporary, receipt)
        .with_context(Ctx::operation("serialize environment cleanup receipt"))?;
    temporary
        .flush()
        .with_context(Ctx::operation("flush environment cleanup receipt"))?;
    temporary
        .as_file()
        .sync_all()
        .with_context(Ctx::operation("sync environment cleanup receipt"))?;
    temporary
        .persist(&path)
        .map_err(|error| error.error)
        .with_context(Ctx::operation("save environment cleanup receipt"))?;
    fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .with_context(Ctx::operation("sync environment cleanup receipt directory"))?;
    Ok(path)
}

/// Revoke only an explicitly selected environment and retain its cleanup receipt.
///
/// A full typed UUID confirmation is mandatory. This operation never infers an
/// environment from checkout state and never executes AWS or container commands.
///
/// # Errors
/// Refuses unsupported providers, dependent apps, mismatched inventory or
/// confirmation, API failures, and receipts that do not match the preview.
#[tracing::instrument(skip_all, err)]
pub(crate) async fn retire_environment(
    client: &ApiClient,
    environment_id: &Uuid,
) -> Result<(), SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    retire_environment_with_confirmation(client, environment_id, |label| {
        crate::prompt::text(label).with_context(Ctx::operation(
            "read explicit environment retirement confirmation",
        ))
    })
    .await
}

/// Keep the confirmation effect injectable so refusal ordering is testable.
#[tracing::instrument(skip_all, err)]
async fn retire_environment_with_confirmation(
    client: &ApiClient,
    environment_id: &Uuid,
    confirm: impl FnOnce(&str) -> Result<String, SharedInitError>,
) -> Result<(), SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    if environment_id.is_nil() {
        return Err(refused(
            "Select a non-nil registered v2 environment UUID. No environment retirement request was sent",
        ));
    }
    let auth = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::operation("authenticate environment retirement"))?;
    let preview: RetirementPreview = response_json(
        client
            .client
            .get(format!(
                "{}/api/byoc/environments/{environment_id}/retirement",
                client.base_url
            ))
            .header("X-Session-ID", auth.session_id()),
        "preview selected BYOC environment retirement",
    )
    .await?;
    validate_retirement_preview(environment_id, &preview)?;
    output::warning(retirement_namespace_preview(&preview));
    output::warning(
        "Only this environment's Platform access will be revoked. Cloud cleanup is NOT done by this command. No AWS commands or cleanup container will be executed.",
    );
    let confirmation = confirm(&format!(
        "Type the full environment UUID {environment_id} to revoke access: "
    ))?;
    validate_environment_confirmation(environment_id, &confirmation)?;
    let config_directory = client
        .config_path
        .parent()
        .ok_or_else(|| refused("Missing CLI config directory"))?;
    let directory = config_directory
        .join("byoc-cleanup")
        .join(environment_id.to_string());
    private_dir(&directory)?;
    let receipt: serde_json::Value = response_json(
        client
            .client
            .post(format!(
                "{}/api/byoc/environments/{environment_id}/retire",
                client.base_url
            ))
            .header("X-Session-ID", auth.session_id())
            .json(&serde_json::json!({"confirm_environment": environment_id, "confirm_account": preview.account_id, "reviewed_app_ids": preview.environment.app_ids})),
        "retire selected BYOC environment",
    )
    .await?;
    validate_cleanup_receipt(&preview, &receipt)?;
    let path = save_cleanup_receipt(&directory, &receipt)?;
    output::success(format!(
        "BYOC environment {environment_id} access revoked. Private cleanup receipt: {}",
        path.display()
    ));
    output::warning(
        "Cloud cleanup is NOT done. Keep this receipt and the retained private bootstrap recovery files. No AWS commands or infrastructure cleanup container were invoked.",
    );
    output::status(format!(
        "Retained bootstrap recovery files (if present): {}",
        config_directory
            .join("byoc-environments")
            .join(environment_id.to_string())
            .display()
    ));
    output::status(
        "For separate customer-controlled AWS cleanup, follow https://git.caution.co/public/bring-your-own-compute-setup/src/branch/main/README.md. Use the private receipt above and independent customer credentials. This command did not run cloud cleanup.",
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{Method, StatusCode};
    use clap::Parser;
    use std::sync::{Arc, Mutex};

    pub(super) const ORG: Uuid = Uuid::from_u128(1);
    pub(super) const ENV: Uuid = Uuid::from_u128(2);
    const APP: Uuid = Uuid::from_u128(3);
    pub(super) const SOURCE: Uuid = Uuid::from_u128(4);

    pub(super) fn environment(id: Uuid) -> Environment {
        Environment {
            id,
            organization_id: ORG,
            account_id: "123456789012".into(),
            region: "us-east-1".into(),
            bucket: "private-images".into(),
            state: "active".into(),
            private_network: None,
        }
    }
    pub(super) fn pending() -> PendingInit {
        PendingInit {
            server_url: "https://api.example.test".into(),
            organization_id: ORG,
            request: AppRequest {
                id: APP,
                environment_id: ENV,
                resource_name: "example".into(),
                share_with: Some(SOURCE),
                private_network: None,
            },
            region: "us-east-1".into(),
            bootstrap: false,
            local: false,
        }
    }
    fn unlinked() -> CheckoutLink {
        CheckoutLink {
            deployment_file_exists: false,
            resource_id: None,
            caution_remote: None,
            byoc_provider: false,
        }
    }
    fn client(directory: &Path, base_url: String, token: bool) -> ApiClient {
        let config_path = directory.join("session.json");
        fs::write(&config_path, serde_json::json!({ "session_id": "test-session", "expires_at": "2999-01-01T00:00:00Z", "server_url": base_url }).to_string()).unwrap();
        let mut headers = reqwest::header::HeaderMap::new();
        if token {
            headers.insert("authorization", "Bearer test-token".parse().unwrap());
        }
        ApiClient {
            base_url,
            config_path,
            client: reqwest::Client::builder()
                .default_headers(headers)
                .build()
                .unwrap(),
            deployment_path: Some(directory.join("deployment.json")),
            verbose: false,
            qr: false,
            access_token: token.then(|| "test-token".into()),
            workdir: Some(directory.to_path_buf()),
        }
    }

    pub(super) fn private_fixture() -> PrivateNetwork {
        PrivateNetwork {
            vpc_id: "vpc-0123456789abcdef0".into(),
            subnet_ids: vec![
                "subnet-0123456789abcdef0".into(),
                "subnet-1123456789abcdef0".into(),
            ],
        }
    }

    #[test]
    fn private_onboarding_selects_v2_and_the_real_local_image_without_changing_public_defaults() {
        assert!(matches!(
            crate::Cli::try_parse_from([
                "caution",
                "init",
                "--byoc",
                "--private-network",
                "--local",
                "--vpc-id",
                "vpc-0123456789abcdef0",
                "--subnet-ids",
                "subnet-0123456789abcdef0",
                "--byoc-environment",
                &ENV.to_string(),
            ])
            .unwrap()
            .command,
            crate::Commands::Init {
                private_network: true,
                local: true,
                ..
            }
        ));
        assert!(crate::Cli::try_parse_from(["caution", "init", "--private-network"]).is_err());
        let directory = tempfile::tempdir().unwrap();
        let client = client(directory.path(), "http://127.0.0.1:1".into(), true);
        let mut options = ByocInitOptions {
            local: true,
            vpc: super::super::VpcSelection {
                vpc_id: Some(private_fixture().vpc_id),
                subnet_ids: Some(private_fixture().subnet_ids),
            },
            ..Default::default()
        };
        assert!(
            !uses_v2(&client, directory.path(), None, &options).unwrap(),
            "unopted legacy flags stay legacy"
        );
        options.private_network = true;
        assert!(uses_v2(&client, directory.path(), None, &options).is_err());
        assert_eq!(
            private_network::bootstrap_image(true),
            super::super::BYOC_PROVISIONER_LOCAL_IMAGE
        );
        assert_eq!(
            private_network::bootstrap_image(false),
            BYOC_PROVISIONER_IMAGE
        );
        assert!(
            BYOC_PROVISIONER_IMAGE.contains(
                "@sha256:302796884c69aa6fcfc985e6b9c825f26bddaaf66c2c3f78f31f3c5d8ac79748"
            )
        );
        let mut docker = Command::new("docker");
        private_network::bootstrap_placement(&mut docker, Some(&private_fixture()));
        let args: Vec<_> = docker.get_args().map(|arg| arg.to_str().unwrap()).collect();
        assert_eq!(
            args,
            [
                "--env",
                "VPC_ID=vpc-0123456789abcdef0",
                "--env",
                "SUBNET_IDS=subnet-0123456789abcdef0,subnet-1123456789abcdef0"
            ]
        );
        let mut public = Command::new("docker");
        private_network::bootstrap_placement(&mut public, None);
        assert_eq!(public.get_args().count(), 0);
        fs::write(
            directory.path().join("caution.hcl"),
            r#"
            caution {
              provider {
                type = "aws"
                region = "us-east-1"
                vpc_id = "vpc-0123456789abcdef0"
                subnet_ids = ["subnet-0123456789abcdef0", "subnet-1123456789abcdef0"]
                private_ingress {
                  allowed_security_group_ids = ["sg-0123456789abcdef0"]
                  verifier_security_group_ids = ["sg-1123456789abcdef0"]
                }
              }
            }
            enclave "app" {
              network {
                ingress {
                  cidr_ipv4 = "10.0.0.0/8"
                  port = 8080
                }
                http {
                  port = 8080
                  e2e_encryption { mode = "steve" }
                }
              }
            }
        "#,
        )
        .unwrap();
        assert_eq!(
            private_network::requested(directory.path(), &ByocInitOptions::default()).unwrap(),
            (Some(private_fixture()), Some("us-east-1".into()))
        );
        assert!(uses_v2(&client, directory.path(), None, &options).unwrap());
        assert_eq!(
            private_network::requested(directory.path(), &options)
                .unwrap()
                .0,
            Some(private_fixture())
        );
        assert!(
            uses_v2(
                &client,
                directory.path(),
                None,
                &ByocInitOptions {
                    local: true,
                    ..Default::default()
                }
            )
            .unwrap()
        );
        options.vpc.vpc_id = Some("vpc-1123456789abcdef0".into());
        assert!(uses_v2(&client, directory.path(), None, &options).is_err());
    }

    #[test]
    fn private_pending_binding_and_receipt_keep_exact_placement_and_legacy_omission() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(JOURNAL_NAME);
        let public = serde_json::to_value(pending()).unwrap();
        assert!(public["request"].get("private_network").is_none());
        assert!(public.get("local").is_none());
        let mut pending = pending();
        pending.request.private_network = Some(private_fixture());
        pending.local = true;
        persist_pending(&path, &pending).unwrap();
        let restored = load_pending(&path).unwrap().unwrap();
        assert_eq!(restored.request, pending.request);
        assert!(restored.local);
        let mut changed = private_fixture();
        changed.subnet_ids.reverse();
        assert!(
            private_network::require_match(
                Some(&changed),
                restored.request.private_network.as_ref()
            )
            .is_err()
        );
        assert!(
            private_network::require_match(None, restored.request.private_network.as_ref())
                .is_err()
        );
        assert!(private_network::require_match(Some(&changed), None).is_err());
        let mut private_environment = environment(ENV);
        private_environment.private_network = Some(private_fixture());
        // Selection does not upgrade public grants. Bootstrap separately verifies
        // that the selected account/region permits a fresh environment identity.
        assert!(
            private_network::select(
                &[environment(ENV)],
                ORG,
                None,
                None,
                Some(&private_fixture())
            )
            .unwrap()
            .is_none()
        );
        assert!(
            private_network::select(
                &[environment(ENV)],
                ORG,
                Some(ENV),
                None,
                Some(&private_fixture())
            )
            .is_err()
        );
        assert_eq!(
            private_network::select(
                &[private_environment.clone(), environment(SOURCE)],
                ORG,
                None,
                None,
                Some(&private_fixture())
            )
            .unwrap()
            .unwrap()
            .id,
            ENV
        );
        let serialized = serde_json::to_value(&private_environment).unwrap();
        let restored: Environment = serde_json::from_value(serialized.clone()).unwrap();
        assert_eq!(
            restored.private_network,
            private_environment.private_network
        );
        assert_eq!(
            serialized["private_network"],
            serde_json::json!(private_fixture())
        );
        assert!(
            serde_json::to_value(environment(ENV))
                .unwrap()
                .get("private_network")
                .is_none()
        );
    }

    #[test]
    fn environment_retirement_requires_exact_full_uuid_confirmation() {
        assert!(validate_environment_confirmation(&ENV, &ENV.to_string()).is_ok());
        for mismatch in [
            "yes".to_string(),
            String::new(),
            "123456789012".to_string(),
            ENV.simple().to_string(),
            APP.to_string(),
            format!("{ENV} "),
        ] {
            assert!(validate_environment_confirmation(&ENV, &mismatch).is_err());
        }
    }

    #[tokio::test]
    async fn retirement_rejects_nil_environment_before_authentication_or_effects() {
        let directory = tempfile::tempdir().unwrap();
        let mut client = client(directory.path(), "http://127.0.0.1:1".into(), false);
        client.config_path = directory.path().join("missing-auth-directory/session.json");
        let existing = fs::read_dir(directory.path()).unwrap().count();
        let error = retire_environment_with_confirmation(&client, &Uuid::nil(), |_| {
            panic!("nil target must fail before confirmation")
        })
        .await
        .unwrap_err();
        assert!(matches!(error, SharedInitError::Refused { .. }));
        assert!(
            error
                .to_string()
                .contains("non-nil registered v2 environment UUID")
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), existing);
        assert!(!client.config_path.parent().unwrap().exists());
        assert!(!directory.path().join("byoc-cleanup").exists());
    }

    fn retirement_preview() -> serde_json::Value {
        let mut row = serde_json::json!(environment(ENV));
        row["iam_user"] = serde_json::json!("caution-environment-platform");
        row["runtime_boundary_arn"] = serde_json::json!("arn:aws:iam::123456789012:policy/runtime");
        row["builder_boundary_arn"] = serde_json::json!("arn:aws:iam::123456789012:policy/builder");
        // Destroyed apps remain in the namespace inventory but do not block retirement.
        row["app_ids"] = serde_json::json!([APP]);
        serde_json::json!({
            "provider":"aws", "environment_id":ENV, "organization_id":ORG,
            "account_id":"123456789012", "region":"us-east-1", "state":"active",
            "dependent_app_ids":[], "environment":row,
        })
    }

    fn retirement_receipt() -> serde_json::Value {
        let preview = retirement_preview();
        let mut row = preview["environment"].clone();
        row["state"] = serde_json::json!("revoked");
        serde_json::json!({
            "provider":"aws", "environment_id":ENV, "organization_id":ORG,
            "account_id":"123456789012", "region":"us-east-1", "state":"revoked",
            "environments":[row], "legacy_scopes":[],
        })
    }

    #[test]
    fn environment_namespace_preview_identifies_scope_without_claiming_cloud_inventory() {
        let preview: RetirementPreview = serde_json::from_value(retirement_preview()).unwrap();
        validate_retirement_preview(&ENV, &preview).unwrap();
        let rendered = retirement_namespace_preview(&preview);
        for required in [
            "Provider: aws",
            "Account/project: 123456789012",
            "Region: us-east-1",
            "Bucket: private-images",
            "IAM user: caution-environment-platform",
            "Reviewed app IDs (exact retirement scope):",
            &APP.to_string(),
            "not an AWS deletion inventory",
            "Actual AWS deletion preview is a separate cleanup stage",
            &format!("Environment: {ENV}"),
            &format!("Organization: {ORG}"),
        ] {
            assert!(
                rendered.contains(required),
                "missing preview label: {required}"
            );
        }
    }

    #[tokio::test]
    async fn retirement_posts_exact_reviewed_preview_app_ids_including_empty_scope() {
        for app_ids in [vec![], vec![SOURCE, APP]] {
            let directory = tempfile::tempdir().unwrap();
            let mut preview = retirement_preview();
            preview["environment"]["app_ids"] = serde_json::json!(app_ids);
            let mut receipt = retirement_receipt();
            receipt["environments"][0]["app_ids"] = serde_json::json!(app_ids);
            let parsed: RetirementPreview = serde_json::from_value(preview.clone()).unwrap();
            let display = retirement_namespace_preview(&parsed);
            if app_ids.is_empty() {
                assert!(display.contains("Reviewed app IDs (exact retirement scope): (none)"));
            } else {
                assert!(display.contains(&format!("{SOURCE}, {APP}")));
            }
            let (client, requests, server) =
                retirement_server(directory.path(), preview, receipt, StatusCode::OK).await;
            retire_environment_with_confirmation(&client, &ENV, |_| Ok(ENV.to_string()))
                .await
                .unwrap();
            server.abort();
            assert_eq!(*requests.lock().unwrap(), [Method::GET, Method::POST]);
        }
    }

    #[test]
    #[cfg(unix)]
    fn bootstrap_directory_resolves_os_config_alias_but_not_managed_recovery_symlinks() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap();
        let mut client = client(directory.path(), "http://localhost".into(), false);
        let alias = directory.path().join("config-alias");
        symlink(directory.path(), &alias).unwrap();
        client.config_path = alias.join("session.json");
        let path = bootstrap_directory(&client, ENV).unwrap();
        assert_eq!(
            path,
            fs::canonicalize(directory.path())
                .unwrap()
                .join("byoc-environments")
                .join(ENV.to_string())
        );
        let victim = directory.path().join("victim");
        fs::create_dir(&victim).unwrap();
        symlink(&victim, directory.path().join("byoc-environments")).unwrap();
        assert!(recovery::Recovery::open(&path).is_err());
        assert_eq!(fs::read_dir(victim).unwrap().count(), 0);
    }

    #[test]
    fn environment_cleanup_receipt_is_private_atomic_and_preserves_complete_inventory() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("byoc-cleanup").join(ENV.to_string());
        let receipt = retirement_receipt();
        let path = save_cleanup_receipt(&target, &receipt).unwrap();
        assert_eq!(path, target.join("receipt.json"));
        // A retry replaces the whole receipt, not a partially written file.
        save_cleanup_receipt(&target, &receipt).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&fs::read(&path).unwrap()).unwrap(),
            receipt
        );
        assert_eq!(fs::read_dir(&target).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(target).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
    }

    /// The same local axum fixture pattern as init, without a cloud backend.
    async fn retirement_server(
        directory: &Path,
        preview: serde_json::Value,
        receipt: serde_json::Value,
        preview_status: StatusCode,
    ) -> (
        ApiClient,
        Arc<Mutex<Vec<Method>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        let router = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let preview = preview.clone();
            let receipt = receipt.clone();
            let seen = Arc::clone(&seen);
            async move {
                assert_eq!(request.headers()["x-session-id"], "test-session");
                seen.lock().unwrap().push(request.method().clone());
                match (request.method(), request.uri().path()) {
                    (&Method::GET, path) if path == format!("/api/byoc/environments/{ENV}/retirement") => {
                        (preview_status, axum::Json(preview))
                    }
                    (&Method::POST, path) if path == format!("/api/byoc/environments/{ENV}/retire") => {
                        let body = axum::body::to_bytes(request.into_body(), 4096).await.unwrap();
                        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                            serde_json::json!({"confirm_environment":ENV,"confirm_account":"123456789012", "reviewed_app_ids": preview["environment"]["app_ids"]}));
                        (StatusCode::OK, axum::Json(receipt))
                    }
                    _ => panic!("unexpected endpoint or checkout-derived selection: {} {}", request.method(), request.uri()),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(
            directory,
            format!("http://{}", listener.local_addr().unwrap()),
            false,
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (client, requests, server)
    }

    #[tokio::test]
    async fn retirement_uses_explicit_environment_and_retains_bootstrap_and_checkout_files() {
        for state in ["active", "revoked"] {
            let directory = tempfile::tempdir().unwrap();
            let mut preview = retirement_preview();
            preview["state"] = serde_json::json!(state);
            preview["environment"]["state"] = serde_json::json!(state);
            let receipt = retirement_receipt();
            let (client, requests, server) =
                retirement_server(directory.path(), preview, receipt.clone(), StatusCode::OK).await;
            let deployment = client.deployment_path.as_ref().unwrap();
            fs::write(deployment, format!("checkout-points-to-{SOURCE}")).unwrap();
            let bootstrap = bootstrap_directory(&client, ENV)
                .unwrap()
                .join("credentials.json");
            fs::create_dir_all(bootstrap.parent().unwrap()).unwrap();
            fs::write(&bootstrap, "retained-secret-canary").unwrap();
            let mut prompted = false;
            retire_environment_with_confirmation(&client, &ENV, |label| {
                assert_eq!(*requests.lock().unwrap(), [Method::GET]);
                assert!(label.contains(&ENV.to_string()));
                prompted = true;
                Ok(ENV.to_string())
            })
            .await
            .unwrap();
            server.abort();
            assert!(prompted);
            assert_eq!(*requests.lock().unwrap(), [Method::GET, Method::POST]);
            let saved = directory
                .path()
                .join("byoc-cleanup")
                .join(ENV.to_string())
                .join("receipt.json");
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&fs::read(saved).unwrap()).unwrap(),
                receipt
            );
            assert_eq!(
                fs::read_to_string(bootstrap).unwrap(),
                "retained-secret-canary"
            );
            assert_eq!(
                fs::read_to_string(deployment).unwrap(),
                format!("checkout-points-to-{SOURCE}")
            );
            assert!(!directory.path().join("byoc-cleanup/123456789012").exists());
            assert!(!directory.path().join(JOURNAL_NAME).exists());
        }
    }

    #[tokio::test]
    async fn retirement_rejects_invalid_preview_or_dependencies_before_prompt_and_post() {
        let mut variants = Vec::new();
        for (pointer, invalid) in [
            ("/provider", serde_json::json!("gcp")),
            ("/environment_id", serde_json::json!(SOURCE)),
            ("/environment/id", serde_json::json!(SOURCE)),
            ("/environment/organization_id", serde_json::json!(SOURCE)),
            ("/organization_id", serde_json::json!(Uuid::nil())),
            ("/account_id", serde_json::json!("12345678901x")),
            ("/account_id", serde_json::json!("１２３４５６７８９０１２")),
            ("/environment/account_id", serde_json::json!("999999999999")),
            ("/environment/region", serde_json::json!("us-west-2")),
            ("/environment/state", serde_json::json!("revoked")),
            ("/state", serde_json::json!("retiring")),
            ("/environment/bucket", serde_json::json!("")),
            ("/environment/iam_user", serde_json::json!("\nmalformed")),
            ("/environment/app_ids", serde_json::json!(["not-a-uuid"])),
            ("/dependent_app_ids", serde_json::json!([APP])),
        ] {
            let mut preview = retirement_preview();
            *preview.pointer_mut(pointer).unwrap() = invalid;
            variants.push(preview);
        }
        let mut missing = retirement_preview();
        missing.as_object_mut().unwrap().remove("dependent_app_ids");
        variants.push(missing);
        for preview in variants {
            let dependent = preview["dependent_app_ids"] == serde_json::json!([APP]);
            let directory = tempfile::tempdir().unwrap();
            let (client, requests, server) = retirement_server(
                directory.path(),
                preview,
                retirement_receipt(),
                StatusCode::OK,
            )
            .await;
            let error = retire_environment_with_confirmation(&client, &ENV, |_| {
                panic!("invalid preview must fail before confirmation")
            })
            .await
            .unwrap_err();
            server.abort();
            if dependent {
                assert!(
                    error
                        .to_string()
                        .contains(&format!("caution destroy {APP}"))
                );
            }
            assert_eq!(*requests.lock().unwrap(), [Method::GET]);
            assert!(!directory.path().join("byoc-cleanup").exists());
        }
    }

    #[tokio::test]
    async fn retirement_refuses_forbidden_preview_and_confirmation_mismatch_without_post() {
        for forbidden in [true, false] {
            let directory = tempfile::tempdir().unwrap();
            let status = if forbidden {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::OK
            };
            let (client, requests, server) = retirement_server(
                directory.path(),
                retirement_preview(),
                retirement_receipt(),
                status,
            )
            .await;
            let mut prompted = false;
            let result = retire_environment_with_confirmation(&client, &ENV, |_| {
                prompted = true;
                Ok("yes".into())
            })
            .await;
            server.abort();
            assert!(result.is_err());
            assert_eq!(prompted, !forbidden);
            assert_eq!(*requests.lock().unwrap(), [Method::GET]);
            assert!(!directory.path().join("byoc-cleanup").exists());
        }
    }

    #[tokio::test]
    async fn retirement_never_saves_invalid_or_broader_receipt_over_existing_receipt() {
        let baseline = retirement_receipt();
        let mut variants = Vec::new();
        for (pointer, invalid) in [
            ("/provider", serde_json::json!("gcp")),
            ("/environment_id", serde_json::json!(SOURCE)),
            ("/organization_id", serde_json::json!(SOURCE)),
            ("/account_id", serde_json::json!("999999999999")),
            ("/region", serde_json::json!("us-west-2")),
            ("/state", serde_json::json!("active")),
            ("/environments", serde_json::json!([])),
            (
                "/environments",
                serde_json::json!([baseline["environments"][0], baseline["environments"][0]]),
            ),
            ("/environments/0/id", serde_json::json!(SOURCE)),
            ("/environments/0/organization_id", serde_json::json!(SOURCE)),
            (
                "/environments/0/account_id",
                serde_json::json!("999999999999"),
            ),
            ("/environments/0/region", serde_json::json!("us-west-2")),
            ("/environments/0/state", serde_json::json!("active")),
            (
                "/environments/0/bucket",
                serde_json::json!("other-environment-bucket"),
            ),
            ("/environments/0/iam_user", serde_json::json!("other-user")),
            (
                "/environments/0/runtime_boundary_arn",
                serde_json::json!("other-policy"),
            ),
            (
                "/environments/0/builder_boundary_arn",
                serde_json::json!("other-policy"),
            ),
            ("/environments/0/app_ids", serde_json::json!([SOURCE])),
            (
                "/legacy_scopes",
                serde_json::json!([{"organization_id":ORG}]),
            ),
        ] {
            let mut receipt = baseline.clone();
            *receipt.pointer_mut(pointer).unwrap() = invalid;
            variants.push(receipt);
        }
        for field in [
            "provider",
            "environment_id",
            "organization_id",
            "environments",
            "legacy_scopes",
        ] {
            let mut receipt = baseline.clone();
            receipt.as_object_mut().unwrap().remove(field);
            variants.push(receipt);
        }
        for receipt in variants {
            let directory = tempfile::tempdir().unwrap();
            let (client, requests, server) = retirement_server(
                directory.path(),
                retirement_preview(),
                receipt,
                StatusCode::OK,
            )
            .await;
            let target = directory.path().join("byoc-cleanup").join(ENV.to_string());
            let path = save_cleanup_receipt(&target, &baseline).unwrap();
            let existing = fs::read(&path).unwrap();
            let error =
                retire_environment_with_confirmation(&client, &ENV, |_| Ok(ENV.to_string()))
                    .await
                    .unwrap_err();
            server.abort();
            assert!(
                error
                    .to_string()
                    .contains("receipt is invalid or incomplete")
            );
            assert_eq!(*requests.lock().unwrap(), [Method::GET, Method::POST]);
            assert_eq!(fs::read(path).unwrap(), existing);
            assert_eq!(fs::read_dir(target).unwrap().count(), 1);
        }
    }

    #[test]
    fn selector_arguments_require_byoc_and_validate_legacy_options_before_effects() {
        let source = SOURCE.to_string();
        let environment = ENV.to_string();
        for flag in ["--share-with", "--byoc-environment"] {
            assert!(crate::Cli::try_parse_from(["caution", "init", flag, &source]).is_err());
            assert!(
                crate::Cli::try_parse_from(["caution", "init", "--byoc", flag, "invalid-uuid"])
                    .is_err()
            );
            for conditional in [
                vec!["--local"],
                vec!["--vpc-id", "vpc-0abc"],
                vec!["--vpc-id", "vpc-0abc", "--subnet-ids", "subnet-0abc"],
            ] {
                let mut args = vec!["caution", "init", "--byoc", flag, &source];
                args.extend(conditional);
                assert!(crate::Cli::try_parse_from(args).is_ok());
            }
        }
        assert!(matches!(
            crate::Cli::try_parse_from([
                "caution",
                "init",
                "--byoc",
                "--share-with",
                &source,
                "--byoc-environment",
                &environment
            ])
            .unwrap()
            .command,
            crate::Commands::Init {
                share_with: Some(SOURCE),
                byoc_environment: Some(ENV),
                ..
            }
        ));
        assert!(
            validate_options(
                &ByocInitOptions {
                    local: true,
                    ..Default::default()
                },
                None
            )
            .unwrap_err()
            .to_string()
            .contains("--local is unsupported")
        );
        let options = ByocInitOptions {
            vpc: super::super::VpcSelection {
                vpc_id: Some("vpc-0abc".into()),
                subnet_ids: None,
            },
            ..Default::default()
        };
        assert!(
            validate_options(&options, None)
                .unwrap_err()
                .to_string()
                .contains("schema-v1")
        );
    }

    #[test]
    fn environment_selection_is_primary_org_active_unambiguous_and_region_checked() {
        assert!(select_environment(&[], ORG, None, None).unwrap().is_none());
        let mut inactive = environment(Uuid::from_u128(5));
        inactive.state = "disabled".into();
        let mut foreign = environment(Uuid::from_u128(6));
        foreign.organization_id = Uuid::from_u128(7);
        let mut environments = vec![environment(ENV), inactive, foreign];
        assert_eq!(
            select_environment(&environments, ORG, None, Some("us-east-1"))
                .unwrap()
                .unwrap()
                .id,
            ENV
        );
        assert!(select_environment(&environments, ORG, None, Some("us-west-2")).is_err());
        for id in [Uuid::from_u128(5), Uuid::from_u128(6)] {
            assert!(select_environment(&environments, ORG, Some(id), None).is_err());
        }
        environments.push(environment(Uuid::from_u128(8)));
        assert!(
            select_environment(&environments, ORG, None, Some("us-east-1"))
                .unwrap_err()
                .to_string()
                .contains("Multiple active")
        );
        assert_eq!(
            select_environment(&environments, ORG, Some(ENV), None)
                .unwrap()
                .unwrap()
                .id,
            ENV
        );
    }

    #[test]
    fn journal_survives_restart_without_reallocating_or_overwriting_identity() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("private").join(JOURNAL_NAME);
        let pending = pending();
        assert!(load_pending(&path).unwrap().is_none());
        persist_pending(&path, &pending).unwrap();
        let restored = load_pending(&path).unwrap().unwrap();
        assert_eq!(restored.request, pending.request);
        let mut successor = self::pending();
        successor.request.id = Uuid::new_v4();
        assert!(persist_pending(&path, &successor).is_err());
        assert_eq!(load_pending(&path).unwrap().unwrap().request.id, APP);
        assert!(
            validate_resume(
                &restored,
                &restored.server_url,
                ORG,
                "example",
                None,
                None,
                None
            )
            .is_ok()
        );
        for (server, org, name, env, share, region) in [
            ("https://other.test", ORG, "example", None, None, None),
            (
                restored.server_url.as_str(),
                Uuid::from_u128(8),
                "example",
                None,
                None,
                None,
            ),
            (
                restored.server_url.as_str(),
                ORG,
                "successor",
                None,
                None,
                None,
            ),
            (
                restored.server_url.as_str(),
                ORG,
                "example",
                Some(Uuid::from_u128(9)),
                None,
                None,
            ),
            (
                restored.server_url.as_str(),
                ORG,
                "example",
                None,
                Some(Uuid::from_u128(9)),
                None,
            ),
            (
                restored.server_url.as_str(),
                ORG,
                "example",
                None,
                None,
                Some("us-west-2"),
            ),
        ] {
            assert!(validate_resume(&restored, server, org, name, env, share, region).is_err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(path.parent().unwrap())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
        }
    }

    #[test]
    fn malformed_journal_and_unrelated_checkout_fail_closed() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(JOURNAL_NAME);
        fs::write(&path, "incomplete").unwrap();
        assert!(load_pending(&path).is_err());
        let pending = pending();
        assert!(validate_checkout(&unlinked(), None).is_ok());
        let unrelated = CheckoutLink {
            deployment_file_exists: true,
            resource_id: Some(Uuid::new_v4().to_string()),
            ..unlinked()
        };
        assert!(validate_checkout(&unrelated, Some(&pending)).is_err());
        let malformed = CheckoutLink {
            deployment_file_exists: true,
            ..unlinked()
        };
        assert!(validate_checkout(&malformed, Some(&pending)).is_err());
        let partial = CheckoutLink {
            deployment_file_exists: true,
            resource_id: Some(APP.to_string()),
            ..unlinked()
        };
        assert!(validate_checkout(&partial, Some(&pending)).is_ok());
        assert!(validate_checkout(&partial, None).is_err());
    }

    #[test]
    fn secret_debug_and_malformed_handoff_diagnostics_are_redacted() {
        let secret = "canary-never-print";
        let handoff = SecretHandoff(format!(
            r#"{{"schema_version":"{secret}","aws_secret_access_key":"{secret}"}}"#
        ));
        assert_eq!(format!("{handoff:?}"), "SecretHandoff([REDACTED])");
        let error = handoff_metadata(&handoff).err().unwrap();
        assert!(!format!("{error:?}").contains(secret));
        assert!(!error.to_string().contains(secret));
        assert!(
            handoff_metadata(&SecretHandoff(
                "-----BEGIN PGP MESSAGE-----\narmored-canary".into()
            ))
            .unwrap()
            .is_none()
        );
        let payload = serde_json::to_string(&pending().request).unwrap();
        assert!(!payload.contains("app_prefix"));
        assert!(!payload.contains("aws_"));
    }

    #[test]
    fn legacy_import_detection_preserves_v1_and_encrypted_defaults() {
        let directory = tempfile::tempdir().unwrap();
        let client = client(directory.path(), "http://localhost".into(), true);
        let path = directory.path().join("handoff.json");
        for (body, expected) in [
            (r#"{"schema_version":1}"#, false),
            (r#"{"platform":"aws"}"#, false),
            (r#"{"schema_version":2,"kind":"byoc_environment"}"#, true),
            ("-----BEGIN PGP MESSAGE-----\nciphertext", false),
        ] {
            fs::write(&path, body).unwrap();
            assert_eq!(
                uses_v2(
                    &client,
                    directory.path(),
                    Some(&path),
                    &ByocInitOptions::default()
                )
                .unwrap(),
                expected
            );
        }
        assert!(
            uses_v2(
                &client,
                directory.path(),
                Some(&path),
                &ByocInitOptions {
                    environment: Some(ENV),
                    ..Default::default()
                }
            )
            .unwrap()
        );
        assert!(uses_v2(&client, directory.path(), None, &ByocInitOptions::default()).unwrap());
    }

    #[tokio::test]
    async fn member_init_restarts_with_identical_saved_request_and_auth_without_aws() {
        for (token, private) in [(false, false), (true, false), (false, true), (true, true)] {
            let directory = tempfile::tempdir().unwrap();
            let requests = Arc::new(Mutex::new(Vec::<AppRequest>::new()));
            let seen = Arc::clone(&requests);
            let journal_path = directory.path().join(JOURNAL_NAME);
            let server_journal = journal_path.clone();
            let router = axum::Router::new().fallback(move |request: axum::extract::Request| {
                let seen = Arc::clone(&seen); let server_journal = server_journal.clone();
                async move {
                    if token { assert_eq!(request.headers()["authorization"], "Bearer test-token"); } else { assert_eq!(request.headers()["x-session-id"], "test-session"); }
                    match (request.method(), request.uri().path()) {
                        (&Method::GET, "/api/organizations") => (StatusCode::OK, axum::Json(serde_json::json!([{"id": ORG}]))),
                        (&Method::GET, "/api/access-tokens/me") => (StatusCode::OK, axum::Json(serde_json::json!({"organization_id": ORG}))),
                        (&Method::GET, "/api/byoc/environments") => {
                            let mut environment = environment(ENV);
                            environment.private_network = private.then(private_fixture);
                            (StatusCode::OK, axum::Json(serde_json::json!([environment])))
                        },
                        (&Method::GET, path) if path == format!("/api/byoc/apps/{SOURCE}") => (StatusCode::OK, axum::Json(serde_json::json!({
                            "id": SOURCE, "resource_name":"source", "git_url":"ssh://source", "state":"running", "configuration": {},
                            "byoc": {"environment_id":ENV,"network_id":Uuid::from_u128(10),"status":"active"} }))),
                        (&Method::POST, "/api/byoc/apps") => {
                            let body = axum::body::to_bytes(request.into_body(), 4096).await.unwrap();
                            let app_request: AppRequest = serde_json::from_slice(&body).unwrap(); let persisted = load_pending(&server_journal).unwrap().unwrap();
                            assert_eq!(persisted.request, app_request, "identity must be durable before server provisioning");
                            assert_eq!(app_request.environment_id, ENV); assert_eq!(app_request.share_with, Some(SOURCE));
                            assert_eq!(app_request.private_network, private.then(private_fixture));
                            assert!(!String::from_utf8_lossy(&body).contains("aws_")); seen.lock().unwrap().push(app_request);
                            (StatusCode::SERVICE_UNAVAILABLE, axum::Json(serde_json::json!({"error":"secret-canary"})))
                        },
                        _ => panic!("unexpected endpoint or cloud bootstrap: {} {}", request.method(), request.uri()),
                    }
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = client(
                directory.path(),
                format!("http://{}", listener.local_addr().unwrap()),
                token,
            );
            let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            for options in [
                ByocInitOptions {
                    share_with: Some(SOURCE),
                    ..Default::default()
                },
                ByocInitOptions::default(),
            ] {
                let error = init(&client, "example".into(), None, options, None, &unlinked())
                    .await
                    .unwrap_err();
                assert!(matches!(
                    error,
                    SharedInitError::Api {
                        status: StatusCode::SERVICE_UNAVAILABLE,
                        ..
                    }
                ));
                assert!(!format!("{error:?}").contains("secret-canary"));
            }
            server.abort();
            let requests = requests.lock().unwrap();
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[0], requests[1]);
            assert!(!client.deployment_path.as_ref().unwrap().exists());
            assert!(!directory.path().join("byoc-environments").exists());
            assert!(!directory.path().join(".env").exists());
        }
    }

    #[tokio::test]
    async fn plan_refusal_names_the_plan_and_keeps_the_saved_request() {
        let directory = tempfile::tempdir().unwrap();
        let router = axum::Router::new().fallback(|request: axum::extract::Request| async move {
            match (request.method(), request.uri().path()) {
                (&Method::GET, "/api/organizations") => {
                    (StatusCode::OK, axum::Json(serde_json::json!([{"id": ORG}])))
                }
                (&Method::GET, "/api/byoc/environments") => (
                    StatusCode::OK,
                    axum::Json(serde_json::json!([environment(ENV)])),
                ),
                (&Method::POST, "/api/byoc/apps") => (
                    StatusCode::PAYMENT_REQUIRED,
                    axum::Json(serde_json::json!({"error": "plan"})),
                ),
                _ => panic!("unexpected request: {} {}", request.method(), request.uri()),
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(
            directory.path(),
            format!("http://{}", listener.local_addr().unwrap()),
            false,
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let error = init(
            &client,
            "example".into(),
            None,
            ByocInitOptions::default(),
            None,
            &unlinked(),
        )
        .await
        .unwrap_err();
        server.abort();
        let message = error.to_string();
        assert!(message.contains("needs an active plan"), "{message}");
        assert!(message.contains("under Billing"), "{message}");
        assert!(!message.contains("402"), "{message}");
        assert!(directory.path().join(JOURNAL_NAME).exists());
    }

    #[tokio::test]
    async fn environment_registration_accepts_plain_and_armored_handoffs_without_echoing_secrets() {
        for armored in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let handoff = if armored {
                "-----BEGIN PGP MESSAGE-----\ndelegated-secret-canary\n-----END PGP MESSAGE-----"
                    .to_string()
            } else {
                serde_json::json!({
                    "schema_version":2,"kind":"byoc_environment","organization_id":ORG,"environment_id":ENV,
                    "aws_account_id":"123456789012","aws_region":"us-east-1","eif_bucket":"private-images",
                    "iam_user":"delegate","runtime_boundary_arn":"arn:aws:iam::123456789012:policy/runtime",
                    "builder_boundary_arn":"arn:aws:iam::123456789012:policy/builder","aws_access_key_id":"delegated-access",
                    "aws_secret_access_key":"delegated-secret-canary","scope_tag":format!("caution:deployment-id={ENV}")
                }).to_string()
            };
            let expected = handoff.clone();
            let router = axum::Router::new().fallback(move |request: axum::extract::Request| {
                let expected = expected.clone();
                async move {
                    assert_eq!(request.method(), Method::POST);
                    assert_eq!(request.uri().path(), "/api/byoc/environments");
                    assert_eq!(request.headers()["x-session-id"], "test-session");
                    assert_eq!(
                        request.headers()["content-type"],
                        if armored {
                            "text/plain"
                        } else {
                            "application/json"
                        }
                    );
                    let body = axum::body::to_bytes(request.into_body(), 4096)
                        .await
                        .unwrap();
                    assert_eq!(body.as_ref(), expected.as_bytes());
                    axum::Json(serde_json::json!(environment(ENV)))
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = client(
                directory.path(),
                format!("http://{}", listener.local_addr().unwrap()),
                false,
            );
            let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            let registered = register_environment(
                &client,
                "test-session",
                ORG,
                Some(ENV),
                None,
                SecretHandoff(handoff),
            )
            .await
            .unwrap();
            server.abort();
            assert_eq!(registered.id, ENV);
            assert_eq!(registered.region, "us-east-1");
        }
    }

    /// The API's "access pending" answer: 503 with Retry-After.
    const PENDING: (axum::http::StatusCode, [(axum::http::HeaderName, &str); 1]) = (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::RETRY_AFTER, "15")],
    );

    #[tokio::test]
    async fn environment_registration_does_not_wait_on_a_proxy_503() {
        use axum::response::IntoResponse;
        const HANDOFF: &str = "-----BEGIN PGP MESSAGE-----\nsecret\n-----END PGP MESSAGE-----";
        let directory = tempfile::tempdir().unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = calls.clone();
        let router = axum::Router::new().fallback(move || {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async { axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response() }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(
            directory.path(),
            format!("http://{}", listener.local_addr().unwrap()),
            false,
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let error = register_environment(
            &client,
            "test-session",
            ORG,
            Some(ENV),
            None,
            SecretHandoff(HANDOFF.into()),
        )
        .await
        .unwrap_err();
        server.abort();
        assert!(matches!(
            error,
            SharedInitError::Api {
                status: StatusCode::SERVICE_UNAVAILABLE,
                retry_after: false,
                ..
            }
        ));
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn environment_registration_retries_while_aws_activates_the_new_key() {
        use axum::response::IntoResponse;
        const HANDOFF: &str = "-----BEGIN PGP MESSAGE-----\nsecret\n-----END PGP MESSAGE-----";
        let directory = tempfile::tempdir().unwrap();
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = calls.clone();
        let router = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let seen = seen.clone();
            async move {
                let body = axum::body::to_bytes(request.into_body(), 4096)
                    .await
                    .unwrap();
                assert_eq!(body.as_ref(), HANDOFF.as_bytes());
                if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2 {
                    PENDING.into_response()
                } else {
                    axum::Json(serde_json::json!(environment(ENV))).into_response()
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(
            directory.path(),
            format!("http://{}", listener.local_addr().unwrap()),
            false,
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let registered = register_environment(
            &client,
            "test-session",
            ORG,
            Some(ENV),
            None,
            SecretHandoff(HANDOFF.into()),
        )
        .await
        .unwrap();
        server.abort();
        assert_eq!(registered.id, ENV);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn environment_registration_stops_when_aws_keeps_refusing_the_key() {
        use axum::response::IntoResponse;
        const HANDOFF: &str = "-----BEGIN PGP MESSAGE-----\nsecret\n-----END PGP MESSAGE-----";
        let directory = tempfile::tempdir().unwrap();
        let router = axum::Router::new().fallback(|| async { PENDING.into_response() });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(
            directory.path(),
            format!("http://{}", listener.local_addr().unwrap()),
            false,
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let error = register_environment(
            &client,
            "test-session",
            ORG,
            Some(ENV),
            None,
            SecretHandoff(HANDOFF.into()),
        )
        .await
        .unwrap_err();
        server.abort();
        assert!(
            error
                .to_string()
                .contains("AWS still refuses the new environment key")
        );
    }

    #[test]
    fn app_configuration_uses_registered_region_and_preserves_existing_config() {
        let directory = tempfile::tempdir().unwrap();
        let client = client(directory.path(), "http://localhost".into(), false);
        assert!(create_app_config(&client, directory.path(), "ap-southeast-1").unwrap());
        let path = directory.path().join("caution.hcl");
        let config = fs::read_to_string(&path).unwrap();
        assert!(config.contains("region       = \"ap-southeast-1\""));
        assert!(caution_config::ConfigurationFile::from_str(&config).is_ok());
        assert!(!create_app_config(&client, directory.path(), "us-west-2").unwrap());
        assert_eq!(fs::read_to_string(path).unwrap(), config);
    }

    #[test]
    #[cfg(unix)]
    fn retained_secret_handoff_is_reused_without_bootstrap_credentials_or_docker() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let client = client(directory.path(), "http://localhost".into(), false);
        let pending = pending();
        let output_path = bootstrap_directory(&client, ENV)
            .unwrap()
            .join("credentials.json");
        drop(recovery::Recovery::open(output_path.parent().unwrap()).unwrap());
        fs::write(&output_path, "delegated-secret-canary").unwrap();
        fs::set_permissions(&output_path, fs::Permissions::from_mode(0o600)).unwrap();
        let handoff = bootstrap(&client, &pending, &[], false).unwrap().unwrap();
        assert_eq!(handoff.secret.0, "delegated-secret-canary");
        assert_eq!(fs::read_to_string(&output_path).unwrap(), handoff.secret.0);
        assert!(!format!("{handoff:?}").contains("delegated-secret-canary"));
        assert!(!directory.path().join(".env").exists());
    }

    #[tokio::test]
    async fn explicit_source_environment_mismatch_fails_before_creation_or_journaling() {
        let directory = tempfile::tempdir().unwrap();
        let router = axum::Router::new().fallback(|request: axum::extract::Request| async move {
            match request.uri().path() {
                "/api/organizations" => axum::Json(serde_json::json!([{"id":ORG}])),
                path if path == format!("/api/byoc/apps/{SOURCE}") => axum::Json(serde_json::json!({
                    "id":SOURCE, "resource_name":"source", "git_url":"ssh://source", "state":"running", "configuration":{},
                    "byoc":{"environment_id":ENV,"network_id":Uuid::from_u128(10),"status":"active"} })),
                _ => panic!("unexpected request after mismatch: {}", request.uri()),
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(
            directory.path(),
            format!("http://{}", listener.local_addr().unwrap()),
            false,
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let error = init(
            &client,
            "example".into(),
            None,
            ByocInitOptions {
                share_with: Some(SOURCE),
                environment: Some(Uuid::from_u128(55)),
                ..Default::default()
            },
            None,
            &unlinked(),
        )
        .await
        .unwrap_err();
        server.abort();
        assert!(error.to_string().contains("different environments"));
        assert!(!directory.path().join(JOURNAL_NAME).exists());
    }

    #[tokio::test]
    async fn unknown_share_with_id_explains_it_takes_an_app_id() {
        use axum::response::IntoResponse;
        let directory = tempfile::tempdir().unwrap();
        let router = axum::Router::new().fallback(|request: axum::extract::Request| async move {
            match request.uri().path() {
                "/api/organizations" => axum::Json(serde_json::json!([{"id":ORG}])).into_response(),
                path if path == format!("/api/byoc/apps/{SOURCE}") => {
                    axum::http::StatusCode::NOT_FOUND.into_response()
                }
                _ => panic!("unexpected request after missing source: {}", request.uri()),
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = client(
            directory.path(),
            format!("http://{}", listener.local_addr().unwrap()),
            false,
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let error = init(
            &client,
            "example".into(),
            None,
            ByocInitOptions {
                share_with: Some(SOURCE),
                ..Default::default()
            },
            None,
            &unlinked(),
        )
        .await
        .unwrap_err();
        server.abort();
        let message = error.to_string();
        assert!(message.contains("--share-with app not found"), "{message}");
        assert!(message.contains("not a network ID"), "{message}");
        assert!(!directory.path().join(JOURNAL_NAME).exists());
    }
}

#[cfg(test)]
mod private_network_tests;
