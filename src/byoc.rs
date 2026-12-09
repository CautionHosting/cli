// SPDX-FileCopyrightText: 2025 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

// The `CtxError` derive generates a `{Error}Ctx` mirror type per error enum;
// the generated struct initializations trip `redundant_field_names`, and the
// lint cannot be placed on the generated items themselves.
#![allow(
    clippy::redundant_field_names,
    reason = "generated {Error}Ctx mirrors trip redundant_field_names"
)]

//! Application initialization and guarded legacy environment teardown.
//!
//! The module is named after the bring-your-own-compute (BYOC) domain, but it
//! also holds the managed (non-BYOC) `init` path: that path is a thin
//! dispatcher that hands off to the BYOC provisioning flows when `--byoc` or
//! an explicit credentials file (`--config`) is passed. Environment teardown
//! requires an explicit cloud credential UUID and customer-controlled AWS credentials.
//! App-owned resources are destroyed through `caution destroy <app-id>`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use dterror::{BoxError, CtxError, Location, ResultExt};
use serde::Deserialize;

use crate::output;
use crate::output::{Spinner, SpinnerStyle};
use crate::prompt;
use crate::resolve_local_build_command_from_dir;
use crate::{
    ApiClient, CreateAppResponse, deployment_target_summary, inspect_checkout_link,
    linked_checkout_error, print_managed_dns_details,
};

mod shared;
pub(crate) use shared::retire_environment;

/// The setup image this CLI release was tested with, pinned by digest so a
/// newer or older `:latest` can never run against this CLI's handoff schema.
/// Release order: publish the image, update this digest, bump the CLI version.
const BYOC_PROVISIONER_IMAGE: &str = "git.caution.co/public/caution-managed-on-prem-aws-provisioner@sha256:302796884c69aa6fcfc985e6b9c825f26bddaaf66c2c3f78f31f3c5d8ac79748";
/// `--local` runs a locally built provisioner, tagged with this name by
/// `make prepare-byoc-provisioner`, instead of pulling the pinned image.
const BYOC_PROVISIONER_LOCAL_IMAGE: &str =
    "git.caution.co/public/caution-managed-on-prem-aws-provisioner:latest";
const BYOC_STATE_FILE_NAME: &str = "bring-your-own-compute.json";

fn byoc_state_path(base_dir: &Path) -> PathBuf {
    base_dir.join(BYOC_STATE_FILE_NAME)
}

fn linked_encrypted_byoc_config(is_encrypted: bool, resource_id: Option<&str>) -> bool {
    is_encrypted && resource_id.is_some()
}

pub(crate) fn aws_credentials_error(profile: &str, action: &str) -> String {
    [
        "AWS credentials not found for profile \"",
        profile,
        "\". The CLI reads environment credentials and static keys from ~/.aws/credentials. For assume-role, SSO, or credential_process profiles, export AWS CLI v2 credentials:\n\n  aws sso login --profile ",
        profile,
        "  # SSO only\n  eval \"$(aws configure export-credentials --profile ",
        profile,
        " --format env)\"\n  aws sts get-caller-identity\n\nThen rerun `",
        action,
        "`. Export immediately before the operation; temporary credentials must remain valid until it completes. Required permissions: ec2:*, autoscaling:*, s3:*, iam:*, and sts:GetCallerIdentity.",
    ]
    .concat()
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum InitError {
    #[error("invalid app name [{location}]")]
    InvalidAppName {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to check git repository [{location}]")]
    CheckGitRepo {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to get deployment path [{location}]")]
    GetDeploymentPath {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to inspect checkout link [{location}]")]
    InspectCheckoutLink {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to verify existing app link [{location}]")]
    TryRelink {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to initialize bring-your-own-compute deployment from config file [{location}]")]
    InitByoc {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("bring-your-own-compute provisioning failed [{location}]")]
    InitByocInteractive {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to create config file [{location}]")]
    CreateConfigFile {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to read configuration [{location}]")]
    ReadConfig {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to resolve local build command [{location}]")]
    ResolveBuildCommand {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("{message} [{location}]")]
    LinkedCheckout {
        message: String,

        #[location]
        location: Location,
    },

    #[error("failed to ensure authentication [{location}]")]
    EnsureAuthenticated {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to send create app request [{location}]")]
    SendCreateRequest {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("account initialization failed [{location}]")]
    AccountInitializationFailed {
        #[location]
        location: Location,
    },

    #[error("failed to create app (status {status}): {error} [{location}]")]
    CreateApp {
        status: reqwest::StatusCode,

        error: String,

        #[location]
        location: Location,
    },

    #[error("failed to parse create app response [{location}]")]
    ParseCreateResponse {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to save deployment info [{location}]")]
    SaveDeployment {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to set git remote [{location}]")]
    SetGitRemote {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum InitByocError {
    #[error("failed to load authenticated configuration [{location}]")]
    RequireAuthenticatedConfig {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to read config file [{location}]")]
    ReadConfigFile {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "refusing encrypted BYOC config update for linked app {resource_id}: the CLI cannot verify or inject its resource ID into ciphertext. Decrypt the config and retry with `caution init --byoc --config <decrypted-json>`. [{location}]"
    )]
    EncryptedConfigUpdateRefused {
        resource_id: String,

        #[location]
        location: Location,
    },

    #[error("failed to parse config file as JSON [{location}]")]
    ParseConfigFile {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "unsupported or invalid BYOC handoff schema_version; only legacy version 1 is supported [{location}]"
    )]
    InvalidHandoffVersion {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("config file must have platform: \"aws\" (got: {platform:?}) [{location}]")]
    InvalidPlatform {
        platform: Option<String>,

        #[location]
        location: Location,
    },

    #[error("config file must have managed_on_prem: true for BYOC deployments [{location}]")]
    ManagedOnPremNotEnabled {
        #[location]
        location: Location,
    },

    #[error("config file missing required field: {field} [{location}]")]
    MissingRequiredField {
        field: String,

        #[location]
        location: Location,
    },

    #[error("config field builder_instance_profile_name must be a string [{location}]")]
    BuilderInstanceProfileNotString {
        #[location]
        location: Location,
    },

    #[error("failed to serialize config file [{location}]")]
    SerializeConfigFile {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to create config file [{location}]")]
    CreateConfigFile {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to read configuration [{location}]")]
    ReadConfig {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to send bring-your-own-compute request [{location}]")]
    SendByocRequest {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to read response body [{location}]")]
    ReadResponseBody {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "failed to {action} bring-your-own-compute resource (status {status}): {error} [{location}]"
    )]
    ByocRequestFailed {
        action: &'static str,

        status: reqwest::StatusCode,

        error: String,

        #[location]
        location: Location,
    },

    #[error("failed to parse response [{location}]")]
    ParseResponse {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to save deployment info [{location}]")]
    SaveDeployment {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to set git remote [{location}]")]
    SetGitRemote {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum InitByocInteractiveError {
    #[error("docker is required but not found. Please install Docker first. [{location}]")]
    DockerNotFound {
        #[location]
        location: Location,
    },

    #[error("{message} [{location}]")]
    AwsCredentialsNotFound {
        message: String,

        #[location]
        location: Location,
    },

    #[error("failed to read confirmation prompt [{location}]")]
    ConfirmPrompt {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to ensure authentication [{location}]")]
    EnsureAuthenticated {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to pull provisioner image [{location}]")]
    PullProvisionerImage {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to pull provisioner image: {stderr} [{location}]")]
    ProvisionerImagePullFailed {
        stderr: String,

        #[location]
        location: Location,
    },

    #[error("failed to run provisioner container [{location}]")]
    RunProvisionerContainer {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("provisioning failed (exit code: {exit_code:?}) [{location}]")]
    ProvisioningFailed {
        exit_code: Option<i32>,

        #[location]
        location: Location,
    },

    #[error("provisioner returned empty output (expected JSON) [{location}]")]
    ProvisionerOutputEmpty {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "unsupported or invalid provisioner handoff schema_version; app registration was not started [{location}]"
    )]
    InvalidHandoffVersion {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to parse provisioner output as JSON. raw output:\n{raw_output} [{location}]")]
    ParseProvisionerOutput {
        raw_output: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("missing deployment_id in provisioner output [{location}]")]
    MissingDeploymentId {
        #[location]
        location: Location,
    },

    #[error("failed to resolve local build command [{location}]")]
    ResolveBuildCommand {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to create app [{location}]")]
    CreateAppRequest {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to read response body [{location}]")]
    ReadResponseBody {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to create app (status {status}): {error} [{location}]")]
    CreateAppFailed {
        status: reqwest::StatusCode,

        error: String,

        #[location]
        location: Location,
    },

    #[error("failed to parse create app response [{location}]")]
    ParseCreateResponse {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to serialize BYOC credentials [{location}]")]
    SerializeCredentials {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to register BYOC credentials [{location}]")]
    RegisterCredentialsRequest {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to register credentials (status {status}): {error} [{location}]")]
    RegisterCredentialsFailed {
        status: reqwest::StatusCode,

        error: String,

        #[location]
        location: Location,
    },

    #[error("cannot find home directory [{location}]")]
    HomeDirectoryNotFound {
        #[location]
        location: Location,
    },

    #[error("failed to create local state directory [{location}]")]
    CreateStateDir {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to serialize BYOC state [{location}]")]
    SerializeByocState {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to write BYOC state file [{location}]")]
    WriteByocState {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to save deployment info [{location}]")]
    SaveDeployment {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to create config file [{location}]")]
    CreateConfigFile {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to set git remote [{location}]")]
    SetGitRemote {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

pub(crate) mod teardown;

/// Existing-VPC selection for BYOC init: forward `VPC_ID`/`SUBNET_IDS` to
/// the provisioner instead of letting it create a dedicated VPC.
#[derive(Debug, Default, Clone)]
pub(crate) struct VpcSelection {
    pub(crate) vpc_id: Option<String>,
    pub(crate) subnet_ids: Option<Vec<String>>,
}

/// BYOC-specific `init` options beyond the shared arguments.
#[derive(Debug, Default, Clone)]
pub(crate) struct ByocInitOptions {
    pub(crate) local: bool,
    pub(crate) private_network: bool,
    pub(crate) vpc: VpcSelection,
    pub(crate) yes: bool,
    pub(crate) share_with: Option<uuid::Uuid>,
    pub(crate) environment: Option<uuid::Uuid>,
}

pub(crate) async fn init(
    client: &ApiClient,
    bring_your_own_cloud: bool,
    name: Option<String>,
    region: Option<String>,
    byoc: ByocInitOptions,
    config_path: Option<PathBuf>,
) -> Result<(), InitError> {
    use InitErrorCtx as Ctx;

    let app_name = crate::app_name::resolve(name).with_context(Ctx::invalid_app_name())?;

    output::status("Initializing new deployment...");

    output::verbose(client.verbose, "Checking git repository...");
    client
        .check_git_repo()
        .with_context(Ctx::check_git_repo())?;
    output::success("Git repository found");

    let deployment_path = client
        .get_deployment_path()
        .with_context(Ctx::get_deployment_path())?;
    let mut checkout_link = inspect_checkout_link(deployment_path, Path::new("."), None)
        .with_context(Ctx::inspect_checkout_link())?;

    if bring_your_own_cloud
        && shared::uses_v2(client, Path::new("."), config_path.as_deref(), &byoc)
            .with_context(Ctx::init_byoc_interactive())?
    {
        return shared::init(
            client,
            app_name,
            region,
            byoc,
            config_path.as_deref(),
            &checkout_link,
        )
        .await
        .with_context(Ctx::init_byoc_interactive());
    }

    let relinked = crate::apps::crud::try_relink(client, &checkout_link)
        .await
        .with_context(Ctx::try_relink())?;

    if let Some(ref path) = config_path {
        return init_byoc(client, path).await.with_context(Ctx::init_byoc());
    }

    if relinked {
        crate::print_push_next_steps(false);
        return Ok(());
    }

    if bring_your_own_cloud {
        return init_byoc_interactive(client, app_name, region, byoc)
            .await
            .with_context(Ctx::init_byoc_interactive());
    }

    let config_created = client
        .create_config_file_if_needed(false)
        .with_context(Ctx::create_config_file())?;

    output::verbose(client.verbose, "Reading configuration...");
    let config_file = client.read_config().with_context(Ctx::read_config())?;
    let cmd = resolve_local_build_command_from_dir(Path::new("."), false)
        .with_context(Ctx::resolve_build_command())?;
    output::success("Configuration found");
    output::status(format!("Build command: {}", cmd));

    checkout_link.byoc_provider = config_file
        .caution
        .as_ref()
        .and_then(|caution| caution.provider.as_ref())
        .is_some();

    if checkout_link.blocks_managed_creation() {
        return Err(InitError::LinkedCheckout {
            message: linked_checkout_error(&checkout_link),
            location: std::panic::Location::caller(),
        });
    }

    let config = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::ensure_authenticated())?;

    output::status(format!("App name: {}", app_name));

    output::verbose(client.verbose, "Creating app on server...");
    let body = serde_json::json!({
        "cmd": cmd,
        "name": app_name
    });

    let loader = Spinner::new("Setting up your app", SpinnerStyle::Processing);

    let response = client
        .client
        .post(format!("{}/api/resources", client.base_url))
        .header("X-Session-ID", config.session_id)
        .json(&body)
        .send()
        .await
        .with_context(Ctx::send_create_request())?;

    if !response.status().is_success() {
        let status = response.status();
        let error = client.api_error_message(response).await;
        loader.finish();

        if error.contains("initialize")
            || error.contains("provisioning")
            || error.contains("AWS account")
        {
            output::error("\n❌ Failed to initialize your AWS account");
            output::error("\nThis is your first time using Caution. We attempted to provision");
            output::error(
                "a dedicated AWS account for your organization, but encountered an error:",
            );
            output::error(format!("\n{}", error));
            output::error("\nPlease check:");
            output::error("  • AWS Organizations is enabled in your main account");
            output::error("  • Your IAM user has organizations:CreateAccount permission");
            output::error("  • Run: aws organizations create-organization --feature-set ALL");
            return Err(InitError::AccountInitializationFailed {
                location: std::panic::Location::caller(),
            });
        }

        return Err(InitError::CreateApp {
            status,
            error,
            location: std::panic::Location::caller(),
        });
    }

    let create_response: CreateAppResponse = response
        .json()
        .await
        .with_context(Ctx::parse_create_response())?;

    loader.finish();

    output::success("App created!");
    output::status(format!("ID: {}", create_response.id));
    output::status(format!("Name: {}", create_response.resource_name));
    output::status(format!("State: {}", create_response.state));
    output::status(format!("Git URL: {}", create_response.git_url));
    output::status(deployment_target_summary(
        "Caution-managed",
        "platform-managed",
        "pending",
    ));

    print_managed_dns_details(
        "",
        create_response.managed_hostname.as_deref(),
        create_response.dns_status.as_deref(),
        create_response.dns_error.as_deref(),
        None,
    );

    output::verbose(client.verbose, "Saving deployment info...");
    client
        .save_deployment(&create_response.id)
        .with_context(Ctx::save_deployment())?;
    output::verbose(client.verbose, "Saved deployment info");

    output::verbose(client.verbose, "Setting git remote...");
    client
        .set_git_remote(&create_response.git_url)
        .with_context(Ctx::set_git_remote())?;

    crate::print_push_next_steps(config_created);
    output::status("\nAfter pushing, check your app status:");
    output::status("  caution apps list");
    output::status("\nVerify attestation:");
    output::status("  caution verify");

    Ok(())
}

async fn init_byoc(client: &ApiClient, config_path: &PathBuf) -> Result<(), InitByocError> {
    use InitByocErrorCtx as Ctx;

    output::status("Initializing bring-your-own-compute deployment...");

    let auth_config = client
        .require_existing_authenticated_config()
        .with_context(Ctx::require_authenticated_config())?;

    output::verbose(
        client.verbose,
        format!("Reading config from {:?}", config_path),
    );
    let config_content = fs::read_to_string(config_path).with_context(Ctx::read_config_file())?;

    let has_gpg_extension = config_path
        .extension()
        .map(|ext| ext == "gpg" || ext == "asc")
        .unwrap_or(false);
    let has_gpg_header = config_content
        .trim()
        .starts_with("-----BEGIN PGP MESSAGE-----");
    let is_gpg_encrypted = has_gpg_extension || has_gpg_header;
    let existing_resource_id = client.load_deployment().ok().map(|d| d.resource_id);

    if linked_encrypted_byoc_config(is_gpg_encrypted, existing_resource_id.as_deref()) {
        return Err(InitByocError::EncryptedConfigUpdateRefused {
            resource_id: existing_resource_id
                .clone()
                .unwrap_or_else(|| "unknown".to_string()),
            location: std::panic::Location::caller(),
        });
    }

    let request_body = if is_gpg_encrypted {
        output::verbose(
            client.verbose,
            "Config file is GPG-encrypted (will be decrypted server-side)",
        );
        output::status("Detected GPG-encrypted config file");

        config_content
    } else {
        let mut config_json: serde_json::Value =
            serde_json::from_str(&config_content).with_context(Ctx::parse_config_file())?;
        caution_config::byoc::HandoffMetadata::deserialize(&config_json)
            .with_context(Ctx::invalid_handoff_version())?;

        if let Some(ref id) = existing_resource_id {
            output::status(format!("Found existing deployment: {}", id));
            output::status("Updating existing resource with new configuration...");
            config_json["resource_id"] = serde_json::json!(id);
        }

        let platform = config_json.get("platform").and_then(|v| v.as_str());
        if platform != Some("aws") {
            return Err(InitByocError::InvalidPlatform {
                platform: platform.map(str::to_string),
                location: std::panic::Location::caller(),
            });
        }

        let byoc_enabled = config_json.get("managed_on_prem").and_then(|v| v.as_bool());
        if byoc_enabled != Some(true) {
            return Err(InitByocError::ManagedOnPremNotEnabled {
                location: std::panic::Location::caller(),
            });
        }

        let required_fields = [
            "aws_region",
            "aws_access_key_id",
            "aws_secret_access_key",
            "deployment_id",
            "asg_name",
            "eif_bucket",
            "launch_template_name",
            "launch_template_id",
            "vpc_id",
            "subnet_ids",
            "instance_profile_name",
            "iam_user",
            "aws_account_id",
            "scope_tag",
        ];
        for field in required_fields {
            if config_json.get(field).is_none() {
                return Err(InitByocError::MissingRequiredField {
                    field: field.to_string(),
                    location: std::panic::Location::caller(),
                });
            }
        }

        if let Some(value) = config_json.get("builder_instance_profile_name")
            && !value.is_string()
        {
            return Err(InitByocError::BuilderInstanceProfileNotString {
                location: std::panic::Location::caller(),
            });
        }

        output::verbose(client.verbose, "Config file validated");
        serde_json::to_string(&config_json).with_context(Ctx::serialize_config_file())?
    };

    let config_created = client
        .create_config_file_if_needed(true)
        .with_context(Ctx::create_config_file())?;

    output::verbose(client.verbose, "Reading configuration...");
    let _config = client.read_config().with_context(Ctx::read_config())?;
    output::success("Configuration found");

    let is_update = existing_resource_id.is_some();
    let loader_msg = if is_update {
        "Updating bring-your-own-compute resource"
    } else {
        "Creating bring-your-own-compute resource"
    };
    let loader = Spinner::new(loader_msg, SpinnerStyle::Processing);

    let response = client
        .client
        .post(format!("{}/api/resources/managed-onprem", client.base_url))
        .header("X-Session-ID", &auth_config.session_id)
        .header("Content-Type", "text/plain")
        .body(request_body)
        .send()
        .await
        .with_context(Ctx::send_byoc_request())?;

    if !response.status().is_success() {
        let status = response.status();
        let error = response
            .text()
            .await
            .with_context(Ctx::read_response_body())?;
        loader.finish();
        let action = if is_update { "update" } else { "create" };
        return Err(InitByocError::ByocRequestFailed {
            action,
            status,
            error,
            location: std::panic::Location::caller(),
        });
    }

    let create_response: serde_json::Value =
        response.json().await.with_context(Ctx::parse_response())?;

    loader.finish();

    let id = create_response["id"].as_str().unwrap_or("unknown");
    let resource_name = create_response["resource_name"]
        .as_str()
        .unwrap_or("unnamed");
    let git_url = create_response["git_url"].as_str().unwrap_or("");
    let state = create_response["state"].as_str().unwrap_or("unknown");
    let aws_account = create_response["managed_onprem"]["aws_account_id"]
        .as_str()
        .unwrap_or("unknown");
    let aws_region = create_response["managed_onprem"]["aws_region"]
        .as_str()
        .unwrap_or("unknown");

    if is_update {
        output::success("Bring-your-own-compute resource updated");
    } else {
        output::success("Bring-your-own-compute resource created");
    }
    output::status(format!("ID: {}", id));
    output::status(format!("Name: {}", resource_name));
    output::status(format!("State: {}", state));
    output::status(format!("Git URL: {}", git_url));
    output::status(deployment_target_summary("BYOC", aws_account, aws_region));
    print_managed_dns_details(
        "",
        create_response["managed_hostname"].as_str(),
        create_response["dns_status"].as_str(),
        create_response["dns_error"].as_str(),
        None,
    );

    output::verbose(client.verbose, "Saving deployment info...");
    client
        .save_deployment(id)
        .with_context(Ctx::save_deployment())?;
    output::verbose(client.verbose, "Saved deployment info");

    if !git_url.is_empty() {
        output::verbose(client.verbose, "Setting git remote...");
        client
            .set_git_remote(git_url)
            .with_context(Ctx::set_git_remote())?;
    }

    crate::print_push_next_steps(config_created);
    output::success("\nAfter pushing, check your app status:");
    output::status("  caution apps list");

    Ok(())
}

/// Detect AWS credentials from environment or ~/.aws/credentials
/// Returns (access_key, secret_key, region, session_token)
fn detect_aws_credentials() -> Option<(String, String, Option<String>, Option<String>)> {
    // First check environment variables
    if let (Ok(key), Ok(secret)) = (
        std::env::var("AWS_ACCESS_KEY_ID"),
        std::env::var("AWS_SECRET_ACCESS_KEY"),
    ) {
        let region = std::env::var("AWS_REGION")
            .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
            .ok();
        let session_token = std::env::var("AWS_SESSION_TOKEN").ok();
        return Some((key, secret, region, session_token));
    }

    // Determine which profile to use
    let profile = std::env::var("AWS_PROFILE").unwrap_or_else(|_| "default".to_string());

    // Fall back to ~/.aws/credentials and ~/.aws/config
    let home = dirs::home_dir()?;
    let creds_path = home.join(".aws").join("credentials");
    let config_path = home.join(".aws").join("config");

    // Parse credentials file for the selected profile
    let (access_key, secret_key, session_token) =
        if let Ok(creds_content) = fs::read_to_string(&creds_path) {
            parse_aws_credentials_file(&creds_content, &profile)
        } else {
            (None, None, None)
        };

    // Parse config file for region (and potentially credentials for SSO profiles)
    let region = if let Ok(config_content) = fs::read_to_string(&config_path) {
        parse_aws_config_region(&config_content, &profile)
    } else {
        None
    };

    match (access_key, secret_key) {
        (Some(k), Some(s)) => Some((k, s, region, session_token)),
        _ => None,
    }
}

fn parse_aws_credentials_file(
    content: &str,
    profile: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    let mut access_key = None;
    let mut secret_key = None;
    let mut session_token = None;
    let mut in_target_section = false;

    let section_header = format!("[{}]", profile);

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_target_section = trimmed == section_header;
            continue;
        }
        if in_target_section && let Some((key, value)) = trimmed.split_once('=') {
            let key = key.trim();
            let value = value.trim();
            match key {
                "aws_access_key_id" => access_key = Some(value.to_string()),
                "aws_secret_access_key" => secret_key = Some(value.to_string()),
                "aws_session_token" => session_token = Some(value.to_string()),
                _ => {}
            }
        }
    }

    (access_key, secret_key, session_token)
}

fn parse_aws_config_region(content: &str, profile: &str) -> Option<String> {
    let mut region = None;
    let mut in_target_section = false;

    // In config file, default profile is [default], others are [profile name]
    let section_headers: Vec<String> = if profile == "default" {
        vec!["[default]".to_string(), "[profile default]".to_string()]
    } else {
        vec![format!("[profile {}]", profile)]
    };

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_target_section = section_headers.iter().any(|h| h == trimmed);
            continue;
        }
        if in_target_section
            && let Some((key, value)) = trimmed.split_once('=')
            && key.trim() == "region"
        {
            region = Some(value.trim().to_string());
        }
    }

    region
}

/// Interactive bring-your-own-compute initialization
/// Docker `-e` args forwarding `VPC_ID`/`SUBNET_IDS` to the provisioner.
/// `SUBNET_IDS` is only forwarded alongside `VPC_ID`: the provisioner
/// rejects subnets outside that VPC. Shared by the runtime docker-args
/// construction and the tests that pin the flag -> env contract.
fn vpc_selection_env_args(vpc_id: Option<&str>, subnet_ids: Option<&[String]>) -> Vec<String> {
    let Some(vpc) = vpc_id else {
        return Vec::new();
    };
    let mut args = vec!["-e".to_string(), format!("VPC_ID={vpc}")];
    if let Some(subnets) = subnet_ids {
        args.push("-e".to_string());
        args.push(format!("SUBNET_IDS={}", subnets.join(",")));
    }
    args
}

struct AwsCredentials<'a> {
    access_key: &'a str,
    secret_key: &'a str,
    session_token: Option<&'a str>,
}

/// Builds the legacy provisioner `docker run`. AWS credentials reach the
/// container through the docker client's environment (`-e NAME`), never as
/// `NAME=value` arguments, which other local users and process monitors can
/// read for as long as the provisioner runs.
fn provisioner_command(
    credentials: &AwsCredentials<'_>,
    aws_region: &str,
    vpc_args: Vec<String>,
    image: &str,
) -> Command {
    let mut command = Command::new("docker");
    command
        .args([
            "run",
            "--rm",
            "-e",
            "AWS_ACCESS_KEY_ID",
            "-e",
            "AWS_SECRET_ACCESS_KEY",
        ])
        .arg("-e")
        .arg(format!("AWS_REGION={aws_region}"))
        .args(["-e", "CLI_MODE=true"])
        .env("AWS_ACCESS_KEY_ID", credentials.access_key)
        .env("AWS_SECRET_ACCESS_KEY", credentials.secret_key);
    // Temporary credentials (SSO/STS) also need the session token.
    if let Some(token) = credentials.session_token {
        command
            .args(["-e", "AWS_SESSION_TOKEN"])
            .env("AWS_SESSION_TOKEN", token);
    }
    command.args(vpc_args).arg(image);
    command
}

async fn init_byoc_interactive(
    client: &ApiClient,
    app_name: String,
    region: Option<String>,
    byoc: ByocInitOptions,
) -> Result<(), InitByocInteractiveError> {
    use InitByocInteractiveErrorCtx as Ctx;

    let ByocInitOptions {
        local,
        vpc: VpcSelection { vpc_id, subnet_ids },
        yes,
        share_with: _,
        environment: _,
        private_network: _,
    } = byoc;

    output::status("\n╔══════════════════════════════════════════════════════════════════╗");
    output::status("║          Bring-Your-Own-Compute Deployment Setup (AWS)           ║");
    output::status("╚══════════════════════════════════════════════════════════════════╝\n");

    // Check for Docker
    let docker_check = Command::new("docker").arg("--version").output();
    if docker_check.is_err() || !docker_check.unwrap().status.success() {
        return Err(InitByocInteractiveError::DockerNotFound {
            location: std::panic::Location::caller(),
        });
    }

    output::status(format!("App name: {}", app_name));

    // Check AWS credentials
    let aws_profile = std::env::var("AWS_PROFILE").unwrap_or_else(|_| "default".to_string());
    let (aws_key, aws_secret, detected_region, aws_session_token) = detect_aws_credentials()
        .ok_or_else(|| InitByocInteractiveError::AwsCredentialsNotFound {
            message: aws_credentials_error(&aws_profile, "caution init --byoc"),
            location: std::panic::Location::caller(),
        })?;

    let aws_region = region
        .or(detected_region)
        .unwrap_or_else(|| "us-west-2".to_string());

    if std::env::var("AWS_ACCESS_KEY_ID").is_ok() {
        output::status("AWS credentials detected (from environment)");
    } else if aws_profile == "default" {
        output::status("AWS credentials detected (from ~/.aws/credentials)");
    } else {
        output::status(format!(
            "AWS credentials detected (profile: {})",
            aws_profile
        ));
    }
    output::status(format!("Region: {}", aws_region));
    output::status(deployment_target_summary(
        "BYOC",
        "current-credentials",
        &aws_region,
    ));

    // Display what will be created
    output::status("\nThis will create the following AWS resources:");
    if let Some(ref vpc) = vpc_id {
        output::status(format!(
            "  • Using existing VPC {vpc} (no new VPC will be created)"
        ));
    } else {
        output::status("  • VPC with 3 subnets across availability zones");
    }
    output::status("  • S3 bucket for enclave images");
    output::status("  • EC2 Auto Scaling Group and Launch Template");
    output::status("  • IAM user with scoped permissions");
    output::status("  • IAM role and instance profile for EC2");
    output::status("\nAll resources will be tagged for easy identification and cleanup.\n");

    if !yes {
        let confirmed = prompt::confirm("Do you want to proceed? [y/N]: ")
            .with_context(Ctx::confirm_prompt())?;
        if !confirmed {
            output::status("Aborted.");
            return Ok(());
        }
    }

    let auth_config = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::ensure_authenticated())?;

    // Pull the provisioner image (unless --local is set)
    if local {
        output::status("\nUsing local provisioner image (--local)...");
    } else {
        output::status("\nPulling provisioner image...");
        let pull_output = Command::new("docker")
            .args(["pull", BYOC_PROVISIONER_IMAGE])
            .output()
            .with_context(Ctx::pull_provisioner_image())?;

        if !pull_output.status.success() {
            let stderr = String::from_utf8_lossy(&pull_output.stderr);
            return Err(InitByocInteractiveError::ProvisionerImagePullFailed {
                stderr: stderr.to_string(),
                location: std::panic::Location::caller(),
            });
        }
    }

    // Run the provisioner
    output::status("Provisioning AWS resources (this may take a few minutes)...");
    output::status("---");

    let output = provisioner_command(
        &AwsCredentials {
            access_key: &aws_key,
            secret_key: &aws_secret,
            session_token: aws_session_token.as_deref(),
        },
        &aws_region,
        // Use an existing VPC instead of letting the provisioner create a
        // dedicated one. SUBNET_IDS is only forwarded alongside VPC_ID: the
        // provisioner rejects subnets outside that VPC.
        vpc_selection_env_args(vpc_id.as_deref(), subnet_ids.as_deref()),
        if local {
            BYOC_PROVISIONER_LOCAL_IMAGE
        } else {
            BYOC_PROVISIONER_IMAGE
        },
    )
    .output()
    .with_context(Ctx::run_provisioner_container())?;

    // Always print stderr (contains progress messages)
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.is_empty() {
        eprint!("{}", stderr);
    }

    output::status("---");

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        if !stdout.is_empty() {
            eprintln!("stdout: {}", stdout);
        }
        return Err(InitByocInteractiveError::ProvisioningFailed {
            exit_code: output.status.code(),
            location: std::panic::Location::caller(),
        });
    }

    let stdout = String::from_utf8_lossy(&output.stdout);

    // Parse the JSON output from the provisioner (CLI_MODE outputs to stdout)
    let credentials_json: serde_json::Value = if stdout.trim().is_empty() {
        serde_json::from_str(&stdout).with_context(Ctx::provisioner_output_empty())?
    } else {
        serde_json::from_str(&stdout)
            .with_context(Ctx::parse_provisioner_output(stdout.as_ref()))?
    };
    caution_config::byoc::HandoffMetadata::deserialize(&credentials_json)
        .with_context(Ctx::invalid_handoff_version())?;

    let deployment_id = credentials_json["deployment_id"].as_str().ok_or(
        InitByocInteractiveError::MissingDeploymentId {
            location: std::panic::Location::caller(),
        },
    )?;
    let aws_account_id = credentials_json["aws_account_id"]
        .as_str()
        .unwrap_or("unknown");

    let create_cmd = resolve_local_build_command_from_dir(Path::new("."), true)
        .with_context(Ctx::resolve_build_command())?;

    // Create app on Caution
    output::status("\nCreating app on Caution...");
    let loader = Spinner::new("Creating app", SpinnerStyle::Processing);

    // Create the app first
    let create_body = serde_json::json!({
        "name": app_name,
        "cmd": create_cmd
    });

    let create_response = client
        .client
        .post(format!("{}/api/resources", client.base_url))
        .header("X-Session-ID", &auth_config.session_id)
        .json(&create_body)
        .send()
        .await
        .with_context(Ctx::create_app_request())?;

    if !create_response.status().is_success() {
        loader.finish();
        let status = create_response.status();
        let error = create_response
            .text()
            .await
            .with_context(Ctx::read_response_body())?;
        return Err(InitByocInteractiveError::CreateAppFailed {
            status,
            error,
            location: std::panic::Location::caller(),
        });
    }

    let app_data: serde_json::Value = create_response
        .json()
        .await
        .with_context(Ctx::parse_create_response())?;

    let resource_id = app_data["id"].as_str().unwrap_or("");
    let git_url = app_data["git_url"].as_str().unwrap_or("");

    loader.finish();
    output::success(format!("App created: {}", app_name));

    // Now register the BYOC credentials
    output::status("Registering bring-your-own-compute configuration...");
    let loader = Spinner::new("Registering credentials", SpinnerStyle::Processing);

    // Add resource_id to credentials
    let mut creds_with_resource = credentials_json.clone();
    creds_with_resource["resource_id"] = serde_json::json!(resource_id);

    let register_response = client
        .client
        .post(format!("{}/api/resources/managed-onprem", client.base_url))
        .header("X-Session-ID", &auth_config.session_id)
        .header("Content-Type", "application/json")
        .body(
            serde_json::to_string(&creds_with_resource)
                .with_context(Ctx::serialize_credentials())?,
        )
        .send()
        .await
        .with_context(Ctx::register_credentials_request())?;

    if !register_response.status().is_success() {
        loader.finish();
        let status = register_response.status();
        let error = register_response
            .text()
            .await
            .with_context(Ctx::read_response_body())?;
        return Err(InitByocInteractiveError::RegisterCredentialsFailed {
            status,
            error,
            location: std::panic::Location::caller(),
        });
    }

    let registered_app_data = match register_response.json::<serde_json::Value>().await {
        Ok(data) => data,
        Err(_) => {
            output::verbose(
                client.verbose,
                "Could not parse the BYOC registration response; using initial DNS details",
            );
            app_data.clone()
        }
    };
    loader.finish();

    // Save local state
    let caution_dir = dirs::home_dir()
        .ok_or(InitByocInteractiveError::HomeDirectoryNotFound {
            location: std::panic::Location::caller(),
        })?
        .join(".caution")
        .join(&app_name);

    fs::create_dir_all(&caution_dir).with_context(Ctx::create_state_dir())?;

    let byoc_state = serde_json::json!({
        "deployment_id": deployment_id,
        "resource_id": resource_id,
        "app_name": app_name,
        "aws_region": aws_region,
        "created_at": chrono::Utc::now().to_rfc3339(),
    });

    let byoc_state_json =
        serde_json::to_string_pretty(&byoc_state).with_context(Ctx::serialize_byoc_state())?;
    fs::write(byoc_state_path(&caution_dir), byoc_state_json)
        .with_context(Ctx::write_byoc_state())?;

    // Also save deployment.json and caution.hcl in current directory
    client
        .save_deployment(resource_id)
        .with_context(Ctx::save_deployment())?;
    let config_created = client
        .create_config_file_if_needed(true)
        .with_context(Ctx::create_config_file())?;

    // Set up git remote
    if !git_url.is_empty() {
        client
            .set_git_remote(git_url)
            .with_context(Ctx::set_git_remote())?;
    }

    output::status("\n╔══════════════════════════════════════════════════════════════════╗");
    output::success("║                    Setup Complete!                               ║");
    output::status("╚══════════════════════════════════════════════════════════════════╝");
    output::status(format!("\nApp: {}", app_name));
    output::status(format!("Resource ID: {}", resource_id));
    output::status(format!("Deployment ID: {}", deployment_id));
    output::status(format!("Git URL: {}", git_url));
    output::status(deployment_target_summary(
        "BYOC",
        aws_account_id,
        &aws_region,
    ));
    print_managed_dns_details(
        "",
        registered_app_data["managed_hostname"].as_str(),
        registered_app_data["dns_status"].as_str(),
        registered_app_data["dns_error"].as_str(),
        None,
    );
    output::status(format!("\nState saved to: {}", caution_dir.display()));
    output::status("\nNext steps:");
    output::status("  Create your Procfile with 'run:' and optional 'containerfile:'");
    output::status(
        "     If containerfile is absent, Caution auto-detects a repo-root Containerfile before Dockerfile",
    );
    crate::print_push_next_steps(config_created);
    output::status("\nTo destroy app-owned compute while retaining provisioner infrastructure:");
    output::status(format!("  caution destroy {}", resource_id));

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{init_byoc, linked_encrypted_byoc_config};
    use crate::ApiClient;
    use std::path::PathBuf;
    use tempfile::tempdir;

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
        }
    }

    #[test]
    fn linked_encrypted_byoc_config_requires_decrypted_update() {
        assert!(linked_encrypted_byoc_config(true, Some("existing-app")));
        assert!(!linked_encrypted_byoc_config(false, Some("existing-app")));
        assert!(!linked_encrypted_byoc_config(true, None));
    }

    #[tokio::test]
    async fn init_byoc_requires_login_before_reading_credentials_file() {
        let work_dir = tempdir().unwrap();
        let missing_credentials = work_dir.path().join("missing-byoc-credentials.json");
        let client = ApiClient {
            config_path: work_dir.path().join("missing-session.json"),
            ..test_api_client()
        };

        let err = init_byoc(&client, &missing_credentials).await.unwrap_err();

        // Auth is checked before any credential material is read, so the error
        // must be the authentication failure rather than a config read error.
        assert!(
            matches!(err, super::InitByocError::RequireAuthenticatedConfig { .. }),
            "BYOC init should check authentication before reading credential material: {err:?}"
        );
    }

    #[tokio::test]
    async fn unsupported_handoff_does_not_register_or_change_checkout() {
        let dir = tempdir().unwrap();
        let config = dir.path().join("credentials.json");
        let contents = r#"{"schema_version":2,"aws_secret_access_key":"private-canary"}"#;
        std::fs::write(&config, contents).unwrap();
        let client = ApiClient {
            access_token: Some("test-token".into()),
            workdir: Some(dir.path().to_path_buf()),
            deployment_path: Some(dir.path().join("deployment.json")),
            ..test_api_client()
        };
        let error = init_byoc(&client, &config).await.unwrap_err();
        assert!(matches!(
            error,
            super::InitByocError::InvalidHandoffVersion { .. }
        ));
        assert!(!format!("{error:?}").contains("private-canary"));
        assert_eq!(std::fs::read_to_string(&config).unwrap(), contents);
        assert!(!dir.path().join("caution.hcl").exists());
        assert!(!dir.path().join("deployment.json").exists());
    }

    fn vpc_provisioner_env(vpc_id: Option<&str>, subnet_ids: Option<Vec<&str>>) -> Vec<String> {
        // Runs the real env-forwarding helper used by init_byoc_interactive
        // so the flag → provisioner contract is pinned without docker/AWS.
        let subnets: Option<Vec<String>> =
            subnet_ids.map(|ids| ids.into_iter().map(str::to_string).collect());
        super::vpc_selection_env_args(vpc_id, subnets.as_deref())
    }

    #[test]
    fn provisioner_keeps_aws_credentials_out_of_process_arguments() {
        let command = super::provisioner_command(
            &super::AwsCredentials {
                access_key: "canary-access",
                secret_key: "canary-secret",
                session_token: Some("canary-token"),
            },
            "us-east-2",
            vec!["-e".to_string(), "VPC_ID=vpc-0abc".to_string()],
            "provisioner:test",
        );
        let args: Vec<String> = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.iter().all(|arg| !arg.contains("canary")),
            "credentials leaked into argv: {args:?}"
        );
        for name in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
        ] {
            assert!(args.iter().any(|arg| arg == name), "{name} not forwarded");
        }
        assert_eq!(args.last().map(String::as_str), Some("provisioner:test"));

        let envs: std::collections::HashMap<String, String> = command
            .get_envs()
            .filter_map(|(key, value)| {
                Some((
                    key.to_string_lossy().into_owned(),
                    value?.to_string_lossy().into_owned(),
                ))
            })
            .collect();
        assert_eq!(envs["AWS_ACCESS_KEY_ID"], "canary-access");
        assert_eq!(envs["AWS_SECRET_ACCESS_KEY"], "canary-secret");
        assert_eq!(envs["AWS_SESSION_TOKEN"], "canary-token");
    }

    #[test]
    fn vpc_selection_passes_vpc_and_subnets_to_provisioner() {
        assert!(vpc_provisioner_env(None, None).is_empty());

        assert_eq!(
            vpc_provisioner_env(Some("vpc-0abc"), None),
            vec!["-e".to_string(), "VPC_ID=vpc-0abc".to_string()]
        );

        assert_eq!(
            vpc_provisioner_env(Some("vpc-0abc"), Some(vec!["subnet-1", "subnet-2"])),
            vec![
                "-e".to_string(),
                "VPC_ID=vpc-0abc".to_string(),
                "-e".to_string(),
                "SUBNET_IDS=subnet-1,subnet-2".to_string()
            ]
        );
    }
}
