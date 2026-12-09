// SPDX-FileCopyrightText: 2025 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

// The `CtxError` derive generates a `{Error}Ctx` mirror type per error enum;
// the generated struct initializations trip `redundant_field_names`, and the
// lint cannot be placed on the generated items themselves.
#![allow(
    clippy::redundant_field_names,
    reason = "generated {Error}Ctx mirrors trip redundant_field_names"
)]

use std::path::{Path, PathBuf};
use std::process::Command;

use dterror::{BoxError, CtxError, Location, ResultExt};
use serde::Deserialize;

use crate::output;
use crate::output::{Spinner, SpinnerStyle};
use crate::prompt;
use crate::resolve_local_build_command_from_dir;
use crate::{ApiClient, App, CheckoutLink, CreateAppResponse, GetProtectedJsonError};

#[path = "private_candidate.rs"]
mod private_candidate;

/// Extract a UUID-formatted resource ID from a Caution git remote URL.
///
/// The API constructs git URLs as `git@hostname:<uuid>.git` (standard SSH) or
/// `ssh://git@hostname:port/<uuid>.git` (SSH with explicit port). This function
/// parses the last path segment and validates it as a UUID so that callers can
/// attempt to re-link an app when only the git remote is set (no local
/// `.caution/deployment.json`).
pub(super) fn extract_resource_id_from_git_url(url: &str) -> Option<String> {
    if url.starts_with("ssh://") {
        let parsed = url::Url::parse(url).ok()?;
        if parsed.scheme() != "ssh" || parsed.username() != "git" || parsed.password().is_some() {
            return None;
        }
        let mut segments = parsed.path_segments()?;
        let candidate = segments.next()?.strip_suffix(".git")?;
        if segments.next().is_some() {
            return None;
        }
        return uuid::Uuid::parse_str(candidate)
            .ok()
            .map(|id| id.to_string());
    }

    let after_at = url.strip_prefix("git@")?;
    let (host, path) = after_at.split_once(':')?;
    if host.is_empty() || path.contains('/') {
        return None;
    }
    let candidate = path.strip_suffix(".git")?;
    uuid::Uuid::parse_str(candidate)
        .ok()
        .map(|id| id.to_string())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum RelinkCandidateError {
    #[error(
        "Caution git remote is set to '{remote_url}' but does not contain a valid Caution app ID. Preserve and inspect the remote; refusing to create a successor. [{location}]"
    )]
    RemoteWithoutAppId {
        remote_url: String,

        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },

    #[error(
        ".caution/deployment.json exists but does not contain a valid resource_id. Preserve and inspect it; refusing to create a successor. [{location}]"
    )]
    DeploymentFileWithoutResourceId {
        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },
}

pub(crate) fn relink_candidate(
    checkout_link: &CheckoutLink,
) -> Result<Option<(String, bool)>, RelinkCandidateError> {
    if let Some(resource_id) = checkout_link.resource_id.as_ref() {
        return Ok(Some((resource_id.clone(), false)));
    }

    if let Some(remote_url) = checkout_link.caution_remote.as_deref() {
        let resource_id = extract_resource_id_from_git_url(remote_url).ok_or_else(|| {
            RelinkCandidateError::RemoteWithoutAppId {
                remote_url: remote_url.to_string(),
                location: std::panic::Location::caller(),
                source: None,
            }
        })?;
        return Ok(Some((resource_id, true)));
    }

    if checkout_link.deployment_file_exists {
        return Err(RelinkCandidateError::DeploymentFileWithoutResourceId {
            location: std::panic::Location::caller(),
            source: None,
        });
    }

    Ok(None)
}

fn print_destroy_redeploy_guidance(app: &App) {
    output::status(
        "The app ID, Git repository, and managed hostname were retained. Any linked BYOC credential was also retained.",
    );
    output::status("Redeploy with: git push caution HEAD:main");
    if !app.git_url.is_empty() {
        output::status(["Existing Git URL: ", app.git_url.as_str()].concat());
    }
    output::warning("Do not run `caution apps create` or plain `caution init` for this redeploy.");
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum CreateError {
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

    #[error("{message} [{location}]")]
    LinkedCheckout {
        message: String,

        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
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

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },

    #[error("failed to create app (status {status}): {error} [{location}]")]
    CreateApp {
        status: reqwest::StatusCode,

        error: String,

        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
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

    #[error("failed to create config file [{location}]")]
    CreateConfigFile {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

pub(crate) async fn create(client: &ApiClient, name: Option<String>) -> Result<(), CreateError> {
    use CreateErrorCtx as Ctx;

    let app_name = crate::app_name::resolve(name).with_context(Ctx::invalid_app_name())?;

    output::status("Creating new Caution-managed app...");

    output::verbose(client.verbose, "Checking git repository...");
    client
        .check_git_repo()
        .with_context(Ctx::check_git_repo())?;
    output::success("Git repository found");

    output::verbose(client.verbose, "Reading configuration...");
    let config_file = client.read_config().with_context(Ctx::read_config())?;
    let cmd = resolve_local_build_command_from_dir(Path::new("."), false)
        .with_context(Ctx::resolve_build_command())?;
    output::success("Configuration found");
    output::status(format!("Build command: {}", cmd));

    let checkout_link = crate::inspect_checkout_link(
        client
            .get_deployment_path()
            .with_context(Ctx::get_deployment_path())?,
        Path::new("."),
        Some(&config_file),
    )
    .with_context(Ctx::inspect_checkout_link())?;

    if checkout_link.blocks_managed_creation() {
        return Err(CreateError::LinkedCheckout {
            message: crate::linked_checkout_error(&checkout_link),
            location: std::panic::Location::caller(),
            source: None,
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
            output::warning("\nPlease check:");
            output::warning("  • AWS Organizations is enabled in your main account");
            output::warning("  • Your IAM user has organizations:CreateAccount permission");
            output::warning("  • Run: aws organizations create-organization --feature-set ALL");
            return Err(CreateError::AccountInitializationFailed {
                location: std::panic::Location::caller(),
                source: None,
            });
        }

        return Err(CreateError::CreateApp {
            status,
            error,
            location: std::panic::Location::caller(),
            source: None,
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
    output::status(crate::deployment_target_summary(
        "Caution-managed",
        "platform-managed",
        "pending",
    ));
    crate::print_managed_dns_details(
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

    let config_created = client
        .create_config_file_if_needed(false)
        .with_context(Ctx::create_config_file())?;

    crate::print_push_next_steps(config_created);

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum ListError {
    #[error("failed to ensure authentication [{location}]")]
    EnsureAuthenticated {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to list apps [{location}]")]
    ListApps {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

pub(crate) async fn list(client: &ApiClient, all: bool) -> Result<(), ListError> {
    use ListErrorCtx as Ctx;

    let config = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::ensure_authenticated())?;

    let apps: Vec<App> = client
        .get_protected_json(&config.session_id, "/api/resources", "Failed to list apps")
        .await
        .with_context(Ctx::list_apps())?;

    let rows: Vec<Vec<String>> = apps
        .iter()
        .filter(|app| all || app_is_active(app))
        .map(|app| app_list_row(app).to_vec())
        .collect();

    if rows.is_empty() {
        output::status(if apps.is_empty() {
            "No apps found."
        } else {
            "No active apps. Use --all to include inactive apps."
        });
    } else {
        output::status(render_table(
            &[
                "APP",
                "ID",
                "STATE",
                "LIVE COMMIT",
                "CANDIDATES",
                "HOSTNAME",
            ],
            &rows,
        ));
    }
    Ok(())
}

pub(crate) fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}

pub(crate) fn state_label(state: &str) -> String {
    let words = state.replace('_', " ");
    let mut chars = words.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// Servers before M3 send no `active`: only destroyed apps are inactive there.
pub(crate) fn app_is_active(app: &App) -> bool {
    app.active.unwrap_or(app.state != "terminated")
}

/// Destroy only interrupts traffic when something may be serving: a live
/// deployment, a running app, or a public IP still attached (for example a
/// legacy app mid-redeploy).
pub(crate) fn destroy_causes_downtime(app: &App) -> bool {
    app.live_deployment_id.is_some() || app.state == "running" || app.public_ip.is_some()
}

pub(crate) fn app_list_row(app: &App) -> [String; 6] {
    let deployments = app.lifecycle.as_deref() == Some("deployments");
    [
        app.resource_name
            .clone()
            .unwrap_or_else(|| "unnamed".into()),
        app.id.clone(),
        state_label(app.summary_state.as_deref().unwrap_or(&app.state)),
        app.live_commit_sha
            .as_deref()
            .map(|sha| short_sha(sha).to_string())
            .unwrap_or_else(|| "—".into()),
        match (deployments, app.candidates, app.candidate_limit) {
            (false, _, _) => "Legacy".into(),
            (true, Some(used), Some(limit)) => format!("{used} / {limit}"),
            (true, _, _) => "—".into(),
        },
        app.domain
            .clone()
            .or_else(|| app.public_ip.as_ref().and(app.managed_hostname.clone()))
            .unwrap_or_else(|| "—".into()),
    ]
}

pub(crate) fn render_table(header: &[&str], rows: &[Vec<String>]) -> String {
    let widths: Vec<usize> = (0..header.len())
        .map(|i| {
            rows.iter()
                .map(|row| row[i].chars().count())
                .chain([header[i].chars().count()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let line = |cells: Vec<&str>| {
        cells
            .iter()
            .enumerate()
            .map(|(i, cell)| {
                if i + 1 == cells.len() {
                    cell.to_string()
                } else {
                    format!("{cell:<width$}", width = widths[i])
                }
            })
            .collect::<Vec<_>>()
            .join("  ")
    };
    std::iter::once(line(header.to_vec()))
        .chain(
            rows.iter()
                .map(|row| line(row.iter().map(String::as_str).collect())),
        )
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum GetError {
    #[error("failed to load deployment info [{location}]")]
    LoadDeployment {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to fetch app via SSH HTTPS [{location}]")]
    FetchAppViaSshHttps {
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

    #[error("failed to list deployments [{location}]")]
    ListDeployments {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

pub(crate) async fn get(
    client: &ApiClient,
    id: Option<String>,
    allow_ci_ssh: bool,
) -> Result<(), GetError> {
    use GetErrorCtx as Ctx;

    let app_id = match id {
        Some(id) => id,
        None => {
            client
                .load_deployment()
                .with_context(Ctx::load_deployment())?
                .resource_id
        }
    };
    let app = if allow_ci_ssh {
        match client
            .fetch_app_via_ssh_https(&app_id)
            .await
            .with_context(Ctx::fetch_app_via_ssh_https())?
        {
            Some(app) => app,
            None => client
                .fetch_app(&app_id)
                .await
                .with_context(Ctx::fetch_app())?,
        }
    } else {
        client
            .fetch_app(&app_id)
            .await
            .with_context(Ctx::fetch_app())?
    };
    if app.lifecycle.as_deref() == Some("deployments") {
        let deployments = list_deployments(client, &app.id, true, allow_ci_ssh)
            .await
            .with_context(Ctx::list_deployments())?;
        // A failed history fetch never fails the command.
        let history = if allow_ci_ssh {
            RecentHistory::Skipped
        } else {
            match get_json::<HistoryPage>(
                client,
                &format!("/api/resources/{}/history?limit=5", app.id),
                false,
            )
            .await
            {
                Ok(page) => RecentHistory::Entries(page.entries),
                Err(_) => RecentHistory::Unavailable,
            }
        };
        print_deployments(&app, &deployments, &history);
        return Ok(());
    }
    output::status("Lifecycle: Legacy · single deployment");
    let name = app.resource_name.as_deref().unwrap_or("unnamed");

    output::data_header("App Details:");
    output::status(format!("  ID: {}", app.id));
    output::status(format!("  Name: {}", name));
    output::status(format!("  State: {}", app.state));

    if let Some(domain) = &app.domain {
        output::status(format!("  Domain: {}", domain));
    }

    if let Some(config) = &app.configuration
        && let Some(enclave_config) = config.get("enclave_config")
    {
        if let Some(memory) = enclave_config.get("memory_mb").and_then(|v| v.as_u64()) {
            output::status(format!("  Memory: {} MB", memory));
        }
        if let Some(cpus) = enclave_config.get("cpus").and_then(|v| v.as_u64()) {
            output::status(format!("  CPUs: {}", cpus));
        }
        if let Some(debug) = enclave_config.get("debug").and_then(|v| v.as_bool())
            && debug
        {
            output::status("  Debug Mode: enabled");
        }
        if let Some(ports) = enclave_config.get("ports").and_then(|v| v.as_array())
            && !ports.is_empty()
        {
            let ports_str: Vec<String> = ports
                .iter()
                .filter_map(|p| p.as_u64().map(|n| n.to_string()))
                .collect();
            output::status(format!("  Ports: {}", ports_str.join(", ")));
        }
        if let Some(http_port) = enclave_config.get("http_port").and_then(|v| v.as_u64())
            && http_port > 0
        {
            output::status(format!("  HTTP Port: {}", http_port));
        }
    }

    if let Some(ip) = &app.public_ip {
        output::status(format!("  Public IP: {}", ip));
        output::status(format!(
            "  URL: http://{}",
            app.domain.as_deref().unwrap_or(ip)
        ));
        output::status(format!("  Attestation: http://{}/attestation", ip));
    }

    crate::print_managed_dns_details(
        "  ",
        app.managed_hostname.as_deref(),
        app.dns_status.as_deref(),
        app.dns_error.as_deref(),
        app.domain.as_deref(),
    );

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum DestroyError {
    #[error("failed to load deployment info [{location}]")]
    LoadDeployment {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to fetch app via SSH HTTPS [{location}]")]
    FetchAppViaSshHttps {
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

    #[error("failed to confirm destruction [{location}]")]
    Confirm {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to destroy app via SSH HTTPS [{location}]")]
    DestroyViaSshHttps {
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

    #[error("failed to get app status [{location}]")]
    GetAppStatus {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to send delete request [{location}]")]
    SendDeleteRequest {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to destroy app (status {status}): {error} [{location}]")]
    DestroyApp {
        status: reqwest::StatusCode,

        error: String,

        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },
}

pub(crate) async fn destroy(
    client: &ApiClient,
    id: Option<String>,
    force: bool,
    force_delete: bool,
    allow_ci_ssh: bool,
) -> Result<(), DestroyError> {
    use DestroyErrorCtx as Ctx;

    let app_id = match id {
        Some(id) => id,
        None => {
            client
                .load_deployment()
                .with_context(Ctx::load_deployment())?
                .resource_id
        }
    };
    let app = if allow_ci_ssh {
        match client
            .fetch_app_via_ssh_https(&app_id)
            .await
            .with_context(Ctx::fetch_app_via_ssh_https())?
        {
            Some(app) => app,
            None => client
                .fetch_app(&app_id)
                .await
                .with_context(Ctx::fetch_app())?,
        }
    } else {
        client
            .fetch_app(&app_id)
            .await
            .with_context(Ctx::fetch_app())?
    };

    let name = app.resource_name.as_deref().unwrap_or("unnamed");

    if app
        .configuration
        .as_ref()
        .and_then(|configuration| configuration.get("managed_onprem"))
        .is_some_and(serde_json::Value::is_object)
    {
        output::warning(
            "BYOC environment resources, credentials, and recovery files are retained. Networking and artifact storage may still incur AWS charges; environment cleanup is separate.",
        );
    }

    if !force {
        output::status("About to destroy app:");
        output::status(format!("  ID: {}", app.id));
        output::status(format!("  Name: {}", name));
        output::status(format!("  State: {}", app.state));
        if let Some(ip) = &app.public_ip {
            output::status(format!("  Public IP: {}", ip));
        }
        if destroy_causes_downtime(&app) {
            output::warning(
                "  WARNING: Destroy causes downtime and temporarily withdraws managed DNS.",
            );
        }
        output::status(
            "  The app ID, Git repository, and managed hostname will be retained. Any linked BYOC credential will also be retained.",
        );
        if force_delete {
            output::status("");
            output::warning(
                "  WARNING: --force-delete may bypass cloud cleanup failure only after managed DNS is withdrawn and drained.",
            );
        }
        output::status("");
        let confirmed = prompt::confirm("Are you sure you want to destroy this app? [y/N] ")
            .with_context(Ctx::confirm())?;
        if !confirmed {
            output::status("Aborted.");
            return Ok(());
        }
    }

    let loader = Spinner::new(
        &format!("Destroying app {} ({})", name, app.id),
        SpinnerStyle::Processing,
    );

    if allow_ci_ssh
        && client
            .destroy_app_via_ssh_https(&app.id, force_delete)
            .await
            .with_context(Ctx::destroy_via_ssh_https())?
    {
        loader.finish();
        output::success(format!("App {} ({}) destroyed", name, app.id));
        print_destroy_redeploy_guidance(&app);
        Ok(())
    } else {
        let config = client
            .ensure_authenticated()
            .await
            .with_context(Ctx::ensure_authenticated())?;

        // We can't use get_protected_json here since DELETE returns no body.
        // Instead, we check if username_required error appears during the call.
        let path = if force_delete {
            format!("{}/api/resources/{}?force=true", client.base_url, app.id)
        } else {
            format!("{}/api/resources/{}", client.base_url, app.id)
        };

        // First check: try a protected GET to ensure username is claimed
        // This will prompt for username if needed, then proceed with DELETE
        let _: serde_json::Value = client
            .get_protected_json(
                &config.session_id,
                &format!("/api/resources/{}", app.id),
                "Failed to get app status",
            )
            .await
            .with_context(Ctx::get_app_status())?;

        // If we got here, username claim is handled. Now perform the DELETE.
        let response = client
            .client
            .delete(&path)
            .header("X-Session-ID", config.session_id)
            .send()
            .await
            .with_context(Ctx::send_delete_request())?;

        if response.status().is_success() {
            loader.finish();
            output::success(format!("App {} ({}) destroyed", name, app.id));
            print_destroy_redeploy_guidance(&app);
            Ok(())
        } else {
            let status = response.status();
            let error = client.api_error_message(response).await;
            loader.finish();
            Err(DestroyError::DestroyApp {
                status,
                error,
                location: std::panic::Location::caller(),
                source: None,
            })
        }
    }
}

/// A deployment of a deployments-lifecycle app, as the API returns it.
#[derive(Debug, Deserialize)]
pub(crate) struct DeploymentView {
    pub(crate) id: String,
    pub(crate) app_id: String,
    pub(crate) role: String,
    pub(crate) status: String,
    /// Servers before M3 send none: [`is_retained`] falls back to the status.
    #[serde(default)]
    retained: Option<bool>,
    failure_kind: Option<String>,
    pushed_ref: Option<String>,
    pub(crate) commit_sha: Option<String>,
    commit_subject: Option<String>,
    #[serde(default)]
    instance_id: Option<String>,
    instance_type: Option<String>,
    pub(crate) public_ip: Option<String>,
    #[serde(default)]
    pub(crate) private_ip: Option<String>,
    /// Candidate origin, or the stable private listener for a live deployment.
    #[serde(default)]
    pub(crate) endpoint: Option<String>,
    #[serde(default)]
    pub(crate) requires_client_verification: bool,
    created_at: String,
    error: Option<String>,
    /// The bundle hash `send-shard -d` checks the release bundle against.
    #[serde(default)]
    pub(crate) bundle_hash: Option<String>,
    #[serde(default)]
    pub(crate) tls_after_switch: bool,
    /// `done` or `pending` for a failed or destroyed deployment.
    #[serde(default)]
    cleanup: Option<String>,
    /// Debug build; `None` from older servers and before it is recorded.
    #[serde(default)]
    debug_mode: Option<bool>,
}

impl DeploymentView {
    fn is_private(&self) -> bool {
        self.requires_client_verification || self.private_ip.is_some()
    }

    fn is_debug(&self) -> bool {
        self.debug_mode == Some(true)
    }
}

/// The `error` text of an API error body, or the whole body when it has none.
fn api_error_text(body: &str) -> String {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|body| Some(body.get("error")?.as_str()?.to_string()))
        .unwrap_or_else(|| body.to_string())
}

/// The canonical form of a UUID, so IDs are safe to put in URLs and file paths.
fn canonical_id(id: &str) -> Option<String> {
    uuid::Uuid::parse_str(id).ok().map(|id| id.to_string())
}

/// Failure modes for [`parse_selector`] and [`resolve_prefix`].
/// (Plain `thiserror`: `CtxError` needs a variant with a source, and these have none.)
#[derive(Debug, thiserror::Error)]
pub(crate) enum SelectorError {
    #[error(
        "{selector:?} is not a deployment ID; use the full ID or at least its first 8 characters [{location}]"
    )]
    Invalid {
        selector: String,
        location: Location,
    },

    #[error(
        "deployment selector {selector:?} matches several deployments: {matches:?} [{location}]"
    )]
    Ambiguous {
        selector: String,
        matches: Vec<String>,
        location: Location,
    },

    #[error("no deployment of this app starts with {selector:?} [{location}]")]
    NotFound {
        selector: String,
        location: Location,
    },
}

#[derive(Debug)]
pub(crate) enum Selector {
    Exact(String),
    Prefix(String),
}

/// A full deployment ID, or the first 8+ hex characters of one (as tables print
/// it). Checked before any request, so nothing else reaches a URL.
pub(crate) fn parse_selector(selector: &str) -> Result<Selector, SelectorError> {
    if let Some(id) = canonical_id(selector) {
        return Ok(Selector::Exact(id));
    }
    let prefix = selector.to_ascii_lowercase();
    if (8..36).contains(&prefix.len()) && prefix.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        Ok(Selector::Prefix(prefix))
    } else {
        Err(SelectorError::Invalid {
            selector: selector.into(),
            location: std::panic::Location::caller(),
        })
    }
}

/// Resolves once; every operation then uses the exact ID.
pub(crate) fn resolve_prefix(prefix: &str, ids: &[String]) -> Result<String, SelectorError> {
    let matches: Vec<String> = ids
        .iter()
        .filter(|id| id.starts_with(prefix))
        .cloned()
        .collect();
    match matches.as_slice() {
        [id] => Ok(id.clone()),
        [] => Err(SelectorError::NotFound {
            selector: prefix.into(),
            location: std::panic::Location::caller(),
        }),
        _ => Err(SelectorError::Ambiguous {
            selector: prefix.into(),
            matches,
            location: std::panic::Location::caller(),
        }),
    }
}

/// Failure modes for [`get_json`].
#[derive(Debug, thiserror::Error, CtxError)]
enum GetJsonError {
    #[error("failed to send SSH-signed request for {path} [{location}]")]
    SshRequest {
        #[context(borrow = str)]
        path: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to read the response for {path} [{location}]")]
    ReadBody {
        #[context(borrow = str)]
        path: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to parse the response for {path} [{location}]")]
    Parse {
        #[context(borrow = str)]
        path: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("request for {path} failed (status {status}): {message} [{location}]")]
    Api {
        path: String,

        status: reqwest::StatusCode,

        message: String,

        location: Location,
    },

    #[error("failed to ensure authentication [{location}]")]
    EnsureAuthenticated {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to get {path} [{location}]")]
    Session {
        #[context(borrow = str)]
        path: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

/// GETs `path`: SSH-signed when `allow_ci_ssh` and an SSH signing identity is
/// configured (the gateway allows it on the app-scoped deployment paths),
/// session-authenticated otherwise.
async fn get_json<T: serde::de::DeserializeOwned>(
    client: &ApiClient,
    path: &str,
    allow_ci_ssh: bool,
) -> Result<T, GetJsonError> {
    use GetJsonErrorCtx as Ctx;

    if allow_ci_ssh
        && let Some(response) = client
            .ssh_signed_request(reqwest::Method::GET, path, None)
            .await
            .with_context(Ctx::ssh_request(path))?
    {
        let status = response.status();
        let body = response.text().await.with_context(Ctx::read_body(path))?;
        if !status.is_success() {
            return Err(GetJsonError::Api {
                path: path.to_string(),
                status,
                message: api_error_text(&client.format_api_error(status, &body)),
                location: std::panic::Location::caller(),
            });
        }
        return serde_json::from_str(&body).with_context(Ctx::parse(path));
    }

    let config = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::ensure_authenticated())?;
    match client
        .get_protected_json(&config.session_id, path, "Failed to get deployment data")
        .await
    {
        Ok(value) => Ok(value),
        Err(GetProtectedJsonError::ApiFailure {
            status,
            api_response,
            ..
        }) => Err(GetJsonError::Api {
            path: path.to_string(),
            status,
            message: api_error_text(&api_response),
            location: std::panic::Location::caller(),
        }),
        Err(error) => Err(error).with_context(Ctx::session(path)),
    }
}

/// Failure modes for [`fetch_deployment`].
#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum FetchDeploymentError {
    #[error("{id:?} is not a valid ID; expected a UUID [{location}]")]
    InvalidId { id: String, location: Location },

    #[error(
        "Pass the app ID or run from a linked checkout when using --this-is-a-ci-machine. [{location}]"
    )]
    CiNeedsApp { location: Location },

    #[error("Deployment {id} was not found in app {app}. Pass the right app ID. [{location}]")]
    NotInApp {
        id: String,
        app: String,
        location: Location,
    },

    #[error(
        "Deployment {id} belongs to app {actual}, not {app}. Pass the right app ID. [{location}]"
    )]
    AppMismatch {
        id: String,
        app: String,
        actual: String,
        location: Location,
    },

    #[error("The platform answered with deployment {returned:?} for {requested} [{location}]")]
    WrongDeployment {
        requested: String,
        returned: String,
        location: Location,
    },

    #[error(
        "Use the full deployment ID, or pass the app ID / run from a linked checkout to use a short ID. [{location}]"
    )]
    PrefixNeedsApp { location: Location },

    #[error("invalid deployment selector [{location}]")]
    Selector {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to fetch deployment {id} [{location}]")]
    Get {
        #[context(borrow = str)]
        id: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

/// The one deployment `deployment`, whatever the checkout is linked to
/// (`-d` selects any deployment, and with it the app). A session caller asks
/// by deployment ID alone; an explicit `app` must then be the deployment's
/// app. SSH-signed CI requests are authorized by the app in the path, so a CI
/// caller reads the app-scoped path of `app`, else of the linked checkout's
/// app. The answer must be the deployment asked for: its ID names the trust
/// state file, so it is never taken from the platform's answer.
pub(crate) async fn fetch_deployment(
    client: &ApiClient,
    app: Option<String>,
    deployment: &str,
    allow_ci_ssh: bool,
) -> Result<DeploymentView, FetchDeploymentError> {
    use FetchDeploymentErrorCtx as Ctx;

    let invalid = |id: &str| FetchDeploymentError::InvalidId {
        id: id.to_string(),
        location: std::panic::Location::caller(),
    };
    let deployment_id = match parse_selector(deployment).with_context(Ctx::selector())? {
        Selector::Exact(id) => id,
        // Resolved over the app's whole list, so IDs printed in history work.
        Selector::Prefix(prefix) => {
            let app_id = match app.as_deref() {
                Some(app) => canonical_id(app).ok_or_else(|| invalid(app))?,
                None => client
                    .load_deployment()
                    .ok()
                    .and_then(|link| canonical_id(&link.resource_id))
                    .ok_or(FetchDeploymentError::PrefixNeedsApp {
                        location: std::panic::Location::caller(),
                    })?,
            };
            let ids: Vec<String> = list_deployments(client, &app_id, false, allow_ci_ssh)
                .await
                .with_context(Ctx::get(&prefix))?
                .into_iter()
                .map(|deployment| deployment.id)
                .collect();
            resolve_prefix(&prefix, &ids).with_context(Ctx::selector())?
        }
    };
    let mut app_id = app
        .as_deref()
        .map(|app| canonical_id(app).ok_or_else(|| invalid(app)))
        .transpose()?;
    let path = if allow_ci_ssh {
        if app_id.is_none() {
            app_id = client
                .load_deployment()
                .ok()
                .and_then(|link| canonical_id(&link.resource_id));
        }
        let Some(app_id) = &app_id else {
            return Err(FetchDeploymentError::CiNeedsApp {
                location: std::panic::Location::caller(),
            });
        };
        format!("/api/resources/{app_id}/deployments/{deployment_id}")
    } else {
        format!("/api/deployments/{deployment_id}")
    };

    let mut view: DeploymentView = match get_json(client, &path, allow_ci_ssh).await {
        Err(GetJsonError::Api {
            status: reqwest::StatusCode::NOT_FOUND,
            ..
        }) if allow_ci_ssh => {
            return Err(FetchDeploymentError::NotInApp {
                id: deployment_id,
                app: app_id.unwrap_or_default(),
                location: std::panic::Location::caller(),
            });
        }
        found => found.with_context(Ctx::get(&deployment_id))?,
    };

    if canonical_id(&view.id).as_deref() != Some(deployment_id.as_str()) {
        return Err(FetchDeploymentError::WrongDeployment {
            requested: deployment_id,
            returned: view.id,
            location: std::panic::Location::caller(),
        });
    }
    let actual_app = canonical_id(&view.app_id).ok_or_else(|| invalid(&view.app_id))?;
    if let Some(app_id) = app_id
        && app_id != actual_app
    {
        return Err(FetchDeploymentError::AppMismatch {
            id: deployment_id,
            app: app_id,
            actual: actual_app,
            location: std::panic::Location::caller(),
        });
    }
    view.id = deployment_id;
    view.app_id = actual_app;
    Ok(view)
}

/// Failure modes for [`list_deployments`].
#[derive(Debug, thiserror::Error, CtxError)]
enum ListDeploymentsError {
    #[error("failed to list the deployments of app {app_id} [{location}]")]
    Get {
        #[context(borrow = str)]
        app_id: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

/// Failure modes for [`ensure_bare_target`].
#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum BareTargetError {
    #[error(
        "app {app_id} has {running} running deployments; name one with -d <deployment> [{location}]"
    )]
    SeveralDeployments {
        app_id: String,
        running: usize,
        #[location]
        location: Location,
    },

    #[error("failed to list the app's deployments [{location}]")]
    ListDeployments {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

/// Bare `verify` and `secret send-shard` target the app's address. That is
/// unambiguous for Legacy apps and while at most one deployment runs.
pub(crate) fn bare_target_allowed(lifecycle: Option<&str>, running: usize) -> bool {
    lifecycle != Some("deployments") || running <= 1
}

pub(crate) async fn ensure_bare_target(
    client: &ApiClient,
    app: &App,
) -> Result<(), BareTargetError> {
    if app.lifecycle.as_deref() != Some("deployments") {
        return Ok(());
    }
    let running = list_deployments(client, &app.id, false, false)
        .await
        .with_context(BareTargetErrorCtx::list_deployments())?
        .iter()
        .filter(|deployment| deployment.status == "running")
        .count();
    if bare_target_allowed(app.lifecycle.as_deref(), running) {
        Ok(())
    } else {
        Err(BareTargetError::SeveralDeployments {
            app_id: app.id.clone(),
            running,
            location: std::panic::Location::caller(),
        })
    }
}

/// The app's deployments. The route is unfiltered; `retained_only` asks for
/// the retained rows (older servers ignore it and send all).
async fn list_deployments(
    client: &ApiClient,
    app_id: &str,
    retained_only: bool,
    allow_ci_ssh: bool,
) -> Result<Vec<DeploymentView>, ListDeploymentsError> {
    let query = if retained_only { "?retained=1" } else { "" };
    get_json(
        client,
        &format!("/api/resources/{app_id}/deployments{query}"),
        allow_ci_ssh,
    )
    .await
    .with_context(ListDeploymentsErrorCtx::get(app_id))
}

fn short_sha(sha: &str) -> &str {
    sha.get(..7).unwrap_or(sha)
}

/// Servers before M3 send no `retained`: fall back to the status.
fn is_retained(d: &DeploymentView) -> bool {
    d.retained.unwrap_or(matches!(
        d.status.as_str(),
        "reserved" | "building" | "provisioning" | "running" | "destroying"
    ))
}

/// Nothing live: an attempt that can still go live is Pending, not a Candidate.
fn role_label(d: &DeploymentView, has_live: bool) -> String {
    match (d.role.as_str(), has_live, d.status.as_str()) {
        ("live", _, _) => "Live".into(),
        (_, false, "reserved" | "building" | "provisioning" | "running") => "Pending".into(),
        _ => "Candidate".into(),
    }
}

/// Retained deployments, the live one first, then newest first.
pub(crate) fn deployment_rows(deployments: &[DeploymentView]) -> Vec<Vec<String>> {
    let mut retained: Vec<&DeploymentView> =
        deployments.iter().filter(|d| is_retained(d)).collect();
    retained.sort_by(|a, b| {
        (b.role == "live")
            .cmp(&(a.role == "live"))
            .then(b.created_at.cmp(&a.created_at))
    });
    let has_live = deployments.iter().any(|d| d.role == "live");
    retained
        .iter()
        .map(|d| {
            vec![
                short_id(&d.id),
                role_label(d, has_live),
                d.commit_sha
                    .as_deref()
                    .map(short_sha)
                    .unwrap_or("unknown")
                    .to_string(),
                d.pushed_ref.clone().unwrap_or_else(|| "unknown".into()),
                state_label(&deployment_state(d)) + if d.is_debug() { " (debug)" } else { "" },
                d.commit_subject.clone().unwrap_or_default(),
            ]
        })
        .collect()
}

/// Building / Starting / Running, with failure and cleanup states.
fn deployment_state(d: &DeploymentView) -> String {
    match (d.status.as_str(), d.failure_kind.as_deref()) {
        ("reserved" | "building", _) => "building".into(),
        ("provisioning", _) => "starting".into(),
        ("failed", Some("runtime_lost")) => "unavailable".into(),
        ("destroying", _) => "cleanup_pending".into(),
        (status, _) => status.into(),
    }
}

/// One line of the "Recent history" section.
pub(crate) fn history_line(entry: &HistoryEntry) -> String {
    let at = entry.at.get(..16).unwrap_or(&entry.at).replace('T', " ");
    let target = entry
        .target_deployment_id
        .as_deref()
        .map(short_id)
        .unwrap_or_default();
    let what = match (entry.kind.as_str(), entry.operation.as_deref()) {
        ("attempt", _) => format!(
            "attempt {target} · {}",
            entry
                .commit_sha
                .as_deref()
                .map(short_sha)
                .unwrap_or("unknown")
        ),
        (_, Some("switch")) => format!(
            "switch {} → {target}",
            entry
                .previous_deployment_id
                .as_deref()
                .map(short_id)
                .unwrap_or_else(|| "none".into())
        ),
        (_, Some(operation)) => format!("{} {target}", operation.replace('_', " "))
            .trim_end()
            .to_string(),
        _ => "unknown".into(),
    };
    let who = match (&entry.actor, &entry.auth_method) {
        (Some(actor), Some(method)) => format!("{actor} ({method})"),
        (None, None) if entry.kind == "operation" => "reconciliation".into(),
        _ => String::new(),
    };
    // A succeeded operation needs no reason; the others keep the API's message.
    let reason = if entry.outcome == "succeeded" {
        ""
    } else {
        entry.error.as_deref().unwrap_or("")
    };
    [
        at.as_str(),
        what.as_str(),
        entry.outcome.as_str(),
        who.as_str(),
        reason,
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join("  ")
}

/// A history entry, as `GET /resources/{id}/history` returns it.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct HistoryEntry {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    at: String,
    #[serde(default)]
    operation: Option<String>,
    #[serde(default)]
    outcome: String,
    #[serde(default)]
    target_deployment_id: Option<String>,
    #[serde(default)]
    previous_deployment_id: Option<String>,
    #[serde(default)]
    commit_sha: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    auth_method: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HistoryPage {
    #[serde(default)]
    entries: Vec<HistoryEntry>,
}

/// The "Recent history" section of `apps get`.
pub(crate) enum RecentHistory {
    /// `--this-is-a-ci-machine`: `/history` is not on the SSH allowlist.
    Skipped,
    Unavailable,
    Entries(Vec<HistoryEntry>),
}

/// `apps get` of a deployments app: summary, retained deployments, history.
fn print_deployments(app: &App, deployments: &[DeploymentView], history: &RecentHistory) {
    let dash = || "—".to_string();
    let live = match (&app.live_deployment_id, &app.live_commit_sha) {
        (Some(id), Some(sha)) => format!("Live: {} · {}", short_id(id), short_sha(sha)),
        (Some(id), None) => format!("Live: {}", short_id(id)),
        (None, _) => "No live deployment".to_string(),
    };
    let rows = [
        (
            format!(
                "App: {} ({})",
                app.resource_name.as_deref().unwrap_or("unnamed"),
                app.id
            ),
            format!(
                "State: {}",
                state_label(app.summary_state.as_deref().unwrap_or(&app.state))
            ),
        ),
        (
            format!(
                "Hostname: {}",
                app.managed_hostname.clone().unwrap_or_else(dash)
            ),
            format!("Public IP: {}", app.public_ip.clone().unwrap_or_else(dash)),
        ),
        (
            live,
            format!(
                "Candidates: {}",
                match (app.candidates, app.candidate_limit) {
                    (Some(used), Some(limit)) => format!("{used} / {limit}"),
                    _ => dash(),
                }
            ),
        ),
    ];
    let width = rows
        .iter()
        .map(|(left, _)| left.chars().count())
        .max()
        .unwrap_or(0)
        + 4;
    for (left, right) in &rows {
        output::status(format!("{left:<width$}{right}"));
    }

    output::status("");
    let table = deployment_rows(deployments);
    if table.is_empty() {
        output::status("No deployments yet.");
    } else {
        output::status(render_table(
            &[
                "DEPLOYMENT",
                "ROLE",
                "COMMIT",
                "PUSHED REF",
                "STATE",
                "SUBJECT",
            ],
            &table,
        ));
    }

    match history {
        RecentHistory::Skipped => {}
        RecentHistory::Unavailable => {
            output::status("");
            output::status("History unavailable");
        }
        RecentHistory::Entries(entries) => {
            output::status("");
            output::status("Recent history:");
            for entry in entries.iter().take(5) {
                output::status(format!("  {}", history_line(entry)));
            }
        }
    }

    if let Some(first) = table.first() {
        output::status("");
        output::status(format!(
            "Inspect one: caution apps get {} -d {}",
            app.id, first[0]
        ));
    }
    crate::print_managed_dns_details(
        "",
        app.managed_hostname.as_deref(),
        app.dns_status.as_deref(),
        app.dns_error.as_deref(),
        app.domain.as_deref(),
    );
}

/// Failure modes for [`get_deployment`].
#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum GetDeploymentError {
    #[error("failed to fetch the deployment [{location}]")]
    Fetch {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

/// `apps get -d`: one deployment, one field per line.
pub(crate) async fn get_deployment(
    client: &ApiClient,
    app: Option<String>,
    deployment: &str,
    allow_ci_ssh: bool,
) -> Result<(), GetDeploymentError> {
    use GetDeploymentErrorCtx as Ctx;

    let deployment = fetch_deployment(client, app, deployment, allow_ci_ssh)
        .await
        .with_context(Ctx::fetch())?;

    output::data_header("Deployment Details:");
    for line in deployment_detail_lines(&deployment) {
        output::status(line);
    }
    Ok(())
}

/// The lines of `apps get -d` under its header.
fn deployment_detail_lines(deployment: &DeploymentView) -> Vec<String> {
    let mut lines = vec![
        format!("  ID: {}", deployment.id),
        format!("  Role: {}", deployment.role),
    ];
    lines.push(match &deployment.failure_kind {
        Some(kind) => format!("  Status: {} ({})", deployment.status, kind),
        None => format!("  Status: {}", deployment.status),
    });
    // AWS has already released the address of a lost deployment.
    let public_ip = match (&deployment.public_ip, deployment.failure_kind.as_deref()) {
        (None, Some("runtime_lost")) => Some("unavailable".to_string()),
        (ip, _) => ip.clone(),
    };
    for (label, value) in [
        ("Commit", &deployment.commit_sha),
        ("Subject", &deployment.commit_subject),
        ("Pushed ref", &deployment.pushed_ref),
        ("Public IP", &public_ip),
        ("Private IP", &deployment.private_ip),
        ("Endpoint", &deployment.endpoint),
        ("Instance", &deployment.instance_id),
        ("Instance type", &deployment.instance_type),
        ("Cleanup", &deployment.cleanup),
    ] {
        if let Some(value) = value {
            lines.push(format!("  {label}: {value}"));
        }
    }
    if deployment.is_private() {
        lines.push(format!(
            "  Verification: run caution verify -d {} from an authorized verifier in the VPC",
            deployment.id
        ));
    }
    if deployment.is_debug() {
        lines.push("  Debug mode: enabled".to_string());
    }
    lines.push(format!("  Created: {}", deployment.created_at));
    if let Some(error) = &deployment.error {
        lines.push(format!("  Error: {error}"));
    }
    lines
}

/// Failure modes for [`git_head`].
#[derive(Debug, thiserror::Error, CtxError)]
enum GitHeadError {
    #[error("failed to run git [{location}]")]
    Run {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("`git rev-parse HEAD` failed: {stderr} [{location}]")]
    Failed { stderr: String, location: Location },
}

fn git_head() -> Result<String, GitHeadError> {
    let output = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .with_context(GitHeadErrorCtx::run())?;
    if !output.status.success() {
        return Err(GitHeadError::Failed {
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            location: std::panic::Location::caller(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Why a deployment cannot be verified from this checkout. Neither failure
/// has an underlying cause.
#[derive(Debug, thiserror::Error, CtxError)]
enum VerifyTargetError {
    #[error("Deployment {id} has an invalid private candidate endpoint [{location}]")]
    InvalidPrivateEndpoint { id: String, location: Location },
    #[error("Deployment {id} has no reachable endpoint (status: {status}) [{location}]")]
    NoEndpoint {
        id: String,
        status: String,

        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },

    #[error(
        "This checkout is at {head}, but deployment {id} was built from {commit_sha}. Check out that commit and retry. [{location}]"
    )]
    CheckoutMismatch {
        head: String,
        id: String,
        commit_sha: String,

        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },
}

pub(crate) struct DeploymentVerifyTarget {
    pub(crate) attestation_url: String,
    pub(crate) trust_path: PathBuf,
    /// Not the live deployment: the app's domain points at the live one.
    pub(crate) candidate: bool,
    pub(crate) expected_source_commit: Option<String>,
}

/// Where to verify `deployment` and where to keep its trust. `head` is the
/// checkout's commit when the verification rebuilds from it: the rebuild only
/// matches the deployment's measurements at the commit it was built from. The
/// trust file is named by `deployment.id`, which [`fetch_deployment`] makes the
/// ID that was asked for.
#[tracing::instrument(skip_all, err)]
fn verify_target(
    deployment: &DeploymentView,
    head: Option<&str>,
) -> Result<DeploymentVerifyTarget, VerifyTargetError> {
    let no_endpoint = || VerifyTargetError::NoEndpoint {
        id: deployment.id.clone(),
        status: deployment.status.clone(),
        location: std::panic::Location::caller(),
        source: None,
    };
    let attestation_url = if deployment.is_private() {
        let invalid = || VerifyTargetError::InvalidPrivateEndpoint {
            id: deployment.id.clone(),
            location: std::panic::Location::caller(),
        };
        let origin = match deployment.private_ip.as_deref().filter(|ip| !ip.is_empty()) {
            Some(ip) => {
                let ip: std::net::Ipv4Addr = ip.parse().map_err(|_| invalid())?;
                format!("http://{ip}")
            }
            None => {
                let endpoint = deployment
                    .endpoint
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(no_endpoint)?;
                if endpoint.contains("://") {
                    endpoint.to_string()
                } else {
                    format!("http://{endpoint}")
                }
            }
        };
        let mut url = reqwest::Url::parse(&origin).map_err(|_| invalid())?;
        if url.scheme() != "http"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || !matches!(url.path(), "/" | "/attestation")
        {
            return Err(invalid());
        }
        url.set_path("/attestation");
        url.to_string()
    } else {
        let ip = deployment
            .public_ip
            .as_deref()
            .filter(|ip| !ip.is_empty())
            .ok_or_else(no_endpoint)?;
        format!("http://{ip}/attestation")
    };
    if let (Some(head), Some(commit_sha)) = (head, deployment.commit_sha.as_deref())
        && !head.eq_ignore_ascii_case(commit_sha)
    {
        return Err(VerifyTargetError::CheckoutMismatch {
            head: head.to_string(),
            id: deployment.id.clone(),
            commit_sha: commit_sha.to_string(),
            location: std::panic::Location::caller(),
            source: None,
        });
    }
    Ok(DeploymentVerifyTarget {
        attestation_url,
        trust_path: crate::verify::trusted_hashes_path(Some(&deployment.id)),
        candidate: deployment.role != "live",
        expected_source_commit: if deployment.is_private() {
            deployment.commit_sha.clone()
        } else {
            None
        },
    })
}

/// Failure modes for [`prepare_deployment_verify`].
#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum PrepareDeploymentVerifyError {
    #[error("failed to fetch the deployment [{location}]")]
    Fetch {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to read the checkout's commit [{location}]")]
    GitHead {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("deployment cannot be verified [{location}]")]
    Target {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

/// `verify -d`: resolves the deployment's current endpoint (a candidate's IP
/// changes on stop/start, so it is read now) and checks the checkout.
#[tracing::instrument(skip_all, err)]
pub(crate) async fn prepare_deployment_verify(
    client: &ApiClient,
    deployment: &str,
    rebuilds_checkout: bool,
) -> Result<DeploymentVerifyTarget, PrepareDeploymentVerifyError> {
    use PrepareDeploymentVerifyErrorCtx as Ctx;

    let deployment = fetch_deployment(client, None, deployment, false)
        .await
        .with_context(Ctx::fetch())?;
    let head = if rebuilds_checkout {
        Some(git_head().with_context(Ctx::git_head())?)
    } else {
        None
    };
    let target = verify_target(&deployment, head.as_deref()).with_context(Ctx::target())?;
    output::status(format!(
        "Verifying deployment {} ({}) at {}",
        deployment.id,
        deployment.role,
        if deployment.is_private() {
            target.attestation_url.as_str()
        } else {
            deployment.public_ip.as_deref().unwrap_or_default()
        }
    ));
    if deployment.is_private() {
        output::status(
            "Private candidate: run from inside the VPC with a configured verifier security group. Private v1 uses STEVE, not TLS.",
        );
    }
    Ok(target)
}

/// Failure modes for [`switch`].
#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum SwitchError {
    #[error(
        "private candidate verification failed; run from the target commit inside the VPC with a configured verifier security group [{location}]"
    )]
    PrivateVerification {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error("failed to fetch the deployment [{location}]")]
    FetchDeployment {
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

    #[error("failed to confirm the switch [{location}]")]
    Confirm {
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

    #[error("failed to send the signed switch request [{location}]")]
    SignedPost {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to read the switch response [{location}]")]
    ReadBody {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to switch deployment (status {status}): {message} [{location}]")]
    Api {
        status: reqwest::StatusCode,

        message: String,

        location: Location,
    },

    #[error("failed to parse the switch response [{location}]")]
    ParseResponse {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

#[derive(Debug, Deserialize)]
struct SwitchResponse {
    live_deployment_id: String,
    stable_ip: Option<String>,
    #[serde(default)]
    endpoint: Option<String>,
    #[serde(default)]
    tls_after_switch: bool,
}

/// What `apps switch -d` shows before it asks for confirmation.
fn switch_confirmation_lines(app: &App, target: &DeploymentView) -> Vec<String> {
    let mut lines = vec![
        "About to make a deployment live:".to_string(),
        format!(
            "  App: {} ({})",
            app.id,
            app.resource_name.as_deref().unwrap_or("unnamed")
        ),
        format!(
            "  Current live deployment: {}",
            app.live_deployment_id.as_deref().unwrap_or("none")
        ),
        format!("  Target deployment: {}", target.id),
    ];
    if let Some(commit_sha) = &target.commit_sha {
        lines.push(match &target.commit_subject {
            Some(subject) => format!("  Commit: {commit_sha} {subject}"),
            None => format!("  Commit: {commit_sha}"),
        });
    }
    if target.is_debug() {
        lines.push("  Debug mode: enabled on the target".to_string());
    }
    if target.is_private() {
        lines.push("  Private ingress: candidate health and cryptographic attestation must pass from inside the VPC before promotion.".to_string());
    } else {
        lines.push(format!(
            "  Stable IP: {}",
            app.public_ip.as_deref().unwrap_or("none yet")
        ));
    }
    lines.push("  The previous deployment stays running and billable.".to_string());
    lines
}

/// Follow-up guidance after a successful switch, without promising routing readiness.
fn switch_completion_lines(switched: &SwitchResponse, private: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(endpoint) = &switched.endpoint {
        lines.push(format!("Endpoint: {endpoint}"));
    } else if let Some(ip) = &switched.stable_ip {
        lines.push(format!("Stable IP: {ip}"));
    }
    if private {
        lines.push("Private routing may take a few minutes to converge.".to_string());
        lines.push(format!(
            "Run pinned verification before relying on new measurements: caution verify -d {}",
            switched.live_deployment_id
        ));
    }
    if switched.tls_after_switch {
        lines.push(format!(
            "Complete TLS checks once issued: caution verify -d {}",
            switched.live_deployment_id
        ));
    }
    lines
}

/// `apps switch -d`: promotes the app's IP or private listener target, signed with
/// a passkey. The deployment and the app's live deployment are read afresh on
/// every run: the request names the live deployment it was confirmed against,
/// and the API refuses it if that changed.
#[tracing::instrument(skip_all, err)]
pub(crate) async fn switch(
    client: &ApiClient,
    app: Option<String>,
    deployment: &str,
    force: bool,
) -> Result<(), SwitchError> {
    use SwitchErrorCtx as Ctx;

    let target = fetch_deployment(client, app, deployment, false)
        .await
        .with_context(Ctx::fetch_deployment())?;
    let app = client
        .fetch_app(&target.app_id)
        .await
        .with_context(Ctx::fetch_app())?;

    if !force {
        for line in switch_confirmation_lines(&app, &target) {
            output::status(line);
        }
    }
    // The acknowledgement is signed below, so disclose it even with --force.
    if target.tls_after_switch {
        output::status(
            "  Application TLS verification pending: this deployment gets its certificate only after this switch.",
        );
        output::status(
            "  Existing connections may close and HTTPS can be unavailable while it is issued.",
        );
    }
    if !force {
        output::status("");
        let question = if target.is_private() {
            "Verify the private candidate and promote only after checks pass [y/N] "
        } else {
            "Confirm you verified and tested this deployment [y/N] "
        };
        let confirmed = prompt::confirm(question).with_context(Ctx::confirm())?;
        if !confirmed {
            output::status("Aborted.");
            return Ok(());
        }
    }

    let config = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::ensure_authenticated())?;
    if target.is_private() {
        private_candidate::verify(client, &target)
            .await
            .with_context(Ctx::private_verification())?;
    }

    // Additional acknowledgements are opt-in; public switch bodies stay unchanged.
    let mut switch_body = serde_json::json!({
        "expected_live_deployment_id": app.live_deployment_id,
        "acknowledged_verification": true,
    });
    if target.tls_after_switch {
        switch_body["acknowledged_tls_pending"] = true.into();
    }
    if target.is_private() {
        switch_body["verified_candidate"] = true.into();
    }
    // The `/api` prefix is part of the request path; the signing challenge
    // strips it.
    let response = client
        .signed_post(
            &config.session_id,
            &format!(
                "/api/resources/{}/deployments/{}/switch",
                target.app_id, target.id
            ),
            &switch_body,
        )
        .await
        .with_context(Ctx::signed_post())?;
    let status = response.status();
    let body = response.text().await.with_context(Ctx::read_body())?;
    if !status.is_success() {
        return Err(SwitchError::Api {
            status,
            message: api_error_text(&client.format_api_error(status, &body)),
            location: std::panic::Location::caller(),
        });
    }
    let switched: SwitchResponse =
        serde_json::from_str(&body).with_context(Ctx::parse_response())?;

    output::success(format!(
        "Deployment {} is now live",
        switched.live_deployment_id
    ));
    for line in switch_completion_lines(&switched, target.is_private()) {
        output::status(line);
    }
    Ok(())
}

/// Failure modes for [`destroy_deployment`].
#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum DestroyDeploymentError {
    #[error("failed to fetch the deployment [{location}]")]
    FetchDeployment {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to list deployments [{location}]")]
    ListDeployments {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "The live deployment cannot be destroyed; switch to another deployment first. [{location}]"
    )]
    Live {
        #[location]
        location: Location,
    },

    #[error("failed to confirm destruction [{location}]")]
    Confirm {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to send SSH-signed delete request [{location}]")]
    SshRequest {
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

    #[error("failed to send delete request [{location}]")]
    SendDeleteRequest {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to destroy deployment (status {status}): {message} [{location}]")]
    Api {
        status: reqwest::StatusCode,

        message: String,

        location: Location,
    },
}

/// The API refuses the live deployment whatever the flags; say so before prompting.
fn refuse_live(target: &DeploymentView) -> Result<(), DestroyDeploymentError> {
    if target.role == "live" {
        return Err(DestroyDeploymentError::Live {
            location: std::panic::Location::caller(),
        });
    }
    Ok(())
}

/// `apps destroy -d`: destroys one non-live deployment; the API refuses the
/// live one whatever the flags.
pub(crate) async fn destroy_deployment(
    client: &ApiClient,
    app: Option<String>,
    deployment: &str,
    force: bool,
    allow_ci_ssh: bool,
) -> Result<(), DestroyDeploymentError> {
    use DestroyDeploymentErrorCtx as Ctx;

    let target = fetch_deployment(client, app, deployment, allow_ci_ssh)
        .await
        .with_context(Ctx::fetch_deployment())?;
    refuse_live(&target)?;

    if !force {
        let deployments = list_deployments(client, &target.app_id, false, allow_ci_ssh)
            .await
            .with_context(Ctx::list_deployments())?;
        output::status("About to destroy deployment:");
        output::status(format!("  ID: {}", target.id));
        output::status(format!("  App: {}", target.app_id));
        output::status(format!("  Status: {}", target.status));
        if let Some(commit_sha) = &target.commit_sha {
            output::status(format!("  Commit: {commit_sha}"));
        }
        match deployments
            .iter()
            .find(|candidate| candidate.role == "live")
        {
            Some(live) => {
                output::status(format!("  The live deployment {} keeps serving.", live.id))
            }
            None => output::status("  No deployment is live."),
        }
        output::status("");
        let confirmed = prompt::confirm("Are you sure you want to destroy this deployment? [y/N] ")
            .with_context(Ctx::confirm())?;
        if !confirmed {
            output::status("Aborted.");
            return Ok(());
        }
    }

    let loader = Spinner::new(
        &format!("Destroying deployment {}", target.id),
        SpinnerStyle::Processing,
    );
    let path = format!("/api/resources/{}/deployments/{}", target.app_id, target.id);
    let signed = if allow_ci_ssh {
        client
            .ssh_signed_request(reqwest::Method::DELETE, &path, None)
            .await
            .with_context(Ctx::ssh_request())?
    } else {
        None
    };
    let response = match signed {
        Some(response) => response,
        None => {
            let config = client
                .ensure_authenticated()
                .await
                .with_context(Ctx::ensure_authenticated())?;
            client
                .client
                .delete(format!("{}{}", client.base_url, path))
                .header("X-Session-ID", config.session_id)
                .send()
                .await
                .with_context(Ctx::send_delete_request())?
        }
    };
    let status = response.status();
    if status.is_success() {
        loader.finish();
        output::success(format!("Deployment {} destroyed", target.id));
        return Ok(());
    }
    let message = api_error_text(&client.api_error_message(response).await);
    loader.finish();
    Err(DestroyDeploymentError::Api {
        status,
        message,
        location: std::panic::Location::caller(),
    })
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum RenameError {
    #[error("failed to fetch app [{location}]")]
    FetchApp {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to get current app [{location}]")]
    GetCurrentApp {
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

    #[error("failed to send rename request [{location}]")]
    SendRenameRequest {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to parse rename response [{location}]")]
    ParseRenameResponse {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to rename app (status {status}): {error} [{location}]")]
    RenameApp {
        status: reqwest::StatusCode,

        error: String,

        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },
}

pub(crate) async fn rename(
    client: &ApiClient,
    id: Option<String>,
    new_name: String,
) -> Result<(), RenameError> {
    use RenameErrorCtx as Ctx;

    let app = match id {
        Some(id) => client.fetch_app(&id).await.with_context(Ctx::fetch_app())?,
        None => client
            .get_current_app()
            .await
            .with_context(Ctx::get_current_app())?,
    };

    let old_name = app.resource_name.as_deref().unwrap_or("unnamed");

    output::status(format!("Renaming app '{}' to '{}'...", old_name, new_name));

    let config = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::ensure_authenticated())?;

    let body = serde_json::json!({
        "name": new_name
    });

    // Note: This is a PATCH mutation. get_protected_json only handles GETs,
    // so we still use the raw client call here since it's not idempotent.
    // The username_required check happens during fetch_app above.
    let response = client
        .client
        .patch(format!("{}/api/resources/{}", client.base_url, app.id))
        .header("X-Session-ID", config.session_id)
        .json(&body)
        .send()
        .await
        .with_context(Ctx::send_rename_request())?;

    if response.status().is_success() {
        let updated_app: App = response
            .json()
            .await
            .with_context(Ctx::parse_rename_response())?;
        let updated_name = updated_app.resource_name.as_deref().unwrap_or("unnamed");
        output::success(format!("App renamed: {} -> {}", old_name, updated_name));

        Ok(())
    } else {
        let status = response.status();
        let error = client.api_error_message(response).await;
        Err(RenameError::RenameApp {
            status,
            error,
            location: std::panic::Location::caller(),
            source: None,
        })
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum TryRelinkError {
    #[error("failed to determine re-link candidate [{location}]")]
    RelinkCandidate {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "unable to verify linked app {resource_id}; refusing to create a successor. Preserve the caution remote and restore authentication or connectivity before retrying. [{location}]"
    )]
    VerifyApp {
        resource_id: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "api returned app {api_app_id} while verifying {expected_app_id}; refusing to change the checkout link [{location}]"
    )]
    IdMismatch {
        api_app_id: String,

        expected_app_id: String,

        #[location]
        location: Location,
    },

    #[error(
        "app {app_id} was verified but the API returned no Git URL; refusing to report a successful re-link [{location}]"
    )]
    MissingGitUrl {
        app_id: String,

        #[location]
        location: Location,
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

/// Attempt to re-link an existing app based on local checkout state.
///
/// A valid resource ID in `.caution/deployment.json` takes precedence;
/// otherwise a UUID is read from the `caution` SSH remote. The selected app
/// is verified through the API before local state or the remote is changed.
///
/// Returns `Ok(true)` when the checkout was successfully re-linked (the
/// caller should short-circuit), `Ok(false)` when no linkage state exists at
/// all (proceed with creation), or returns an error for unverifiable state.
pub(crate) async fn try_relink(
    client: &ApiClient,
    checkout_link: &CheckoutLink,
) -> Result<bool, TryRelinkError> {
    use TryRelinkErrorCtx as Ctx;

    let Some((resource_id, from_remote)) =
        relink_candidate(checkout_link).with_context(Ctx::relink_candidate())?
    else {
        return Ok(false);
    };

    if from_remote {
        output::status(format!(
            "Attempting to re-link app from git remote (ID: {})...",
            resource_id
        ));
    } else {
        output::verbose(
            client.verbose,
            ["Found existing deployment with ID: ", &resource_id].concat(),
        );
    }

    let app = client
        .fetch_app(&resource_id)
        .await
        .with_context(Ctx::verify_app(&resource_id))?;
    if app.id != resource_id {
        return Err(TryRelinkError::IdMismatch {
            api_app_id: app.id.clone(),
            expected_app_id: resource_id.clone(),
            location: std::panic::Location::caller(),
        });
    }
    if app.git_url.is_empty() {
        return Err(TryRelinkError::MissingGitUrl {
            app_id: app.id.clone(),
            location: std::panic::Location::caller(),
        });
    }

    let name = app.resource_name.as_deref().unwrap_or("unnamed");
    output::status(if from_remote {
        "App re-linked successfully!"
    } else {
        "App already exists!"
    });
    output::status(format!("ID: {}", app.id));
    output::status(format!("Name: {}", name));
    output::status(format!("State: {}", app.state));
    output::status(format!("Git URL: {}", app.git_url));

    client
        .save_deployment(&app.id)
        .with_context(Ctx::save_deployment())?;
    output::verbose(client.verbose, "Updating git remote...");
    client
        .set_git_remote(&app.git_url)
        .with_context(Ctx::set_git_remote())?;

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{
        DeploymentView, DestroyDeploymentError, HistoryEntry, Selector, SelectorError,
        SwitchResponse, VerifyTargetError, api_error_text, bare_target_allowed, canonical_id,
        deployment_detail_lines, deployment_rows, destroy_deployment,
        extract_resource_id_from_git_url, fetch_deployment, history_line, parse_selector,
        prepare_deployment_verify, rename, resolve_prefix, role_label, short_sha, switch,
        switch_completion_lines, switch_confirmation_lines, verify_target,
    };
    use super::{app_is_active, app_list_row, destroy_causes_downtime, render_table, state_label};
    use crate::{ApiClient, App};
    use sha2::{Digest, Sha256};
    use std::error::Error;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn app(value: serde_json::Value) -> App {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn private_switch_output_requires_pinned_verification_after_routing_converges() {
        let switched = SwitchResponse {
            live_deployment_id: DEPLOYMENT.to_string(),
            stable_ip: None,
            endpoint: Some("https://service.internal".to_string()),
            tls_after_switch: false,
        };
        assert_eq!(
            switch_completion_lines(&switched, true),
            vec![
                "Endpoint: https://service.internal".to_string(),
                "Private routing may take a few minutes to converge.".to_string(),
                format!(
                    "Run pinned verification before relying on new measurements: caution verify -d {DEPLOYMENT}"
                ),
            ]
        );
    }

    #[test]
    fn public_switch_output_is_unchanged() {
        let mut switched = SwitchResponse {
            live_deployment_id: DEPLOYMENT.to_string(),
            stable_ip: Some("198.51.100.42".to_string()),
            endpoint: None,
            tls_after_switch: false,
        };
        assert_eq!(
            switch_completion_lines(&switched, false),
            ["Stable IP: 198.51.100.42"]
        );
        switched.endpoint = Some("https://service.example.com".to_string());
        assert_eq!(
            switch_completion_lines(&switched, false),
            ["Endpoint: https://service.example.com"]
        );
        switched.tls_after_switch = true;
        assert_eq!(
            switch_completion_lines(&switched, false),
            vec![
                "Endpoint: https://service.example.com".to_string(),
                format!("Complete TLS checks once issued: caution verify -d {DEPLOYMENT}"),
            ]
        );
        switched.endpoint = None;
        switched.stable_ip = None;
        switched.tls_after_switch = false;
        assert!(switch_completion_lines(&switched, false).is_empty());
    }

    #[test]
    fn destroy_warns_about_downtime_only_when_something_is_serving() {
        let never_deployed = app(serde_json::json!({
            "id": "a", "state": "initialized", "provider_resource_id": "",
            "lifecycle": "deployments"}));
        let live = app(serde_json::json!({
            "id": "b", "state": "running", "provider_resource_id": "i-1",
            "lifecycle": "deployments", "live_deployment_id": "e86b14b5"}));
        let legacy_running = app(serde_json::json!({
            "id": "c", "state": "running", "provider_resource_id": "i-2",
            "lifecycle": "legacy"}));
        let legacy_redeploying = app(serde_json::json!({
            "id": "d", "state": "pending", "provider_resource_id": "i-3",
            "lifecycle": "legacy", "public_ip": "198.51.100.7"}));
        assert!(!destroy_causes_downtime(&never_deployed));
        assert!(destroy_causes_downtime(&live));
        assert!(destroy_causes_downtime(&legacy_running));
        assert!(destroy_causes_downtime(&legacy_redeploying));
    }

    #[test]
    fn app_list_rows_follow_the_spec_columns() {
        let live = app(serde_json::json!({
            "id": "a1b2c3d4-0000-4000-8000-000000000001", "resource_name": "key-service", "state": "running",
            "provider_resource_id": "i-1", "public_ip": "198.51.100.42", "domain": "key-service.example.com",
            "lifecycle": "deployments", "summary_state": "running", "active": true,
            "live_commit_sha": "ff43fef0123", "candidates": 1, "candidate_limit": 3}));
        // App IDs stay full: `apps get|switch|destroy <app>` take exact IDs.
        assert_eq!(
            app_list_row(&live),
            [
                "key-service",
                "a1b2c3d4-0000-4000-8000-000000000001",
                "Running",
                "ff43fef",
                "1 / 3",
                "key-service.example.com"
            ]
            .map(String::from)
        );
        let new = app(serde_json::json!({
            "id": "a1b2c3d4-0000-4000-8000-000000000003", "resource_name": "new-service", "state": "initialized",
            "provider_resource_id": "x", "lifecycle": "deployments", "summary_state": "initialized",
            "active": true, "candidates": 0, "candidate_limit": 3}));
        assert_eq!(
            app_list_row(&new),
            [
                "new-service",
                "a1b2c3d4-0000-4000-8000-000000000003",
                "Initialized",
                "—",
                "0 / 3",
                "—"
            ]
            .map(String::from)
        );
        let legacy = app(serde_json::json!({
            "id": "a1b2c3d4-0000-4000-8000-000000000004", "resource_name": "old-service", "state": "running",
            "provider_resource_id": "i-4", "public_ip": "203.0.113.5", "managed_hostname": "a1b2.apps.caution.sh",
            "lifecycle": "legacy", "summary_state": "running", "active": true}));
        assert_eq!(
            app_list_row(&legacy)[3..],
            ["—", "Legacy", "a1b2.apps.caution.sh"].map(String::from)
        );
        // Responses from older servers: activity falls back to the state.
        let old =
            app(serde_json::json!({"id": "x", "state": "terminated", "provider_resource_id": "x"}));
        assert!(!app_is_active(&old));
        assert_eq!(state_label("cleanup_pending"), "Cleanup pending");
    }

    #[test]
    fn tables_align_columns() {
        let table = render_table(
            &["APP", "ID"],
            &[
                vec!["key-service".into(), "a1".into()],
                vec!["k".into(), "a2".into()],
            ],
        );
        assert_eq!(table, "APP          ID\nkey-service  a1\nk            a2");
    }

    #[test]
    fn deployment_selectors_resolve_unique_prefixes_only() {
        let ids = vec![
            "d1e2f3a4-0000-4000-8000-000000000001".to_string(),
            "d1e2f3a5-0000-4000-8000-000000000002".to_string(),
        ];
        // Validated before any request: a full UUID, or 8+ hex characters.
        assert!(
            matches!(parse_selector(&ids[1].to_uppercase()), Ok(Selector::Exact(id)) if id == ids[1])
        );
        assert!(
            matches!(parse_selector("D1E2F3A4"), Ok(Selector::Prefix(prefix)) if prefix == "d1e2f3a4")
        );
        for invalid in ["d1e2f3a", "d2", "../x/y/z", "d1e2f3a4/../..", "d1e2f3a4 x"] {
            assert!(
                matches!(parse_selector(invalid), Err(SelectorError::Invalid { .. })),
                "{invalid}"
            );
        }
        assert_eq!(resolve_prefix("d1e2f3a4", &ids).unwrap(), ids[0]);
        let ambiguous = vec![format!("{}0", &ids[0][..35]), format!("{}1", &ids[0][..35])];
        assert!(matches!(
            resolve_prefix(&ids[0][..8], &ambiguous),
            Err(SelectorError::Ambiguous { .. })
        ));
        assert!(matches!(
            resolve_prefix("ffffffff", &ids),
            Err(SelectorError::NotFound { .. })
        ));
    }

    #[test]
    fn deployment_rows_put_live_first_and_hide_terminal_attempts() {
        let deployment = |id: &str,
                          role: &str,
                          status: &str,
                          retained: bool,
                          created: &str|
         -> DeploymentView {
            serde_json::from_value(serde_json::json!({
                "id": id, "app_id": "a", "role": role, "status": status, "retained": retained,
                "commit_sha": "b6e8c92aa", "commit_subject": "Fix login", "pushed_ref": "main", "created_at": created}))
            .unwrap()
        };
        let rows = deployment_rows(&[
            deployment(
                "c0000000-1",
                "candidate",
                "running",
                true,
                "2026-10-12T10:00:00Z",
            ),
            deployment(
                "f0000000-1",
                "candidate",
                "failed",
                false,
                "2026-10-12T11:00:00Z",
            ),
            deployment(
                "a0000000-1",
                "live",
                "running",
                true,
                "2026-10-11T10:00:00Z",
            ),
        ]);
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0][..5],
            ["a0000000", "Live", "b6e8c92", "main", "Running"].map(String::from)
        );
        assert_eq!(rows[1][1], "Candidate");
    }

    #[test]
    fn nothing_live_labels_an_attempt_that_can_still_go_live_pending() {
        let deployment = |role: &str, status: &str| -> DeploymentView {
            serde_json::from_value(serde_json::json!({
                "id": "c0000000-1", "app_id": "a", "role": role, "status": status,
                "created_at": "2026-10-12T10:00:00Z"}))
            .unwrap()
        };
        for status in ["reserved", "building", "provisioning", "running"] {
            assert_eq!(
                role_label(&deployment("candidate", status), false),
                "Pending"
            );
            assert_eq!(
                role_label(&deployment("candidate", status), true),
                "Candidate"
            );
        }
        // A failed attempt will never go live.
        assert_eq!(
            role_label(&deployment("candidate", "failed"), false),
            "Candidate"
        );
        assert_eq!(role_label(&deployment("live", "running"), true), "Live");

        let rows = deployment_rows(&[deployment("candidate", "building")]);
        assert_eq!(rows[0][1], "Pending");
    }

    #[test]
    fn deployment_details_show_instance_cleanup_and_a_lost_address() {
        let view = |extra: serde_json::Value| -> DeploymentView {
            let mut view = serde_json::json!({
                "id": DEPLOYMENT, "app_id": APP, "role": "live", "status": "failed",
                "created_at": "2026-10-12T00:00:00Z"});
            view.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            serde_json::from_value(view).unwrap()
        };
        let lost = deployment_detail_lines(&view(serde_json::json!({
            "failure_kind": "runtime_lost", "public_ip": null,
            "instance_id": "i-0123", "cleanup": "pending"})));
        assert!(lost.contains(&"  Public IP: unavailable".to_string()));
        assert!(lost.contains(&"  Instance: i-0123".to_string()));
        assert!(lost.contains(&"  Cleanup: pending".to_string()));
        // No address otherwise prints nothing, as before.
        let other = deployment_detail_lines(&view(serde_json::json!({
            "failure_kind": "build_failed", "cleanup": "done"})));
        assert!(!other.iter().any(|line| line.contains("Public IP")));
        assert!(!other.iter().any(|line| line.contains("Instance:")));
        assert!(other.contains(&"  Cleanup: done".to_string()));
    }

    #[test]
    fn debug_deployments_say_so_in_every_view() {
        let view = |debug: serde_json::Value| -> DeploymentView {
            serde_json::from_value(serde_json::json!({
                "id": DEPLOYMENT, "app_id": APP, "role": "candidate", "status": "running",
                "retained": true, "created_at": "2026-10-12T00:00:00Z", "debug_mode": debug}))
            .unwrap()
        };
        // The table marks the state, and only a recorded `true`.
        let rows = deployment_rows(&[view(true.into())]);
        assert_eq!(rows[0][4], "Running (debug)");
        for off in [false.into(), serde_json::Value::Null] {
            assert_eq!(deployment_rows(&[view(off)])[0][4], "Running");
        }
        // Older servers send no field at all.
        let old: DeploymentView = serde_json::from_value(serde_json::json!({
            "id": DEPLOYMENT, "app_id": APP, "role": "live", "status": "running",
            "created_at": "2026-10-12T00:00:00Z"}))
        .unwrap();
        assert!(
            !deployment_detail_lines(&old)
                .iter()
                .any(|l| l.contains("Debug"))
        );
        let lines = deployment_detail_lines(&view(true.into()));
        assert!(lines.contains(&"  Debug mode: enabled".to_string()));
        assert!(
            !deployment_detail_lines(&view(false.into()))
                .iter()
                .any(|l| l.contains("Debug"))
        );
        // The switch confirmation warns about a debug target only.
        let app = app(serde_json::json!({
            "id": APP, "state": "running", "provider_resource_id": "i-1", "live_deployment_id": LIVE}));
        let warned = switch_confirmation_lines(&app, &view(true.into()));
        assert!(warned.contains(&"  Debug mode: enabled on the target".to_string()));
        let plain = switch_confirmation_lines(&app, &view(false.into()));
        assert!(!plain.iter().any(|l| l.contains("Debug")));
        assert!(plain.contains(&format!("  Target deployment: {DEPLOYMENT}")));
    }

    #[test]
    fn history_lines_name_the_operation_outcome_and_actor() {
        let entry: HistoryEntry = serde_json::from_value(serde_json::json!({
            "kind": "operation", "at": "2026-10-12T10:00:00Z", "operation": "switch", "outcome": "succeeded",
            "previous_deployment_id": "a0000000-1", "target_deployment_id": "b0000000-1",
            "actor": "alice", "auth_method": "passkey"}))
        .unwrap();
        assert_eq!(
            history_line(&entry),
            "2026-10-12 10:00  switch a0000000 → b0000000  succeeded  alice (passkey)"
        );
        let attempt: HistoryEntry = serde_json::from_value(serde_json::json!({
            "kind": "attempt", "at": "2026-10-12T09:00:00Z", "outcome": "failed",
            "target_deployment_id": "c0000000-1", "commit_sha": "b6e8c92aa", "error": "tofu apply failed"}))
        .unwrap();
        assert_eq!(
            history_line(&attempt),
            "2026-10-12 09:00  attempt c0000000 · b6e8c92  failed  tofu apply failed"
        );
        // A rejected or failed operation keeps its reason after the actor.
        let rejected: HistoryEntry = serde_json::from_value(serde_json::json!({
            "kind": "operation", "at": "2026-10-12T11:00:00Z", "operation": "switch", "outcome": "rejected",
            "previous_deployment_id": "a0000000-1", "target_deployment_id": "b0000000-1",
            "actor": "alice", "auth_method": "passkey", "error": "The live deployment changed"}))
        .unwrap();
        assert_eq!(
            history_line(&rejected),
            "2026-10-12 11:00  switch a0000000 → b0000000  rejected  alice (passkey)  The live deployment changed"
        );
    }

    #[tokio::test]
    async fn a_short_id_resolves_over_the_unfiltered_list_of_one_app() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|_, path| {
            if path.ends_with("/deployments") {
                (
                    200,
                    format!(
                        "[{},{}]",
                        view_json(LIVE, APP, "live"),
                        view_json(DEPLOYMENT, APP, "candidate")
                    ),
                )
            } else {
                (200, view_body())
            }
        })
        .await;

        let linked = client(&url, dir.path(), Some(APP));
        let found = fetch_deployment(&linked, None, "550E8400", false)
            .await
            .unwrap();
        assert_eq!(found.id, DEPLOYMENT);
        // Not filtered to retained rows: history prints IDs of terminal attempts.
        assert_eq!(
            request_lines(&requests),
            vec![
                format!("GET /api/resources/{APP}/deployments HTTP/1.1"),
                format!("GET /api/deployments/{DEPLOYMENT} HTTP/1.1"),
            ]
        );
        // A miss names the selector.
        let error = fetch_deployment(&linked, None, "ffffffff", false)
            .await
            .err()
            .unwrap();
        let mut chain = error.to_string();
        let mut source = error.source();
        while let Some(cause) = source {
            chain = format!("{chain}: {cause}");
            source = cause.source();
        }
        assert!(
            chain.contains("no deployment of this app starts with \"ffffffff\""),
            "{chain}"
        );

        // Without an app there is nothing to resolve against: no request.
        let unlinked = client(&url, dir.path(), None);
        let before = request_lines(&requests).len();
        let error = fetch_deployment(&unlinked, None, "550e8400", false)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().starts_with(
            "Use the full deployment ID, or pass the app ID / run from a linked checkout to use a short ID."
        ));
        assert_eq!(request_lines(&requests).len(), before);
    }

    const DEPLOYMENT: &str = "550e8400-e29b-41d4-a716-446655440000";
    const APP: &str = "660e8400-e29b-41d4-a716-446655440000";
    const OTHER_APP: &str = "770e8400-e29b-41d4-a716-446655440000";
    const LIVE: &str = "880e8400-e29b-41d4-a716-446655440000";

    fn deployment(public_ip: Option<&str>, commit_sha: Option<&str>) -> DeploymentView {
        serde_json::from_value(serde_json::json!({
            "id": DEPLOYMENT,
            "app_id": APP,
            "role": "candidate",
            "status": "running",
            "commit_sha": commit_sha,
            "public_ip": public_ip,
            "created_at": "2026-10-12T00:00:00Z",
            // Fields the CLI does not read are ignored.
            "instance_id": "i-0123",
            "running_at": null,
        }))
        .unwrap()
    }

    #[test]
    fn api_errors_show_their_error_text() {
        assert_eq!(
            api_error_text(r#"{"error":"The live deployment changed; review and confirm again."}"#),
            "The live deployment changed; review and confirm again."
        );
        assert_eq!(
            api_error_text("HTTP 502 Bad Gateway"),
            "HTTP 502 Bad Gateway"
        );
        assert_eq!(api_error_text(r#"{"detail":"x"}"#), r#"{"detail":"x"}"#);
    }

    #[test]
    fn only_uuids_are_deployment_ids() {
        assert_eq!(canonical_id(DEPLOYMENT).as_deref(), Some(DEPLOYMENT));
        assert_eq!(
            canonical_id(&DEPLOYMENT.to_uppercase()).as_deref(),
            Some(DEPLOYMENT)
        );
        for id in [
            "d2",
            "",
            "../x",
            "550e8400-e29b-41d4-a716-446655440000/switch",
        ] {
            assert_eq!(canonical_id(id), None, "{id:?}");
        }
    }

    #[test]
    fn bare_target_requires_a_deployment_when_several_run() {
        assert!(bare_target_allowed(Some("legacy"), 3));
        assert!(bare_target_allowed(None, 3)); // older API: Legacy behavior
        assert!(bare_target_allowed(Some("deployments"), 0));
        assert!(bare_target_allowed(Some("deployments"), 1));
        assert!(!bare_target_allowed(Some("deployments"), 2));
    }

    #[test]
    fn short_commits_are_seven_characters() {
        assert_eq!(short_sha("ff43fef1234567890"), "ff43fef");
        assert_eq!(short_sha("abc"), "abc");
    }

    #[test]
    fn verification_targets_the_deployments_current_endpoint_and_own_trust() {
        let target = verify_target(&deployment(Some("203.0.113.9"), Some("abc123")), None).unwrap();
        assert_eq!(target.attestation_url, "http://203.0.113.9/attestation");
        assert_eq!(
            target.trust_path.to_str().unwrap(),
            format!(".caution/deployments/{DEPLOYMENT}/trusted_hashes.json")
        );
    }

    #[test]
    fn private_verification_prefers_candidate_ip_and_never_public_ip() {
        let mut deployment = deployment(Some("203.0.113.9"), Some("abc123"));
        deployment.private_ip = Some("10.0.1.7".to_string());
        deployment.endpoint = Some("internal-live.example.com".to_string());
        deployment.requires_client_verification = true;
        let target = verify_target(&deployment, Some("abc123")).unwrap();
        assert_eq!(target.attestation_url, "http://10.0.1.7/attestation");
        assert_eq!(target.expected_source_commit.as_deref(), Some("abc123"));
        assert_eq!(
            target.trust_path,
            crate::verify::trusted_hashes_path(Some(DEPLOYMENT))
        );
        assert!(target.candidate);
        assert!(verify_target(&deployment, Some("other-commit")).is_err());
        deployment.private_ip = None;
        deployment.endpoint = Some("http://candidate.internal:8080".to_string());
        assert_eq!(
            verify_target(&deployment, None).unwrap().attestation_url,
            "http://candidate.internal:8080/attestation"
        );
        deployment.endpoint = None;
        assert!(matches!(
            verify_target(&deployment, None),
            Err(VerifyTargetError::NoEndpoint { .. })
        ));
    }

    #[test]
    fn private_verification_rejects_unsafe_endpoint_forms() {
        let mut deployment = deployment(None, Some("abc123"));
        deployment.requires_client_verification = true;
        for endpoint in [
            "https://candidate.internal",
            "http://user:pass@candidate.internal",
            "http://candidate.internal/other",
            "http://candidate.internal/?target=other",
            "http://candidate.internal/#fragment",
            "file:///tmp/attestation",
        ] {
            deployment.endpoint = Some(endpoint.to_string());
            assert!(
                matches!(
                    verify_target(&deployment, None),
                    Err(VerifyTargetError::InvalidPrivateEndpoint { .. })
                ),
                "{endpoint}"
            );
        }
        deployment.private_ip = Some("10.0.1.7/other".to_string());
        assert!(verify_target(&deployment, None).is_err());
    }

    #[test]
    fn private_deployment_details_explain_the_vpc_verification_requirement() {
        let mut deployment = deployment(None, None);
        deployment.private_ip = Some("10.0.1.7".to_string());
        deployment.requires_client_verification = true;
        let lines = deployment_detail_lines(&deployment).join("\n");
        assert!(lines.contains("Private IP: 10.0.1.7"));
        assert!(lines.contains("verifier in the VPC"));
        assert!(!lines.contains("Public IP:"));
    }

    #[test]
    fn verification_needs_an_endpoint() {
        for ip in [None, Some("")] {
            let error = verify_target(&deployment(ip, Some("abc123")), None)
                .err()
                .unwrap();
            assert!(matches!(error, VerifyTargetError::NoEndpoint { .. }));
            assert!(error.to_string().starts_with(&format!(
                "Deployment {DEPLOYMENT} has no reachable endpoint (status: running)"
            )));
        }
    }

    #[test]
    fn rebuilding_verification_needs_the_deployments_commit_checked_out() {
        let deployment = deployment(Some("203.0.113.9"), Some("abc123"));
        assert!(verify_target(&deployment, Some("abc123")).is_ok());
        assert!(verify_target(&deployment, Some("ABC123")).is_ok());
        let error = verify_target(&deployment, Some("def456")).err().unwrap();
        assert!(error.to_string().starts_with(&format!(
            "This checkout is at def456, but deployment {DEPLOYMENT} was built from abc123. \
             Check out that commit and retry."
        )));
        // No rebuild from the checkout, or no recorded commit: nothing to compare.
        assert!(verify_target(&deployment, None).is_ok());
        assert!(
            verify_target(&self::deployment(Some("203.0.113.9"), None), Some("def456")).is_ok()
        );
    }

    #[test]
    fn extract_resource_id_from_git_url_parses_ssh_format() {
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let url = format!("git@codeberg.org:{}.git", uuid);
        assert_eq!(
            extract_resource_id_from_git_url(&url),
            Some(uuid.to_string())
        );
    }

    #[test]
    fn extract_resource_id_from_git_url_parses_ssh_with_port() {
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let url = format!("ssh://git@codeberg.org:23/{}.git", uuid);
        assert_eq!(
            extract_resource_id_from_git_url(&url),
            Some(uuid.to_string())
        );
    }

    #[test]
    fn extract_resource_id_from_git_url_rejects_unsupported_formats() {
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        assert_eq!(
            extract_resource_id_from_git_url(&format!(
                "https://git.caution.co/public/{}.git",
                uuid
            )),
            None
        );
        assert_eq!(
            extract_resource_id_from_git_url(&format!("ssh://deploy@example.test/{}.git", uuid)),
            None
        );
        assert_eq!(
            extract_resource_id_from_git_url(&format!("ssh://git@example.test/apps/{}.git", uuid)),
            None
        );
    }

    #[test]
    fn extract_resource_id_from_git_url_rejects_non_uuid_paths() {
        assert_eq!(
            extract_resource_id_from_git_url("git@codeberg.org:user/repo.git"),
            None
        );
        assert_eq!(
            extract_resource_id_from_git_url("git@example.test:app.git"),
            None
        );
    }

    #[test]
    fn extract_resource_id_from_git_url_handles_missing_dot_git() {
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        assert_eq!(
            extract_resource_id_from_git_url(&format!("git@codeberg.org:{}", uuid)),
            None
        );
    }

    /// Whether `request` holds the whole head and the body its head announces.
    fn request_complete(request: &[u8]) -> bool {
        let text = String::from_utf8_lossy(request);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            return false;
        };
        let length = head
            .lines()
            .find_map(|line| {
                line.to_lowercase()
                    .strip_prefix("content-length:")
                    .map(|length| length.trim().parse::<usize>().unwrap_or(0))
            })
            .unwrap_or(0);
        body.len() >= length
    }

    /// Records every request to this fixture's authority, including unexpected paths.
    /// Unrelated loopback probes cannot consume responses or affect assertions.
    async fn serve(
        respond: impl Fn(&str, &str) -> (u16, String) + Send + 'static,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let authority = format!(
            "{}.invalid:{}",
            uuid::Uuid::new_v4(),
            listener.local_addr().unwrap().port()
        );
        let url = format!("http://{authority}");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let request = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    let mut request = Vec::new();
                    loop {
                        let mut buffer = [0_u8; 4096];
                        let read = socket.read(&mut buffer).await.ok()?;
                        if read == 0 || request.len() + read > 1024 * 1024 {
                            return None;
                        }
                        request.extend_from_slice(&buffer[..read]);
                        if request_complete(&request) {
                            return Some(request);
                        }
                    }
                })
                .await
                .ok()
                .flatten();
                let Some(request) = request else { continue };
                let request = String::from_utf8_lossy(&request).to_string();
                let fixture_request = request
                    .split_once("\r\n\r\n")
                    .unwrap()
                    .0
                    .lines()
                    .skip(1)
                    .filter_map(|line| line.split_once(':'))
                    .any(|(name, value)| {
                        name.eq_ignore_ascii_case("host") && value.trim() == authority
                    });
                if !fixture_request {
                    let _ = socket
                        .write_all(b"HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    continue;
                }
                let mut line = request.split(' ');
                let (method, path) = (line.next().unwrap(), line.next().unwrap());
                let (status, body) = respond(method, path);
                seen.lock().unwrap().push(request.clone());
                let response = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        (url, requests)
    }

    /// A logged-in client for the server at `url`, linked to `linked_app`.
    pub(super) fn client(url: &str, dir: &Path, linked_app: Option<&str>) -> ApiClient {
        let endpoint = url::Url::parse(url).unwrap();
        let address =
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, endpoint.port().unwrap()));
        let config_path = dir.join("config.json");
        std::fs::write(
            &config_path,
            serde_json::json!({
                "session_id": "test-session",
                "expires_at": "2099-01-01T00:00:00Z",
                "server_url": url,
            })
            .to_string(),
        )
        .unwrap();
        let deployment_path = linked_app.map(|app| {
            let path = dir.join("deployment.json");
            std::fs::write(&path, format!(r#"{{"resource_id":"{app}"}}"#)).unwrap();
            path
        });
        ApiClient {
            base_url: url.to_string(),
            client: reqwest::Client::builder()
                .no_proxy()
                .resolve(endpoint.host_str().unwrap(), address)
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap(),
            config_path,
            deployment_path,
            verbose: false,
            qr: false,
            access_token: None,
            workdir: None,
        }
    }

    /// The platform's answer for a deployment of `app`.
    fn view_json(id: &str, app: &str, role: &str) -> String {
        serde_json::json!({
            "id": id,
            "app_id": app,
            "role": role,
            "status": "running",
            "public_ip": "203.0.113.9",
            "created_at": "2026-10-12T00:00:00Z",
        })
        .to_string()
    }

    fn view_body() -> String {
        view_json(DEPLOYMENT, APP, "candidate")
    }

    fn request_lines(requests: &Mutex<Vec<String>>) -> Vec<String> {
        let requests = requests.lock().unwrap();
        requests
            .iter()
            .map(|request| request.lines().next().unwrap().to_string())
            .collect()
    }

    #[tokio::test]
    async fn fixture_rejects_foreign_probes_but_records_its_clients_unexpected_paths() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|method, path| {
            assert_eq!((method, path), ("GET", "/unexpected"));
            (404, "not found".to_string())
        })
        .await;
        let endpoint = url::Url::parse(&url).unwrap();
        let address = (std::net::Ipv4Addr::LOCALHOST, endpoint.port().unwrap());
        let probe = reqwest::Client::builder().no_proxy().build().unwrap();
        let response = probe
            .get(format!("http://127.0.0.1:{}/", endpoint.port().unwrap()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::MISDIRECTED_REQUEST);
        assert!(requests.lock().unwrap().is_empty());

        let mut incomplete = tokio::net::TcpStream::connect(address).await.unwrap();
        incomplete.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        incomplete.shutdown().await.unwrap();

        let client = client(&url, dir.path(), None);
        let response = client
            .client
            .get(format!("{url}/unexpected"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
        assert_eq!(request_lines(&requests), ["GET /unexpected HTTP/1.1"]);
        assert!(
            !requests.lock().unwrap()[0]
                .to_lowercase()
                .contains("x-session-id:"),
            "fixture isolation must not hide a missing authentication header"
        );
    }

    #[tokio::test]
    async fn a_deployment_is_read_by_id_whatever_the_checkout_is_linked_to() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|_, _| (200, view_body())).await;

        let unlinked = client(&url, dir.path(), None);
        let found = fetch_deployment(&unlinked, None, DEPLOYMENT, false)
            .await
            .unwrap();
        assert_eq!(found.app_id, APP);
        // Another app's checkout does not matter: the deployment names its app.
        let linked = client(&url, dir.path(), Some(OTHER_APP));
        let found = fetch_deployment(&linked, None, &DEPLOYMENT.to_uppercase(), false)
            .await
            .unwrap();
        assert_eq!(
            (found.id.as_str(), found.app_id.as_str()),
            (DEPLOYMENT, APP)
        );
        // An explicit app is checked against it.
        fetch_deployment(&linked, Some(APP.to_string()), DEPLOYMENT, false)
            .await
            .unwrap();
        let error = fetch_deployment(&linked, Some(OTHER_APP.to_string()), DEPLOYMENT, false)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().starts_with(&format!(
            "Deployment {DEPLOYMENT} belongs to app {APP}, not {OTHER_APP}. Pass the right app ID."
        )));

        assert_eq!(
            request_lines(&requests),
            vec![format!("GET /api/deployments/{DEPLOYMENT} HTTP/1.1"); 4]
        );
    }

    #[tokio::test]
    async fn a_ci_machine_reads_through_an_app_and_a_miss_names_it() {
        let dir = tempdir().unwrap();
        let (url, requests) =
            serve(|_, _| (404, r#"{"error":"Deployment not found."}"#.to_string())).await;

        // The explicit app, else the linked checkout's.
        let unlinked = client(&url, dir.path(), None);
        let linked = client(&url, dir.path(), Some(APP));
        for (client, app) in [(&unlinked, Some(APP.to_string())), (&linked, None)] {
            let error = fetch_deployment(client, app, DEPLOYMENT, true)
                .await
                .err()
                .unwrap();
            assert!(error.to_string().starts_with(&format!(
                "Deployment {DEPLOYMENT} was not found in app {APP}. Pass the right app ID."
            )));
        }
        // Without an app there is nothing to authorize the key against.
        let error = fetch_deployment(&unlinked, None, DEPLOYMENT, true)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().starts_with(
            "Pass the app ID or run from a linked checkout when using --this-is-a-ci-machine."
        ));
        assert_eq!(
            request_lines(&requests),
            vec![format!("GET /api/resources/{APP}/deployments/{DEPLOYMENT} HTTP/1.1"); 2]
        );
    }

    #[tokio::test]
    async fn read_failures_show_the_apis_error_text() {
        let dir = tempdir().unwrap();
        let (url, _) =
            serve(|_, _| (404, r#"{"error":"Deployment not found."}"#.to_string())).await;
        let client = client(&url, dir.path(), None);

        let error = fetch_deployment(&client, None, DEPLOYMENT, false)
            .await
            .err()
            .unwrap();
        let cause = error.source().unwrap().to_string();
        assert!(
            cause.contains("(status 404 Not Found): Deployment not found. ["),
            "{cause}"
        );
    }

    #[tokio::test]
    async fn renaming_an_app_patches_the_resource_name() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|method, path| match method {
            "GET" if path.ends_with(APP) => (
                200,
                serde_json::json!({
                    "id": APP,
                    "resource_name": "old-name",
                    "state": "running",
                    "provider_resource_id": "i-1",
                })
                .to_string(),
            ),
            "PATCH" if path.ends_with(APP) => (
                200,
                serde_json::json!({
                    "id": APP,
                    "resource_name": "new-name",
                    "state": "running",
                    "provider_resource_id": "i-1",
                })
                .to_string(),
            ),
            _ => (404, r#"{"error":"not found"}"#.to_string()),
        })
        .await;
        let client = client(&url, dir.path(), None);

        rename(&client, Some(APP.to_string()), "new-name".to_string())
            .await
            .unwrap();

        assert_eq!(
            request_lines(&requests),
            vec![
                format!("GET /api/resources/{APP} HTTP/1.1"),
                format!("PATCH /api/resources/{APP} HTTP/1.1"),
            ]
        );
        let requests = requests.lock().unwrap();
        assert!(
            requests[1].contains(r#""name":"new-name""#),
            "{}",
            requests[1]
        );
    }

    #[tokio::test]
    async fn renaming_uses_the_linked_app_and_reports_a_name_conflict() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|method, path| match method {
            "GET" if path.ends_with(APP) => (
                200,
                serde_json::json!({
                    "id": APP,
                    "resource_name": "old-name",
                    "state": "running",
                    "provider_resource_id": "i-1",
                })
                .to_string(),
            ),
            "PATCH" => (
                409,
                r#"{"error":"an app with that name already exists in this organization"}"#
                    .to_string(),
            ),
            _ => (404, r#"{"error":"not found"}"#.to_string()),
        })
        .await;
        // Linked to APP: the id comes from the checkout's deployment file.
        let client = client(&url, dir.path(), Some(APP));

        let error = rename(&client, None, "taken-name".to_string())
            .await
            .err()
            .unwrap();
        let message = error.to_string();
        assert!(
            message.starts_with("failed to rename app (status 409 Conflict)"),
            "{message}"
        );
        assert!(message.contains("already exists"), "{message}");
        assert_eq!(
            request_lines(&requests),
            vec![
                format!("GET /api/resources/{APP} HTTP/1.1"),
                format!("PATCH /api/resources/{APP} HTTP/1.1"),
            ]
        );
    }

    #[tokio::test]
    async fn deployment_ids_are_uuids_and_the_platform_cannot_rename_one() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|_, path| match path {
            // Valid UUIDs the platform might substitute, and a path escape.
            p if p.ends_with(DEPLOYMENT) => (200, view_json(LIVE, APP, "candidate")),
            _ => (200, view_json("..", APP, "candidate")),
        })
        .await;
        let client = client(&url, dir.path(), None);

        for id in ["d2", "../x"] {
            assert!(
                fetch_deployment(&client, None, id, false).await.is_err(),
                "{id}"
            );
        }
        assert!(
            fetch_deployment(&client, Some("../x".to_string()), DEPLOYMENT, false)
                .await
                .is_err()
        );
        assert!(request_lines(&requests).is_empty());

        // A different valid UUID would file this deployment's trust under another's.
        let error = fetch_deployment(&client, None, DEPLOYMENT, false)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().starts_with(&format!(
            "The platform answered with deployment \"{LIVE}\" for {DEPLOYMENT}"
        )));
        // `..` would write the app's own trust file.
        let other = "990e8400-e29b-41d4-a716-446655440000";
        let error = fetch_deployment(&client, None, other, false)
            .await
            .err()
            .unwrap();
        assert!(error.to_string().starts_with(&format!(
            "The platform answered with deployment \"..\" for {other}"
        )));
        assert!(
            prepare_deployment_verify(&client, DEPLOYMENT, false)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn verification_keeps_trust_under_the_requested_deployment() {
        let dir = tempdir().unwrap();
        let (url, _) = serve(|_, path| {
            let role = if path.ends_with("live") {
                "live"
            } else {
                "candidate"
            };
            (200, view_json(DEPLOYMENT, APP, role))
        })
        .await;
        let client = client(&url, dir.path(), None);

        let target = prepare_deployment_verify(&client, &DEPLOYMENT.to_uppercase(), false)
            .await
            .unwrap();
        assert_eq!(
            target.trust_path.to_str().unwrap(),
            format!(".caution/deployments/{DEPLOYMENT}/trusted_hashes.json")
        );
        assert_eq!(target.attestation_url, "http://203.0.113.9/attestation");
        assert!(target.candidate);
    }

    #[tokio::test]
    async fn force_cannot_skip_private_verification_or_request_a_signature_on_failure() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|method, path| match (method, path) {
            ("GET", p) if p.starts_with("/api/deployments/") => (200, serde_json::json!({
                "id": DEPLOYMENT, "app_id": APP, "role": "candidate", "status": "running",
                "requires_client_verification": true, "private_ip": "10.0.1.7",
                "created_at": "2026-10-12T00:00:00Z"
            }).to_string()),
            ("GET", _) => (200, serde_json::json!({
                "id": APP, "state": "running", "provider_resource_id": "i-0123", "live_deployment_id": LIVE
            }).to_string()),
            _ => panic!("private verification failure must not request a switch signature"),
        }).await;
        let client = client(&url, dir.path(), None);
        let error = switch(&client, None, DEPLOYMENT, true).await.unwrap_err();
        assert!(matches!(
            error,
            super::SwitchError::PrivateVerification { .. }
        ));
        assert_eq!(
            request_lines(&requests),
            [
                format!("GET /api/deployments/{DEPLOYMENT} HTTP/1.1"),
                format!("GET /api/resources/{APP} HTTP/1.1")
            ]
        );
    }

    #[tokio::test]
    async fn switching_to_a_tls_after_switch_target_signs_the_acknowledgement() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|method, path| match (method, path) {
            ("GET", p) if p.starts_with("/api/deployments/") => (
                200,
                serde_json::json!({
                    "id": DEPLOYMENT,
                    "app_id": APP,
                    "role": "candidate",
                    "status": "running",
                    "public_ip": "203.0.113.9",
                    "created_at": "2026-10-12T00:00:00Z",
                    "tls_after_switch": true,
                })
                .to_string(),
            ),
            ("GET", _) => (
                200,
                serde_json::json!({
                    "id": APP,
                    "state": "running",
                    "provider_resource_id": "i-0123",
                    "public_ip": "198.51.100.42",
                    "live_deployment_id": LIVE,
                })
                .to_string(),
            ),
            _ => (400, r#"{"error":"no authenticator in tests"}"#.to_string()),
        })
        .await;
        let client = client(&url, dir.path(), Some(OTHER_APP));

        switch(&client, None, DEPLOYMENT, true).await.unwrap_err();

        let challenge = requests.lock().unwrap()[2].clone();
        let body: serde_json::Value =
            serde_json::from_str(challenge.split_once("\r\n\r\n").unwrap().1).unwrap();
        let switch_body = serde_json::to_vec(&serde_json::json!({
            "expected_live_deployment_id": LIVE,
            "acknowledged_verification": true,
            "acknowledged_tls_pending": true,
        }))
        .unwrap();
        assert_eq!(body["body_hash"], hex::encode(Sha256::digest(&switch_body)));
    }

    #[tokio::test]
    async fn switching_asks_for_a_signature_over_the_fresh_live_expectation() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|method, path| match (method, path) {
            ("GET", p) if p.starts_with("/api/deployments/") => (200, view_body()),
            ("GET", _) => (
                200,
                serde_json::json!({
                    "id": APP,
                    "state": "running",
                    "provider_resource_id": "i-0123",
                    "public_ip": "198.51.100.42",
                    "live_deployment_id": LIVE,
                })
                .to_string(),
            ),
            // The signature itself needs a security key: refuse the challenge.
            _ => (400, r#"{"error":"no authenticator in tests"}"#.to_string()),
        })
        .await;
        let client = client(&url, dir.path(), Some(OTHER_APP));

        let error = switch(&client, None, DEPLOYMENT, true).await.unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("failed to send the signed switch request")
        );

        assert_eq!(
            request_lines(&requests),
            [
                format!("GET /api/deployments/{DEPLOYMENT} HTTP/1.1"),
                format!("GET /api/resources/{APP} HTTP/1.1"),
                "POST /auth/sign-request HTTP/1.1".to_string(),
            ]
        );
        let challenge = requests.lock().unwrap()[2].clone();
        assert!(
            challenge
                .to_lowercase()
                .contains("x-session-id: test-session")
        );
        let body: serde_json::Value =
            serde_json::from_str(challenge.split_once("\r\n\r\n").unwrap().1).unwrap();
        // The `/api` prefix is stripped from the signed path, and the signed
        // body names the live deployment the app has now.
        let switch_body = serde_json::to_vec(&serde_json::json!({
            "expected_live_deployment_id": LIVE,
            "acknowledged_verification": true,
        }))
        .unwrap();
        assert_eq!(
            body,
            serde_json::json!({
                "method": "POST",
                "path": format!("/resources/{APP}/deployments/{DEPLOYMENT}/switch"),
                "body_hash": hex::encode(Sha256::digest(&switch_body)),
            })
        );
    }

    #[tokio::test]
    async fn destroying_a_deployment_shows_the_apis_refusal() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|method, _| match method {
            "GET" => (200, view_body()),
            _ => (
                409,
                r#"{"error":"The live deployment cannot be destroyed; switch to another deployment first."}"#
                    .to_string(),
            ),
        })
        .await;
        let client = client(&url, dir.path(), None);

        let error = destroy_deployment(&client, Some(APP.to_string()), DEPLOYMENT, true, false)
            .await
            .unwrap_err();
        assert!(error.to_string().starts_with(
            "failed to destroy deployment (status 409 Conflict): The live deployment cannot be destroyed; switch to another deployment first."
        ));
        assert_eq!(
            request_lines(&requests),
            [
                format!("GET /api/deployments/{DEPLOYMENT} HTTP/1.1"),
                format!("DELETE /api/resources/{APP}/deployments/{DEPLOYMENT} HTTP/1.1"),
            ],
            "the deployment is read, then destroyed through its app"
        );
        assert!(
            requests.lock().unwrap()[1]
                .to_lowercase()
                .contains("x-session-id: test-session")
        );
    }

    #[tokio::test]
    async fn destroying_the_live_deployment_is_refused_before_any_request_or_prompt() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|_, _| (200, view_json(DEPLOYMENT, APP, "live"))).await;
        let client = client(&url, dir.path(), None);

        // Without `--force` there is no prompt either: this would block on stdin.
        for force in [true, false] {
            let error =
                destroy_deployment(&client, Some(APP.to_string()), DEPLOYMENT, force, false)
                    .await
                    .unwrap_err();
            assert!(matches!(error, DestroyDeploymentError::Live { .. }));
        }
        assert_eq!(
            request_lines(&requests),
            vec![format!("GET /api/deployments/{DEPLOYMENT} HTTP/1.1"); 2],
            "only the deployment is read"
        );
    }

    #[tokio::test]
    async fn destroying_a_deployment_succeeds_on_no_content() {
        let dir = tempdir().unwrap();
        let (url, requests) = serve(|method, _| match method {
            "GET" => (200, view_body()),
            _ => (204, String::new()),
        })
        .await;
        // The checkout's link to another app does not stop it.
        let client = client(&url, dir.path(), Some(OTHER_APP));

        destroy_deployment(&client, None, DEPLOYMENT, true, false)
            .await
            .unwrap();
        assert_eq!(request_lines(&requests).len(), 2);
    }
}
