// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Real CLI workflows against a local HTTP boundary and a fake Docker executable.
//! No AWS API or real container daemon is used, and environment changes are child-only.
#![cfg(target_os = "linux")]

use axum::{Json, Router, extract::Request, http::StatusCode};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Output,
    sync::{Arc, Mutex},
    time::Duration,
};
use tempfile::{TempDir, tempdir};

const ORG: &str = "00000000-0000-0000-0000-000000000001";
const ENV: &str = "00000000-0000-0000-0000-000000000002";
const SECRET: &str = "delegated-secret-canary";
const RETIRED_APP: &str = "00000000-0000-0000-0000-000000000003";

fn environment(id: &str) -> Value {
    json!({"id":id,"organization_id":ORG,"account_id":"123456789012",
        "region":"us-east-1","bucket":"private-images","state":"active"})
}

fn handoff(id: &str) -> Value {
    json!({"schema_version":2,"kind":"byoc_environment","organization_id":ORG,
        "environment_id":id,"aws_region":"us-east-1","aws_secret_access_key":SECRET})
}

#[derive(Default)]
struct Observed {
    update_checks: usize,
    requests: Vec<String>,
    registrations: Vec<Value>,
    apps: Vec<Value>,
    registered: Option<String>,
}

struct Fixture {
    directory: TempDir,
    url: String,
    seen: Arc<Mutex<Observed>>,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Fixture {
    async fn new(role: &'static str, registered: bool, registration: &'static str) -> Self {
        let directory = tempdir().unwrap();
        let root = directory.path();
        fs::create_dir(root.join("repo")).unwrap();
        let result = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(root.join("repo"))
            .output()
            .unwrap();
        assert!(result.status.success());
        fs::create_dir(root.join("bin")).unwrap();
        let docker = root.join("bin/docker");
        fs::write(&docker, r#"#!/bin/sh
set -eu
printf '%s\n' "$1" >> "$FIXTURE/docker.log"
# Legacy init must reach its own Docker boundary, never the shared HTTP flow.
if [ "$1" = --version ]; then exit 87; fi
[ -f "$FIXTURE/owner-confirmed" ] || exit 91
for arg in "$@"; do
  case "$arg" in *bootstrap-secret-canary*) exit 92;; esac
done
if [ "$1" = pull ]; then exit 0; fi
[ "$1" = run ]
[ "$AWS_SECRET_ACCESS_KEY" = bootstrap-secret-canary ]
previous=''
for arg in "$@"; do
  case "$arg" in
    ORGANIZATION_ID=*) org=${arg#ORGANIZATION_ID=};;
    ENVIRONMENT_ID=*) env=${arg#ENVIRONMENT_ID=};;
    AWS_REGION=*) region=${arg#AWS_REGION=};;
  esac
  if [ "$previous" = --volume ]; then out=${arg%:/out}; fi
  previous=$arg
done
umask 077
mkdir -p "$out/environment-state"
printf 'keep recovery state\n' > "$out/environment-state/state.json"
printf '{"schema_version":2,"kind":"byoc_environment","organization_id":"%s","environment_id":"%s","aws_region":"%s","aws_secret_access_key":"delegated-secret-canary"}' "$org" "$env" "$region" > "$out/credentials.json"
printf 'docker-output-secret-canary\n'
printf 'docker-error-secret-canary\n' >&2
"#).unwrap();
        fs::set_permissions(docker, fs::Permissions::from_mode(0o700)).unwrap();
        let seen = Arc::new(Mutex::new(Observed {
            registered: registered.then(|| ENV.to_string()),
            ..Default::default()
        }));
        let observed = Arc::clone(&seen);
        let server_root = root.to_path_buf();
        let router = Router::new().fallback(move |request: Request| {
            let observed = Arc::clone(&observed);
            let root = server_root.clone();
            async move {
                if request.method() == "GET" && request.uri().path() == "/.well-known/caution/build-inputs" {
                    for header in ["authorization", "cookie", "x-session-id"] {
                        assert!(!request.headers().contains_key(header));
                    }
                    observed.lock().unwrap().update_checks += 1;
                    return (StatusCode::OK, Json(json!({"cli": {
                        "version": env!("CARGO_PKG_VERSION"),
                        "min_version": env!("CARGO_PKG_VERSION"),
                    }})));
                }
                assert_eq!(request.headers()["x-session-id"], "synthetic-session");
                let path = request.uri().path().to_string();
                let method = request.method().to_string();
                observed.lock().unwrap().requests.push(format!("{method} {path}"));
                match (method.as_str(), path.as_str()) {
                    ("GET", "/api/organizations") => (StatusCode::OK, Json(json!([{"id":ORG}]))),
                    ("GET", "/api/users/me") => {
                        if role == "owner" { fs::write(root.join("owner-confirmed"), "verified").unwrap(); }
                        (StatusCode::OK, Json(json!({"organization_id":ORG,"organization_role":role})))
                    }
                    ("GET", "/api/byoc/environments") => {
                        if role == "no-role" {
                            return (StatusCode::FORBIDDEN, Json(json!({"error":SECRET})));
                        }
                        let value = observed.lock().unwrap().registered.as_deref().map(environment);
                        (StatusCode::OK, Json(json!(value.into_iter().collect::<Vec<_>>())))
                    }
                    ("POST", "/api/byoc/environments") => {
                        let body = axum::body::to_bytes(request.into_body(), 8192).await.unwrap();
                        let value: Value = serde_json::from_slice(&body).unwrap();
                        let id = value["environment_id"].as_str().unwrap().to_string();
                        assert_eq!(value["aws_secret_access_key"], SECRET);
                        let mut seen = observed.lock().unwrap();
                        seen.registrations.push(value);
                        if seen.registrations.len() == 1 {
                            if registration == "fail-once" {
                                return (StatusCode::BAD_GATEWAY, Json(json!({"error":SECRET})));
                            }
                            if registration == "mismatch-once" {
                                return (StatusCode::OK, Json(environment(ENV)));
                            }
                            if registration == "swap-parent" {
                                let path = root.join("config/caution-cli/byoc-environments").join(&id);
                                fs::rename(&path, root.join("moved-recovery")).unwrap();
                                symlink(root.join("victim"), &path).unwrap();
                            }
                            if registration == "swap-file" {
                                let path = root.join("config/caution-cli/byoc-environments").join(&id);
                                fs::rename(path.join("credentials.json"), path.join("original.json")).unwrap();
                                fs::write(path.join("credentials.json"), "replacement-secret").unwrap();
                            }
                        }
                        seen.registered = Some(id.clone());
                        (StatusCode::OK, Json(environment(&id)))
                    }
                    ("POST", "/api/byoc/apps") => {
                        let body = axum::body::to_bytes(request.into_body(), 8192).await.unwrap();
                        let app: Value = serde_json::from_slice(&body).unwrap();
                        assert!(app.get("aws_secret_access_key").is_none());
                        let saved: Value = serde_json::from_slice(&fs::read(root.join("repo/.caution/byoc-init-v2.json")).unwrap()).unwrap();
                        assert_eq!(saved["request"], app, "identity must be durable before provisioning");
                        observed.lock().unwrap().apps.push(app.clone());
                        (StatusCode::OK, Json(json!({"id":app["id"],"resource_name":app["resource_name"],
                            "git_url":format!("ssh://git@push.example.test/{}.git",app["id"].as_str().unwrap()),
                            "state":"running","byoc":{"environment_id":app["environment_id"],
                                "network_id":"00000000-0000-0000-0000-000000000003","status":"active"}})))
                    }
                    ("POST", "/api/resources/managed-onprem") => {
                        assert_eq!(request.headers()["content-type"], "text/plain");
                        let body = axum::body::to_bytes(request.into_body(), 8192).await.unwrap();
                        assert!(body.starts_with(b"-----BEGIN PGP MESSAGE-----"));
                        (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error":"legacy import reached"})))
                    }
                    ("GET", path) if path == format!("/api/byoc/environments/{ENV}/retirement") => {
                        let mut inventory = environment(ENV);
                        inventory["iam_user"] = json!("delegate");
                        inventory["runtime_boundary_arn"] = json!("arn:aws:iam::123456789012:policy/runtime");
                        inventory["builder_boundary_arn"] = json!("arn:aws:iam::123456789012:policy/builder");
                        inventory["app_ids"] = if registration == "retire-empty" { json!([]) } else { json!([RETIRED_APP]) };
                        (StatusCode::OK, Json(json!({"provider":"aws","environment_id":ENV,"organization_id":ORG,
                            "account_id":"123456789012","region":"us-east-1","state":"active",
                            "dependent_app_ids":[],"environment":inventory})))
                    }
                    ("POST", path) if path == format!("/api/byoc/environments/{ENV}/retire") => {
                        let body = axum::body::to_bytes(request.into_body(), 8192).await.unwrap();
                        let request: Value = serde_json::from_slice(&body).unwrap();
                        let app_ids = if registration == "retire-empty" { json!([]) } else { json!([RETIRED_APP]) };
                        assert_eq!(request, json!({"confirm_environment":ENV,"confirm_account":"123456789012","reviewed_app_ids":app_ids}));
                        let mut inventory = environment(ENV);
                        inventory["state"] = json!("revoked");
                        inventory["iam_user"] = json!("delegate");
                        inventory["runtime_boundary_arn"] = json!("arn:aws:iam::123456789012:policy/runtime");
                        inventory["builder_boundary_arn"] = json!("arn:aws:iam::123456789012:policy/builder");
                        inventory["app_ids"] = app_ids;
                        (StatusCode::OK, Json(json!({"provider":"aws","environment_id":ENV,"organization_id":ORG,
                            "account_id":"123456789012","region":"us-east-1","state":"revoked",
                            "environments":[inventory],"legacy_scopes":[]})))
                    }
                    _ => panic!("unexpected CLI HTTP boundary: {method} {path}"),
                }
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        fs::create_dir_all(root.join("config/caution-cli")).unwrap();
        fs::write(root.join("config/caution-cli/config.json"), json!({
            "session_id":"synthetic-session","expires_at":"2099-01-01T00:00:00Z","server_url":url,
        }).to_string()).unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self {
            directory,
            url,
            seen,
            server,
        }
    }

    fn root(&self) -> &Path {
        self.directory.path()
    }
    fn journal(&self) -> PathBuf {
        self.root().join("repo/.caution/byoc-init-v2.json")
    }
    fn recovery(&self) -> PathBuf {
        let pending: Value = serde_json::from_slice(&fs::read(self.journal()).unwrap()).unwrap();
        self.root()
            .join("config/caution-cli/byoc-environments")
            .join(pending["request"]["environment_id"].as_str().unwrap())
    }
    fn docker_calls(&self) -> String {
        fs::read_to_string(self.root().join("docker.log")).unwrap_or_default()
    }
    fn forbid_aws_credential_reads(&self) {
        fs::create_dir(self.root().join(".aws")).unwrap();
        // With no writer, opening this FIFO for reading would hang the child
        // until the test timeout. A refusal must occur before any AWS lookup.
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            self.root().join(".aws/credentials"),
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .unwrap();
    }
    async fn run(&self, args: &[&str], aws: bool) -> Output {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_caution"));
        command
            .current_dir(self.root().join("repo"))
            .env("HOME", self.root())
            .env("XDG_CONFIG_HOME", self.root().join("config"))
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.root().join("bin").display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env("FIXTURE", self.root())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("CAUTION_NO_UPDATE_CHECK")
            .env_remove("CAUTION_ACCESS_TOKEN")
            .env_remove("CAUTION_WORKDIR")
            .env_remove("AWS_ACCESS_KEY_ID")
            .env_remove("AWS_SECRET_ACCESS_KEY")
            .env_remove("AWS_SESSION_TOKEN")
            .env_remove("AWS_PROFILE")
            .env_remove("AWS_REGION")
            .env_remove("AWS_DEFAULT_REGION")
            .args(["--url", &self.url, "init", "--byoc", "--name", "example"])
            .args(args)
            .kill_on_drop(true);
        if !args.contains(&"--config") {
            command.arg("--yes");
        }
        if aws {
            command
                .env("AWS_ACCESS_KEY_ID", "bootstrap-access-canary")
                .env("AWS_SECRET_ACCESS_KEY", "bootstrap-secret-canary");
        }
        let output = tokio::time::timeout(Duration::from_secs(20), command.output())
            .await
            .unwrap()
            .unwrap();
        let printed = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for secret in [
            SECRET,
            "bootstrap-secret-canary",
            "docker-output-secret-canary",
            "docker-error-secret-canary",
            "replacement-secret",
        ] {
            assert!(!printed.contains(secret), "credential leaked: {printed}");
        }
        output
    }
    fn assert_success(&self, output: &Output) {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let deployment: Value = serde_json::from_slice(
            &fs::read(self.root().join("repo/.caution/deployment.json")).unwrap(),
        )
        .unwrap();
        let seen = self.seen.lock().unwrap();
        assert_eq!(deployment["resource_id"], seen.apps.last().unwrap()["id"]);
        assert!(
            fs::read_to_string(self.root().join("repo/caution.hcl"))
                .unwrap()
                .contains("us-east-1")
        );
    }
}

#[tokio::test]
async fn owner_bootstrap_deletes_only_registered_generated_secret_and_keeps_recovery() {
    let fixture = Fixture::new("owner", false, "success").await;
    let output = fixture.run(&["--region", "us-east-1"], true).await;
    fixture.assert_success(&output);
    assert_eq!(fixture.docker_calls(), "pull\nrun\n");
    assert!(!fixture.recovery().join("credentials.json").exists());
    assert_eq!(
        fs::read_to_string(fixture.recovery().join("environment-state/state.json")).unwrap(),
        "keep recovery state\n"
    );
    let seen = fixture.seen.lock().unwrap();
    assert_eq!(seen.registrations.len(), 1);
    assert_eq!(seen.update_checks, 1);
}

#[tokio::test]
async fn member_with_explicit_role_uses_registered_environment_without_aws_or_docker() {
    let fixture = Fixture::new("member", true, "success").await;
    let output = fixture.run(&[], false).await;
    fixture.assert_success(&output);
    assert!(fixture.docker_calls().is_empty());
    assert!(
        !fixture
            .seen
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|request| request.ends_with("/api/users/me"))
    );
    assert!(
        !fixture
            .root()
            .join("config/caution-cli/byoc-environments")
            .exists()
    );
}

#[tokio::test]
async fn member_without_role_and_nonowner_without_environment_never_bootstrap() {
    for (role, registered) in [("no-role", true), ("member", false)] {
        let fixture = Fixture::new(role, registered, "success").await;
        fixture.forbid_aws_credential_reads();
        let output = fixture.run(&[], false).await;
        assert!(!output.status.success());
        assert!(fixture.docker_calls().is_empty());
        assert!(!fixture.journal().exists());
        assert!(
            !fixture
                .root()
                .join("config/caution-cli/byoc-environments")
                .exists()
        );
        assert!(fixture.seen.lock().unwrap().registrations.is_empty());
        assert!(fixture.seen.lock().unwrap().apps.is_empty());
    }
}

#[tokio::test]
async fn failed_or_unverified_registration_retains_key_then_retry_reuses_identity_without_docker() {
    for mode in ["fail-once", "mismatch-once"] {
        let fixture = Fixture::new("owner", false, mode).await;
        assert!(
            !fixture
                .run(&["--region", "us-east-1"], true)
                .await
                .status
                .success()
        );
        let journal = fs::read(fixture.journal()).unwrap();
        let recovery = fixture.recovery();
        let key = fs::read(recovery.join("credentials.json")).unwrap();
        assert!(String::from_utf8_lossy(&key).contains(SECRET));
        assert!(fixture.seen.lock().unwrap().apps.is_empty());
        let output = fixture.run(&["--region", "us-east-1"], false).await;
        fixture.assert_success(&output);
        assert_eq!(fs::read(fixture.journal()).unwrap(), journal);
        assert_eq!(fixture.docker_calls(), "pull\nrun\n");
        assert!(!recovery.join("credentials.json").exists());
        assert!(recovery.join("environment-state/state.json").exists());
        let seen = fixture.seen.lock().unwrap();
        assert_eq!(seen.registrations.len(), 2);
        assert_eq!(seen.registrations[0], seen.registrations[1]);
    }
}

#[tokio::test]
async fn nonowner_cannot_reuse_cached_bootstrap_handoff() {
    let fixture = Fixture::new("member", false, "success").await;
    fixture.forbid_aws_credential_reads();
    fs::create_dir(fixture.root().join("repo/.caution")).unwrap();
    fs::write(fixture.journal(), json!({"server_url":fixture.url,"organization_id":ORG,
        "request":{"id":"00000000-0000-0000-0000-000000000003","environment_id":ENV,"resource_name":"example"},
        "region":"us-east-1","bootstrap":true}).to_string()).unwrap();
    let recovery = fixture.recovery();
    fs::create_dir_all(&recovery).unwrap();
    let secret = handoff(ENV).to_string();
    fs::write(recovery.join("credentials.json"), &secret).unwrap();
    assert!(!fixture.run(&[], false).await.status.success());
    assert_eq!(
        fs::read_to_string(recovery.join("credentials.json")).unwrap(),
        secret
    );
    assert!(fixture.docker_calls().is_empty());
    assert!(fixture.seen.lock().unwrap().registrations.is_empty());
}

#[tokio::test]
async fn explicit_config_is_never_deleted_and_schema_v2_rejects_legacy_flags() {
    for legacy in [false, true] {
        let fixture = Fixture::new("owner", false, "success").await;
        let path = fixture.root().join("credentials.json");
        let secret = handoff(ENV).to_string();
        fs::write(&path, &secret).unwrap();
        let mut args = vec!["--config", path.to_str().unwrap()];
        if legacy {
            args.push("--local");
        }
        let output = fixture.run(&args, false).await;
        if legacy {
            assert!(!output.status.success());
            assert!(fixture.seen.lock().unwrap().requests.is_empty());
        } else {
            fixture.assert_success(&output);
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), secret);
        assert!(fixture.docker_calls().is_empty());
    }
}

#[tokio::test]
async fn explicit_legacy_flags_reach_legacy_docker_and_contradictory_v2_flags_have_no_effects() {
    for legacy in [
        vec!["--local"],
        vec!["--vpc-id", "vpc-12345678"],
        vec![
            "--vpc-id",
            "vpc-12345678",
            "--subnet-ids",
            "subnet-12345678",
        ],
    ] {
        let fixture = Fixture::new("owner", false, "success").await;
        assert!(!fixture.run(&legacy, true).await.status.success());
        assert_eq!(fixture.docker_calls(), "--version\n");
        assert!(fixture.seen.lock().unwrap().requests.is_empty());
        for selector in ["--byoc-environment", "--share-with"] {
            let mut conflicting = legacy.clone();
            conflicting.extend([selector, ENV]);
            assert!(!fixture.run(&conflicting, true).await.status.success());
            assert_eq!(fixture.docker_calls(), "--version\n");
            assert!(fixture.seen.lock().unwrap().requests.is_empty());
        }
    }
}

#[tokio::test]
async fn encrypted_legacy_import_keeps_legacy_http_contract_and_original_file() {
    let fixture = Fixture::new("owner", false, "success").await;
    let path = fixture.root().join("legacy.gpg");
    let encrypted = "-----BEGIN PGP MESSAGE-----\nopaque ciphertext\n-----END PGP MESSAGE-----";
    fs::write(&path, encrypted).unwrap();
    assert!(
        !fixture
            .run(&["--config", path.to_str().unwrap()], false)
            .await
            .status
            .success()
    );
    assert_eq!(
        fixture.seen.lock().unwrap().requests,
        ["POST /api/resources/managed-onprem"]
    );
    assert_eq!(fs::read_to_string(path).unwrap(), encrypted);
    assert!(fixture.docker_calls().is_empty());
}

#[tokio::test]
async fn generated_secret_cleanup_uses_held_directory_not_replaced_parent_path() {
    let fixture = Fixture::new("owner", false, "swap-parent").await;
    fs::create_dir(fixture.root().join("victim")).unwrap();
    fs::write(
        fixture.root().join("victim/credentials.json"),
        "do not remove",
    )
    .unwrap();
    let output = fixture.run(&["--region", "us-east-1"], true).await;
    fixture.assert_success(&output);
    assert_eq!(
        fs::read_to_string(fixture.root().join("victim/credentials.json")).unwrap(),
        "do not remove"
    );
    assert!(
        !fixture
            .root()
            .join("moved-recovery/credentials.json")
            .exists()
    );
    assert!(
        fixture
            .root()
            .join("moved-recovery/environment-state/state.json")
            .exists()
    );
}

#[tokio::test]
async fn generated_secret_replaced_during_registration_is_retained_not_deleted() {
    let fixture = Fixture::new("owner", false, "swap-file").await;
    assert!(
        !fixture
            .run(&["--region", "us-east-1"], true)
            .await
            .status
            .success()
    );
    let recovery = fixture.recovery();
    assert!(recovery.join("original.json").exists());
    let captured = fs::read_dir(&recovery)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".registered-")
        })
        .unwrap();
    assert_eq!(fs::read_to_string(captured).unwrap(), "replacement-secret");
    assert!(fixture.seen.lock().unwrap().apps.is_empty());
}

#[tokio::test]
async fn symlinked_recovery_directory_is_refused_before_docker_or_secret_reads() {
    let fixture = Fixture::new("owner", false, "success").await;
    fs::create_dir(fixture.root().join("victim")).unwrap();
    let path = fixture.root().join("config/caution-cli/byoc-environments");
    symlink(fixture.root().join("victim"), path).unwrap();
    assert!(
        !fixture
            .run(&["--region", "us-east-1"], true)
            .await
            .status
            .success()
    );
    assert!(fixture.docker_calls().is_empty());
    assert_eq!(
        fs::read_dir(fixture.root().join("victim")).unwrap().count(),
        0
    );
    assert!(fixture.seen.lock().unwrap().registrations.is_empty());
}

#[tokio::test]
async fn unsafe_cached_secret_files_are_refused_without_registering_or_bootstrapping_again() {
    for kind in ["symlink", "hardlink", "public", "oversized"] {
        let fixture = Fixture::new("owner", false, "fail-once").await;
        assert!(
            !fixture
                .run(&["--region", "us-east-1"], true)
                .await
                .status
                .success()
        );
        let credentials = fixture.recovery().join("credentials.json");
        let original = fixture.root().join("original-secret.json");
        fs::rename(&credentials, &original).unwrap();
        match kind {
            "symlink" => symlink(&original, &credentials).unwrap(),
            "hardlink" => fs::hard_link(&original, &credentials).unwrap(),
            "public" => {
                fs::copy(&original, &credentials).unwrap();
                fs::set_permissions(&credentials, fs::Permissions::from_mode(0o644)).unwrap();
            }
            "oversized" => {
                fs::write(&credentials, vec![b'x'; 1024 * 1024 + 1]).unwrap();
                fs::set_permissions(&credentials, fs::Permissions::from_mode(0o600)).unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            !fixture
                .run(&["--region", "us-east-1"], false)
                .await
                .status
                .success()
        );
        assert!(fs::read_to_string(&original).unwrap().contains(SECRET));
        assert!(fs::symlink_metadata(&credentials).is_ok());
        assert_eq!(fixture.docker_calls(), "pull\nrun\n");
        assert_eq!(fixture.seen.lock().unwrap().registrations.len(), 1);
        assert!(fixture.seen.lock().unwrap().apps.is_empty());
    }
}

#[tokio::test]
async fn retirement_displays_and_posts_exact_reviewed_app_scope_without_cloud_effects() {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    for scope in ["retire-empty", "retire-apps"] {
        let fixture = Fixture::new("owner", true, scope).await;
        fixture.forbid_aws_credential_reads();
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_caution"))
            .current_dir(fixture.root().join("repo"))
            .env("HOME", fixture.root())
            .env("XDG_CONFIG_HOME", fixture.root().join("config"))
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    fixture.root().join("bin").display(),
                    std::env::var("PATH").unwrap()
                ),
            )
            .env("FIXTURE", fixture.root())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("CAUTION_NO_UPDATE_CHECK")
            .env_remove("CAUTION_ACCESS_TOKEN")
            .env_remove("CAUTION_WORKDIR")
            .env_remove("AWS_ACCESS_KEY_ID")
            .env_remove("AWS_SECRET_ACCESS_KEY")
            .args([
                "--url",
                &fixture.url,
                "retire-environment",
                "--environment",
                ENV,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{ENV}\n").as_bytes())
            .await
            .unwrap();
        let output = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        let review = if scope == "retire-empty" {
            "(none)"
        } else {
            RETIRED_APP
        };
        let review_position = stderr
            .find(&format!(
                "Reviewed app IDs (exact retirement scope): {review}"
            ))
            .unwrap();
        let confirmation_position = stderr.find("Type the full environment UUID").unwrap();
        assert!(review_position < confirmation_position);
        assert!(stderr.contains("Cloud cleanup is NOT done"));
        assert!(fixture.docker_calls().is_empty());
        assert_eq!(
            fixture.seen.lock().unwrap().requests,
            [
                format!("GET /api/byoc/environments/{ENV}/retirement"),
                format!("POST /api/byoc/environments/{ENV}/retire"),
            ]
        );
        let receipt: Value = serde_json::from_slice(
            &fs::read(
                fixture
                    .root()
                    .join("config/caution-cli/byoc-cleanup")
                    .join(ENV)
                    .join("receipt.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            receipt["environments"][0]["app_ids"],
            if scope == "retire-empty" {
                json!([])
            } else {
                json!([RETIRED_APP])
            }
        );
    }
}
