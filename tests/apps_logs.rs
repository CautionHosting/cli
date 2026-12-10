// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use axum::{Json, Router, extract::Request, http::StatusCode};
use serde_json::{Value, json};
use std::{fs, path::Path, process::Output, time::Duration};
use tempfile::tempdir;

const APP: &str = "550e8400-e29b-41d4-a716-446655440000";
const BUILD: &str = "550e8400-e29b-41d4-a716-446655440001";

fn payload(status: &str, availability: &str, text: &str, truncated: bool) -> Value {
    json!({"build_id": BUILD, "commit_sha": "abcdef123456", "status": status,
        "availability": availability, "text": text, "truncated": truncated})
}

async fn serve(
    status: StatusCode,
    body: Value,
    build: Option<&str>,
    bearer: bool,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let query = build.map(|id| format!("build={id}"));
    let router = Router::new().fallback(move |request: Request| {
        assert_eq!(request.method(), "GET");
        assert_eq!(
            request.uri().path(),
            format!("/api/resources/{APP}/build-logs")
        );
        assert_eq!(request.uri().query(), query.as_deref());
        if bearer {
            assert_eq!(request.headers()["Authorization"], "Bearer synthetic-token");
            assert!(!request.headers().contains_key("X-Session-ID"));
        } else {
            assert_eq!(request.headers()["X-Session-ID"], "synthetic-session");
            assert!(!request.headers().contains_key("Authorization"));
        }
        let body = body.clone();
        async move { (status, Json(body)) }
    });
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, server)
}

async fn run(dir: &Path, url: &str, args: &[&str], bearer: bool) -> Output {
    if !bearer {
        let config = if cfg!(target_os = "macos") {
            dir.join("Library/Application Support/caution-cli")
        } else {
            dir.join("config/caution-cli")
        };
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.json"), json!({
            "session_id": "synthetic-session", "expires_at": "2099-01-01T00:00:00Z", "server_url": url,
        }).to_string()).unwrap();
    }
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_caution"));
    command
        .current_dir(dir)
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("CAUTION_NO_UPDATE_CHECK", "1")
        .env_remove("CAUTION_ACCESS_TOKEN")
        .args(["--url", url, "apps", "logs"])
        .args(args)
        .kill_on_drop(true);
    if bearer {
        command.env("CAUTION_ACCESS_TOKEN", "synthetic-token");
    }
    tokio::time::timeout(Duration::from_secs(15), command.output())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn build_logs_latest_snapshot_uses_session_and_separates_output() {
    let dir = tempdir().unwrap();
    let (url, server) = serve(
        StatusCode::OK,
        payload("failed", "available", "compiler failed\n", true),
        None,
        false,
    )
    .await;
    let output = run(dir.path(), &url, &[APP, "--type", "build"], false).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"compiler failed\n");
    let metadata = String::from_utf8(output.stderr).unwrap();
    for expected in [
        BUILD,
        "abcdef123456",
        "Status: failed",
        "Availability: available",
        "truncated",
    ] {
        assert!(metadata.contains(expected), "{metadata}");
    }
    assert!(!metadata.contains("compiler failed"));
    server.abort();
}

#[tokio::test]
async fn build_logs_exact_attempt_uses_bearer_and_unavailable_is_success() {
    let dir = tempdir().unwrap();
    let (url, server) = serve(
        StatusCode::OK,
        json!({"build_id": BUILD, "commit_sha": "abcdef123456", "status": "completed",
            "availability": "unavailable", "text": null, "truncated": false}),
        Some(BUILD),
        true,
    )
    .await;
    let output = run(
        dir.path(),
        &url,
        &[APP, "--type", "build", "--build", BUILD],
        true,
    )
    .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    let metadata = String::from_utf8(output.stderr).unwrap();
    assert!(metadata.contains("Availability: unavailable"));
    assert!(!metadata.contains("truncated"));
    server.abort();
}

#[tokio::test]
async fn build_logs_running_returns_pending_without_output() {
    let dir = tempdir().unwrap();
    let (url, server) = serve(
        StatusCode::OK,
        json!({"build_id": BUILD, "commit_sha": "abcdef123456", "status": "building",
            "availability": "pending", "text": null, "truncated": false}),
        None,
        true,
    )
    .await;
    let output = run(dir.path(), &url, &[APP, "--type", "build"], true).await;
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Availability: pending"));
    server.abort();
}

#[tokio::test]
async fn build_logs_rejects_a_different_attempt_than_requested() {
    let dir = tempdir().unwrap();
    let (url, server) = serve(
        StatusCode::OK,
        payload("completed", "available", "other attempt", false),
        Some(APP),
        true,
    )
    .await;
    let output = run(
        dir.path(),
        &url,
        &[APP, "--type", "build", "--build", APP],
        true,
    )
    .await;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("other attempt"));
    server.abort();
}

#[tokio::test]
async fn build_logs_errors_never_expose_api_bodies() {
    for status in [
        StatusCode::NOT_FOUND,
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let dir = tempdir().unwrap();
        let (url, server) = serve(
            status,
            json!({"error": "PRIVATE-builder-details\u{1b}]52;c;secret\u{7}"}),
            None,
            true,
        )
        .await;
        let output = run(dir.path(), &url, &[APP, "--type", "build"], true).await;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(!stderr.contains("PRIVATE"));
        assert!(!stderr.contains("secret"));
        assert!(!stderr.contains('\u{1b}'));
        if status == StatusCode::NOT_FOUND {
            assert!(stderr.contains("no matching build attempt"), "{stderr}");
        } else {
            assert!(
                stderr.contains(&format!("HTTP {}", status.as_u16())),
                "{stderr}"
            );
        }
        server.abort();
    }
}

#[tokio::test]
async fn build_logs_invalid_json_values_never_expose_remote_content() {
    let dir = tempdir().unwrap();
    let mut body = payload("failed", "available", "PRIVATE-log-text", false);
    body["build_id"] = json!("PRIVATE-invalid-id\u{1b}]52;c;secret\u{7}");
    let (url, server) = serve(StatusCode::OK, body, None, true).await;
    let output = run(dir.path(), &url, &[APP, "--type", "build"], true).await;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("invalid build logs response"));
    assert!(!stderr.contains("PRIVATE"));
    assert!(!stderr.contains('\u{1b}'));
    server.abort();
}

#[tokio::test]
async fn build_logs_successful_response_neutralizes_terminal_controls() {
    let dir = tempdir().unwrap();
    let mut body = payload(
        "failed",
        "available",
        "before\u{1b}[2J\rhidden\u{9b}2J\n",
        false,
    );
    body["commit_sha"] = json!("abc\nforged\u{1b}]52;c;x\u{7}");
    body["status"] = json!("failed\u{202e}");
    let (url, server) = serve(StatusCode::OK, body, None, true).await;
    let output = run(dir.path(), &url, &[APP, "--type", "build"], true).await;
    assert!(output.status.success());
    assert_eq!(output.stdout, b"before\\u{1b}[2J\\rhidden\\u{9b}2J\n");
    let metadata = String::from_utf8(output.stderr).unwrap();
    assert!(metadata.contains("Commit: abc\\nforged\\u{1b}]52;c;x\\u{7}\n"));
    assert!(metadata.contains("Status: failed\\u{202e}\n"));
    assert!(metadata.contains("Availability: available\n"));
    server.abort();
}

#[tokio::test]
async fn build_logs_rejects_invalid_selection_before_request() {
    let dir = tempdir().unwrap();
    for args in [
        vec![APP, "--type", "build", "--build", "not-a-uuid"],
        vec!["not-an-app-uuid", "--type", "build"],
        vec![APP, "--type", "runtime"],
        vec![APP],
    ] {
        let output = run(dir.path(), "http://127.0.0.1:1", &args, true).await;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("failed to retrieve"));
    }
}
