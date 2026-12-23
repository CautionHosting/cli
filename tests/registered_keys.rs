// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use axum::{
    Json, Router,
    http::StatusCode,
    routing::{get, post},
};
use serde_json::{Value, json};
use std::{
    fs,
    process::Stdio,
    sync::Arc,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::process::Command;
use uuid::Uuid;

#[tokio::test]
async fn registered_fingerprint_checked_before_generation() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/v2-bundle.json")).unwrap();
    let cert = &fixture["data"]["keyring"][0]["Hybrid"]["cert"];
    let expected = "D567CD8B99795F9FEE33F5459CF56C437777FA16";
    let advertised = "A0927A7B1D471DA9AB461B9ABCC542B43F42574C";
    let posts = Arc::new(AtomicUsize::new(0));
    let calls = posts.clone();
    let generate = post(move || async move {
        calls.fetch_add(1, Ordering::Relaxed);
        StatusCode::BAD_REQUEST
    });
    let members = json!([{
        "user_id":Uuid::new_v4(), "username":"alice", "webauthn_credentials":0,
        "pgp_keys":[
            {"id":Uuid::new_v4(), "fingerprint":advertised, "public_key":cert},
            {"id":Uuid::new_v4(), "fingerprint":expected.to_lowercase(), "public_key":cert}
        ]
    }]);
    let app = Router::new()
        .route(
            "/api/quorum-bundles/participants",
            get(move || async move { Json(members) }),
        )
        .route(
            "/api/access-tokens/me",
            get(|| async { Json(json!({"organization_id":Uuid::new_v4()})) }),
        )
        .route("/generate_quorum", generate.clone())
        .route("/api/quorum-bundles/from-org-users", generate);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let work = tempfile::tempdir().unwrap();
    let dir = work.path();
    let policy = dir.join("policy.json");
    let pcr = "ab".repeat(48);
    fs::write(
        &policy,
        json!({"sets":[{"pcrs":{"0":pcr,"1":pcr,"2":pcr}}]}).to_string(),
    )
    .unwrap();

    for direct in [false, true] {
        for profile in ["classical", "hybrid-required"] {
            for (selector, valid) in [
                (advertised, false),
                ("d567 cD8B 9979 5F9F EE33 F545 9CF5 6C43 7777 FA16", true),
            ] {
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_caution"));
                cmd.current_dir(dir)
                    .env_clear()
                    .env("HOME", dir)
                    .env("XDG_CONFIG_HOME", dir.join("config"))
                    .env("CAUTION_NO_UPDATE_CHECK", "1")
                    .env("CAUTION_BACKEND_URL", &url)
                    .env("CAUTION_ACCESS_TOKEN", "test-token")
                    .stdin(Stdio::null())
                    .args([
                        "quorum",
                        "init",
                        "--profile",
                        profile,
                        "--holder",
                        "alice=external-pgp",
                        "--pgp-key",
                        &format!("alice={selector}"),
                        "--keymaker-pcr-policy",
                    ])
                    .arg(&policy);
                if direct {
                    cmd.args(["--keymaker-url", &url, "--no-upload"]);
                }
                let result = cmd.output().await.unwrap();
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert!(!result.status.success());
                assert_eq!(
                    posts.swap(0, Ordering::Relaxed),
                    usize::from(valid),
                    "{profile}, direct={direct}: {stderr}"
                );
                if valid {
                    let share = match profile {
                        "classical" => "",
                        _ => "Post-quantum  ",
                    };
                    let row = format!("alice   External PGP   {share}{expected}\n");
                    assert!(stderr.contains(&row), "{stderr}");
                } else {
                    assert!(stderr.contains("registered PGP fingerprint"), "{stderr}");
                    assert!(!stderr.contains("New quorum"));
                }
                assert!(!dir.join(".caution/quorum-bundle.json").exists());
                for root in ["config", "Library/Application Support"] {
                    assert!(!dir.join(root).join("caution-cli/services").exists());
                }
            }
        }
    }
    server.abort();
}
