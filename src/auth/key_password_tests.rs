// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use super::*;
use axum::{Router, body::Body, extract::State, http::Request, response::IntoResponse};
use sha2::Digest;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

const SECRET: &str = "  e\u{301} independent 密碼  ";
const SESSION: &str = "fixture-live-session";
const OPERATIONS: [(Method, &str); 4] = [
    (Method::POST, "/ssh-keys"),
    (Method::DELETE, "/ssh-keys/a%2Fb"),
    (Method::POST, "/pgp-keys"),
    (
        Method::DELETE,
        "/pgp-keys/12345678-1234-1234-1234-123456789012",
    ),
];

type Records = Arc<Mutex<Vec<(Method, String, reqwest::header::HeaderMap, Vec<u8>)>>>;

struct Fixture {
    client: ApiClient,
    records: Records,
    server: tokio::task::JoinHandle<()>,
    _directory: tempfile::TempDir,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn fixture(status: StatusCode, body: &str, mutation_status: StatusCode) -> Fixture {
    let records: Records = Arc::default();
    let state = (records.clone(), status, body.to_owned(), mutation_status);
    let router = Router::new().fallback(|State((records, status, body, mutation_status)): State<(Records, StatusCode, String, StatusCode)>, request: Request<Body>| async move {
        let (parts, body_bytes) = request.into_parts();
        let bytes = axum::body::to_bytes(body_bytes, 65536).await.unwrap();
        let is_status = parts.uri.path().ends_with("/password/status");
        records.lock().unwrap().push((parts.method, parts.uri.to_string(), parts.headers, bytes.to_vec()));
        if is_status {
            (status, body).into_response()
        } else {
            (mutation_status, "{\"error\":\"password_invalid\",\"detail\":\"must not echo arbitrary gateway text\"}").into_response()
        }
    }).with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let directory = tempfile::tempdir().unwrap();
    Fixture {
        client: ApiClient {
            base_url,
            client: reqwest::Client::new(),
            config_path: directory.path().join("config.json"),
            deployment_path: None,
            verbose: false,
            qr: false,
            access_token: None,
            workdir: None,
        },
        records,
        server,
        _directory: directory,
    }
}

#[test]
fn only_the_four_key_mutations_are_selected() {
    for (method, path) in OPERATIONS {
        assert!(protected_key_mutation(&method, path));
        assert!(protected_key_mutation(&method, &format!("/api{path}")));
    }
    for (method, path) in [
        (Method::GET, "/ssh-keys"),
        (Method::GET, "/pgp-keys"),
        (Method::POST, "/api/secrets/release"),
        (Method::POST, "/user/username"),
        (Method::DELETE, "/ssh-keys/"),
        (Method::DELETE, "/pgp-keys/a/other"),
        (Method::POST, "/ssh-keys/extra"),
        (Method::POST, "/api/quorum-bundles/from-org-users"),
    ] {
        assert!(!protected_key_mutation(&method, path), "{method} {path}");
    }
}

#[tokio::test]
async fn all_four_send_standard_base64_utf8_only_on_the_mutation() {
    for (method, path) in OPERATIONS {
        let fixture = fixture(StatusCode::OK, "{\"enabled\":true}", StatusCode::OK).await;
        let reads = AtomicUsize::new(0);
        let prepared = prepare_with(&fixture.client, SESSION, &method, path, || async {
            reads.fetch_add(1, Ordering::Relaxed);
            assert_eq!(fixture.records.lock().unwrap().len(), 1);
            Ok(Zeroizing::new(SECRET.into()))
        })
        .await
        .unwrap()
        .unwrap();
        let request = prepared
            .request(method.clone())
            .body("{\"public_key\":\"public fixture\"}")
            .build()
            .unwrap();
        assert!(request.headers()["x-account-password"].is_sensitive());
        assert!(!format!("{request:?}").contains(&STANDARD.encode(SECRET)));
        let response = prepared.client.execute(request).await.unwrap();
        assert!(prepared.finish(response).await.is_ok());
        assert_eq!(reads.load(Ordering::Relaxed), 1);
        let records = fixture.records.lock().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].0, Method::GET);
        assert_eq!(records[0].1, "/password/status");
        assert_eq!(records[0].2["x-session-id"], SESSION);
        assert!(!records[0].2.contains_key("x-account-password"));
        assert!(records[0].3.is_empty());
        assert_eq!(records[1].0, method);
        assert_eq!(records[1].1, path);
        assert_eq!(records[1].2["x-account-password"], STANDARD.encode(SECRET));
        assert!(!String::from_utf8_lossy(&records[1].3).contains(SECRET));
    }
}

#[tokio::test]
async fn legacy_accounts_and_missing_old_gateway_endpoint_never_prompt() {
    for (status, body) in [
        (StatusCode::OK, "{\"enabled\":false}"),
        (StatusCode::NOT_FOUND, "not found"),
    ] {
        for (method, path) in OPERATIONS {
            let fixture = fixture(status, body, StatusCode::OK).await;
            let prepared = prepare_with(&fixture.client, SESSION, &method, path, || async {
                panic!("legacy must not prompt")
            })
            .await
            .unwrap()
            .unwrap();
            let response = prepared.request(method).send().await.unwrap();
            assert!(prepared.finish(response).await.is_ok());
            assert!(
                !fixture.records.lock().unwrap()[1]
                    .2
                    .contains_key("x-account-password")
            );
        }
    }
}

#[tokio::test]
async fn status_errors_fail_before_password_or_challenge_for_every_mutation() {
    for (status, body) in [
        (StatusCode::UNAUTHORIZED, "expired"),
        (StatusCode::FORBIDDEN, "forbidden"),
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        (StatusCode::METHOD_NOT_ALLOWED, "no"),
        (StatusCode::OK, "{}"),
        (StatusCode::OK, "{\"enabled\":null}"),
        (StatusCode::OK, "{\"enabled\":\"true\"}"),
        (StatusCode::OK, "not json"),
    ] {
        for (method, path) in OPERATIONS {
            let fixture = fixture(status, body, StatusCode::OK).await;
            assert!(
                prepare_with(&fixture.client, SESSION, &method, path, || async {
                    panic!("must fail before input")
                })
                .await
                .is_err()
            );
            assert!(
                fixture
                    .client
                    .signed_request(SESSION, path, method, Vec::new())
                    .await
                    .is_err()
            );
            let records = fixture.records.lock().unwrap();
            assert_eq!(records.len(), 2);
            assert!(records.iter().all(|record| record.1 == "/password/status"));
        }
    }
}

#[tokio::test]
async fn token_and_unrelated_actions_do_not_check_status_or_collect_passwords() {
    let mut fixture = fixture(StatusCode::OK, "{\"enabled\":true}", StatusCode::OK).await;
    for (method, path) in [
        (Method::GET, "/ssh-keys"),
        (Method::GET, "/pgp-keys"),
        (Method::POST, "/api/credentials"),
    ] {
        assert!(
            prepare_with(&fixture.client, SESSION, &method, path, || async {
                panic!("unrelated must not prompt")
            })
            .await
            .unwrap()
            .is_none()
        );
    }
    fixture.client.access_token = Some("fixture-org-token".into());
    for (method, path) in OPERATIONS {
        assert!(
            prepare_with(&fixture.client, "", &method, path, || async {
                panic!("token must not prompt")
            })
            .await
            .unwrap()
            .is_none()
        );
    }
    assert!(fixture.records.lock().unwrap().is_empty());
    fixture.client.access_token = None;
    assert!(matches!(
        prepare(&fixture.client, "", &Method::POST, "/ssh-keys").await,
        Err(KeyPasswordError::MissingSession { .. })
    ));
    assert!(fixture.records.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cancelled_input_never_starts_a_challenge_or_mutation() {
    for (method, path) in OPERATIONS {
        let fixture = fixture(StatusCode::OK, "{\"enabled\":true}", StatusCode::OK).await;
        let result = prepare_with(&fixture.client, SESSION, &method, path, || async {
            Err(password::PasswordError::Input {
                location: std::panic::Location::caller(),
                source: std::io::Error::new(std::io::ErrorKind::Interrupted, "cancelled").into(),
            })
        })
        .await;
        assert!(matches!(result, Err(KeyPasswordError::Input { .. })));
        assert_eq!(fixture.records.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn mutation_rejections_are_not_retried_and_never_echo_response_details() {
    for status in [
        StatusCode::FORBIDDEN,
        StatusCode::UNAUTHORIZED,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        let fixture = fixture(StatusCode::OK, "{\"enabled\":true}", status).await;
        let prepared = prepare_with(
            &fixture.client,
            SESSION,
            &Method::POST,
            "/ssh-keys",
            || async { Ok(Zeroizing::new(SECRET.into())) },
        )
        .await
        .unwrap()
        .unwrap();
        let response = prepared.request(Method::POST).send().await.unwrap();
        let error = prepared.finish(response).await.unwrap_err().to_string();
        assert!(error.contains("password is incorrect"));
        assert!(!error.contains("arbitrary gateway text"));
        assert!(!error.contains(SECRET));
        assert_eq!(fixture.records.lock().unwrap().len(), 2);
    }
}

#[tokio::test]
async fn status_and_password_mutations_do_not_follow_redirects() {
    let sink = fixture(StatusCode::OK, "{\"enabled\":true}", StatusCode::OK).await;
    let sink_url = format!("{}/stolen", sink.client.base_url);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new().fallback(move || {
        let sink_url = sink_url.clone();
        async move {
            (
                StatusCode::TEMPORARY_REDIRECT,
                [("location", sink_url)],
                "redirect",
            )
        }
    });
    let task = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let mut client = sink.client.clone();
    client.base_url = url.clone();
    assert!(matches!(
        prepare_with(&client, SESSION, &Method::POST, "/ssh-keys", || async {
            panic!("redirect must not prompt")
        })
        .await,
        Err(KeyPasswordError::StatusRejected {
            status: StatusCode::TEMPORARY_REDIRECT,
            ..
        })
    ));
    let mut prepared = prepare_with(
        &sink.client,
        SESSION,
        &Method::POST,
        "/ssh-keys",
        || async { Ok(Zeroizing::new(SECRET.into())) },
    )
    .await
    .unwrap()
    .unwrap();
    prepared.endpoint = format!("{url}/ssh-keys");
    let response = prepared.request(Method::POST).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(prepared.finish(response).await.is_err());
    assert_eq!(sink.records.lock().unwrap().len(), 1); // status only, no redirect target
    task.abort();
}

/// Drive the real four command entry points against an in-process gateway.
/// Invoked only by tests/key_password_pty.py, never contacts external services.
#[tokio::test]
#[ignore = "requires an isolated PTY"]
async fn terminal_command_driver() {
    use sequoia_openpgp::{cert::CertBuilder, serialize::SerializeInto};
    let scenario = std::env::var("CAUTION_KEY_PASSWORD_TEST").unwrap();
    let (operation, mode) = scenario.split_once(':').unwrap();
    let records: Records = Arc::default();
    let captured = records.clone();
    let reject = mode == "qr_reject";
    let router = Router::new().fallback(move |request: Request<Body>| {
        let records = captured.clone();
        async move {
            let (parts, body) = request.into_parts();
            let bytes = axum::body::to_bytes(body, 65536).await.unwrap();
            let path = parts.uri.path();
            let reply = match (parts.method.as_str(), path) {
                ("GET", "/password/status") => {
                    assert_eq!(parts.headers["x-session-id"], SESSION);
                    serde_json::json!({"enabled": true})
                }
                ("GET", "/ssh-keys") => serde_json::json!({"keys": []}),
                ("GET", "/pgp-keys") => serde_json::json!({"keys": [{
                    "id":"12345678-1234-1234-1234-123456789012",
                    "name":"fixture", "fingerprint":"0123456789ABCDEF0123456789ABCDEF01234567"
                }]}),
                ("POST", "/auth/qr-sign/begin") => {
                    let challenge: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(challenge.as_object().unwrap().len(), 4);
                    assert!(challenge.get("password").is_none());
                    assert!(!String::from_utf8_lossy(&bytes).contains(SECRET));
                    assert!(!String::from_utf8_lossy(&bytes).contains(&STANDARD.encode(SECRET)));
                    serde_json::json!({"challenge_id":"fixture-challenge", "token":"fixture-qr", "url":"https://example.invalid/fixture-approval", "expires_at":"2999-01-01T00:00:00Z"})
                }
                ("GET", "/auth/qr-sign/status") => serde_json::json!({"status":"completed", "fido2_response":"fixture-assertion", "challenge_id":"fixture-challenge"}),
                _ => serde_json::json!({"fingerprint":"fixture-added-fingerprint"}),
            };
            let is_mutation = matches!(parts.method, Method::POST | Method::DELETE)
                && (path.starts_with("/ssh-keys") || path.starts_with("/pgp-keys"));
            if is_mutation {
                assert_eq!(parts.headers["x-account-password"], STANDARD.encode(SECRET));
                assert_eq!(parts.headers["x-fido2-response"], "fixture-assertion");
                assert!(!String::from_utf8_lossy(&bytes).contains(SECRET));
            } else {
                assert!(!parts.headers.contains_key("x-account-password"));
            }
            let status = if path == "/auth/sign-request" {
                let challenge: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(challenge.as_object().unwrap().len(), 3);
                StatusCode::UNAUTHORIZED // stop before requiring real USB hardware
            } else if reject && is_mutation {
                StatusCode::FORBIDDEN
            } else { StatusCode::OK };
            records.lock().unwrap().push((parts.method, parts.uri.to_string(), parts.headers, bytes.to_vec()));
            (status, axum::Json(if reject && is_mutation { serde_json::json!({"error":"password_invalid"}) } else { reply })).into_response()
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    let directory = tempfile::tempdir().unwrap();
    let client = ApiClient {
        base_url,
        client: reqwest::Client::new(),
        config_path: directory.path().join("config.json"),
        deployment_path: None,
        verbose: true,
        qr: mode.starts_with("qr"),
        access_token: None,
        workdir: None,
    };
    client
        .save_config(SESSION.into(), "2999-01-01T00:00:00Z".into())
        .unwrap();
    let result: Result<(), BoxError> = match operation {
        "ssh_add" => crate::ssh_keys::add(
            &client,
            None,
            false,
            Some("ssh-ed25519 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8= fixture".into()),
            Some("fixture".into()),
        )
        .await
        .map_err(Into::into),
        "ssh_remove" => crate::ssh_keys::remove(&client, "SHA256:a/b")
            .await
            .map_err(Into::into),
        "pgp_add" => {
            let (cert, _) = CertBuilder::new()
                .add_userid("fixture@example.invalid")
                .generate()
                .unwrap();
            let path = directory.path().join("fixture.asc");
            std::fs::write(&path, cert.armored().to_vec().unwrap()).unwrap();
            crate::pgp_keys::add(&client, path, Some("fixture".into()))
                .await
                .map_err(Into::into)
        }
        "pgp_remove" => {
            crate::pgp_keys::remove(&client, "0123456789ABCDEF0123456789ABCDEF01234567")
                .await
                .map_err(Into::into)
        }
        _ => panic!("unknown operation"),
    };
    assert!(!crossterm::terminal::is_raw_mode_enabled().unwrap());
    assert_eq!(result.is_ok(), mode == "qr", "{scenario}");
    let records = records.lock().unwrap();
    let relevant: Vec<_> = records
        .iter()
        .filter(|r| !matches!(r.1.as_str(), "/ssh-keys" | "/pgp-keys") || r.0 != Method::GET)
        .collect();
    assert_eq!(relevant[0].1, "/password/status");
    if mode == "cancel" {
        assert_eq!(
            relevant.len(),
            1,
            "cancelled input must not request a signature"
        );
    } else if mode == "native" {
        assert_eq!(relevant.len(), 2);
        assert_eq!(relevant[1].1, "/auth/sign-request");
    } else {
        assert_eq!(relevant.len(), 4, "no retry allowed");
        assert_eq!(relevant[1].1, "/auth/qr-sign/begin");
        assert_eq!(relevant[2].1, "/auth/qr-sign/status?token=fixture-qr");
        let challenge: serde_json::Value = serde_json::from_slice(&relevant[1].3).unwrap();
        let final_body = &relevant[3].3;
        assert_eq!(
            challenge["body_hash"],
            hex::encode(sha2::Sha256::digest(final_body))
        );
        assert_eq!(
            challenge["body"],
            String::from_utf8_lossy(final_body).as_ref()
        );
    }
    server.abort();
    eprintln!("command checked; terminal restored");
}

#[tokio::test]
async fn normalized_fingerprints_cannot_send_passwords_to_other_routes() {
    let fixture = fixture(StatusCode::OK, "{\"enabled\":true}", StatusCode::OK).await;
    for path in [
        "/ssh-keys/.",
        "/ssh-keys/..",
        "/ssh-keys/%2e%2e",
        "/ssh-keys/.%2E",
        "/ssh-keys/a\\..\\..",
        "/ssh-keys/..\\pgp-keys\\victim",
    ] {
        assert!(
            matches!(
                prepare_with(&fixture.client, SESSION, &Method::DELETE, path, || async {
                    panic!("invalid effective route must not prompt")
                })
                .await,
                Err(KeyPasswordError::InvalidEndpoint { .. })
            ),
            "{path}"
        );
    }
    assert!(fixture.records.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_gateway_base_path_is_preserved_without_normalizing_the_key_path() {
    let mut fixture = fixture(StatusCode::NOT_FOUND, "old gateway", StatusCode::OK).await;
    fixture.client.base_url.push_str("/gateway");
    let prepared = prepare_with(
        &fixture.client,
        SESSION,
        &Method::DELETE,
        "/ssh-keys/a%2Fb",
        || async { panic!("old gateway must not prompt") },
    )
    .await
    .unwrap()
    .unwrap();
    let request = prepared.request(Method::DELETE).build().unwrap();
    assert_eq!(request.url().path(), "/gateway/ssh-keys/a%2Fb");
    assert!(!request.headers().contains_key("x-account-password"));
    assert_eq!(
        fixture.records.lock().unwrap()[0].1,
        "/gateway/password/status"
    );
}
