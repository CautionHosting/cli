// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use base64::{Engine as _, engine::general_purpose::STANDARD};
use coset::{CborSerializable, CoseSign1Builder};
use serde_cbor::Value;
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    process::Command,
};

#[path = "support/http_fixture.rs"]
mod http_fixture;

// A parseable but unsigned response is sufficient to reach local source staging.
async fn missing_checkout(repo: Option<&str>, verbose: bool) -> (String, String) {
    let pcrs = (0..3)
        .map(|i| (Value::Integer(i), Value::Bytes(vec![1; 48])))
        .collect();
    let payload = Value::Map([(Value::Text("pcrs".into()), Value::Map(pcrs))].into());
    let document = CoseSign1Builder::new()
        .payload(serde_cbor::to_vec(&payload).unwrap())
        .build()
        .to_vec()
        .unwrap();
    let mut body = json!({"document": STANDARD.encode(document)});
    if let Some(repo) = repo {
        body["manifest"] = json!({
            "version":"1.0", "powered_by":"https://caution.co",
            "app_source":{"urls":[repo],"commit":"aa".repeat(20)},
            "framework_source":{"type":"git_archive","url":"https://example.org/framework.tar.gz","commit":"bb".repeat(20)},
            "enclave_source":{"type":"git_archive","urls":["https://example.org/enclave.tar.gz"],"commit":"cc".repeat(20)}
        });
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/attestation", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let headers = http_fixture::read_headers_async(&mut socket).await.unwrap();
        let headers = String::from_utf8(headers).unwrap().to_ascii_lowercase();
        assert!(headers.starts_with("post /attestation "));
        let size: usize = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .unwrap()
            .parse()
            .unwrap();
        assert!(size < 4096);
        socket.read_exact(&mut vec![0; size]).await.unwrap();
        let body = body.to_string();
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
    });
    let root = tempfile::tempdir().unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_caution"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", root.path())
        .env("XDG_CONFIG_HOME", root.path())
        .env("GIT_CEILING_DIRECTORIES", root.path().parent().unwrap())
        .env("CAUTION_NO_UPDATE_CHECK", "1")
        .env("CAUTION_ACCEPT_ENV_RISK", "1")
        .current_dir(root.path())
        .args(["verify", "--attestation-url", &url])
        .kill_on_drop(true);
    if verbose {
        cmd.arg("--verbose");
    }
    let output = tokio::time::timeout(Duration::from_secs(15), cmd.output())
        .await
        .unwrap()
        .unwrap();
    assert!(!output.status.success());
    assert!(!root.path().join(".caution/trusted_hashes.json").exists());
    let stderr = String::from_utf8(output.stderr).unwrap();
    let prefix = if verbose { "Caused by" } else { "Error" };
    assert!(
        stderr.contains(&format!(
            "{prefix}: Application source code required for verification."
        )),
        "{stderr}"
    );
    server.await.unwrap();
    (url, stderr)
}

#[tokio::test]
async fn verify_explains_source_requirement_and_labels_the_unsigned_suggestion() {
    let repo = "https://git.example.org/public/app.git";
    let (endpoint, text) = missing_checkout(Some(repo), false).await;
    assert!(text.contains("independently rebuilds"));
    assert!(text.contains("application's Git repository"));
    assert!(text.contains("--from-tarball"));
    assert!(text.contains("unsigned manifest suggests an unverified repository"));
    assert!(text.contains(&format!(
        "caution verify --attestation-url {endpoint} --app-source-url {repo}"
    )));
    assert!(!text.contains("fatal: not a git repository"));
}

#[tokio::test]
async fn verify_does_not_recommend_unusable_or_unsafe_commands() {
    let (_, text) = missing_checkout(None, true).await;
    assert!(text.contains("fatal: not a git repository"));
    assert!(text.contains("--from-tarball"));
    assert!(!text.contains("--app-source-url"));
    let (_, text) =
        missing_checkout(Some("https://example.org/$(echo-not-a-command).git"), false).await;
    assert!(!text.contains("caution verify --attestation-url"));
    assert!(text.contains("--app-source-url with the Git URL of a repository you trust"));
}
