// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use axum::{Json, Router, routing::get};
use serde_json::json;
use std::{fs, path::Path, process::Stdio};
use tokio::process::Command;

const V2: &str = include_str!("fixtures/v2-bundle.json");

#[path = "support/hybrid.rs"]
mod hybrid;
#[path = "support/passkey_bundle.rs"]
#[cfg_attr(not(feature = "e2e-testing-unsafe"), allow(dead_code))]
mod passkey_bundle;

fn project() -> tempfile::TempDir {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join(".caution");
    fs::create_dir(&dir).unwrap();
    fs::write(work.path().join(".env"), "TOKEN=test-value\n").unwrap();
    fs::write(dir.join("quorum-bundle.json"), V2).unwrap();
    let pcr = "ab".repeat(48);
    fs::write(
        dir.join("trusted_hashes.json"),
        json!({"pcr0":pcr,"pcr1":pcr,"pcr2":pcr}).to_string(),
    )
    .unwrap();
    fs::write(
        dir.join("keymaker-pcr-policy.json"),
        json!({"sets":[{"pcrs":{"0":pcr,"1":pcr,"2":pcr}}]}).to_string(),
    )
    .unwrap();
    work
}

fn command(bin: &Path, dir: &Path, url: &str) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(dir)
        .env_clear()
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("CAUTION_BACKEND_URL", url)
        .env("CAUTION_ACCESS_TOKEN", "mock-token")
        .stdin(Stdio::null());
    cmd
}

fn holder_keyrings() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let fixture: serde_json::Value = serde_json::from_str(V2).unwrap();
    let cert = fixture["data"]["keyring"][1]["Classical"]["cert"]
        .as_str()
        .unwrap();
    // Count and threshold checks precede duplicate certificate validation.
    for count in [64, 65] {
        fs::write(dir.path().join(format!("{count}.asc")), cert.repeat(count)).unwrap();
    }
    dir
}

#[tokio::test]
async fn quorum_init_without_holders_prints_examples_before_network() {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let bin = Path::new(env!("CARGO_BIN_EXE_caution"));
    let check_examples = |text: &str| {
        assert!(text.contains("--threshold 2 --holder"), "{text}");
        assert!(
            text.contains("--threshold 2 --keyring holders.asc"),
            "{text}"
        );
    };
    for args in [&[][..], &["--threshold", "2"][..]] {
        let mut cmd = command(bin, dir.path(), &url);
        cmd.args(["quorum", "init"]).args(args);
        let output = tokio::select! {
            output = cmd.output() => output.unwrap(),
            _ = listener.accept() => panic!("unexpected network call for {args:?}"),
        };
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains("no quorum holders specified"), "{stderr}");
        assert!(!stderr.contains("invalid quorum threshold"), "{stderr}");
        check_examples(&stderr);
    }

    let output = command(bin, dir.path(), &url)
        .args(["quorum", "init", "--help"])
        .output()
        .await
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    check_examples(&help);
    for removed in ["--from-org-users", "--caution-backed", "--from-members"] {
        assert!(!help.contains(removed), "{help}");
    }
}

#[tokio::test]
async fn quorum_init_removed_flags_suggest_holder_before_network() {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let bin = Path::new(env!("CARGO_BIN_EXE_caution"));
    for args in [
        &["--from-org-users", "alice"][..],
        &["--caution-backed"][..],
        &["--from-members", "alice"][..],
    ] {
        let mut cmd = command(bin, dir.path(), &url);
        cmd.args(["quorum", "init"]).args(args);
        let output = tokio::select! {
            output = cmd.output() => output.unwrap(),
            _ = listener.accept() => panic!("unexpected network call for {args:?}"),
        };
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{args:?} unexpectedly succeeded");
        assert!(stderr.contains(args[0]), "{stderr}");
        assert!(stderr.contains("--holder"), "{stderr}");
    }
}

#[tokio::test]
async fn quorum_init_malformed_holder_prints_example_before_network() {
    let dir = tempfile::tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let bin = Path::new(env!("CARGO_BIN_EXE_caution"));
    for holder in ["alice", "alice=pgp", "=webauthn"] {
        let mut cmd = command(bin, dir.path(), &url);
        cmd.args(["quorum", "init", "--holder", holder]);
        let output = tokio::select! {
            output = cmd.output() => output.unwrap(),
            _ = listener.accept() => panic!("unexpected network call for {holder:?}"),
        };
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains("--holder"), "{stderr}");
        assert!(stderr.contains("alice=external-pgp"), "{stderr}");
    }
}

#[tokio::test]
async fn hybrid_init_refuses_oversized_quorums_before_network() {
    let dir = holder_keyrings();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let holders: Vec<_> = (0..65)
        .flat_map(|i| ["--holder".to_owned(), format!("user{i}=external-pgp")])
        .collect();
    let holder_args: Vec<_> = holders.iter().map(String::as_str).collect();
    for direct in [false, true] {
        for args in [
            &["--max", "65", "missing.asc"][..],
            holder_args.as_slice(),
            &["65.asc"],
            &["--keyring", "64.asc", "--holder", "alice=external-pgp"],
        ] {
            let mut cmd = command(Path::new(env!("CARGO_BIN_EXE_caution")), dir.path(), &url);
            cmd.args(["quorum", "init", "--profile", "hybrid-required"])
                .args(args);
            if direct {
                cmd.args(["--keymaker-url", &url, "--no-upload"]);
            }
            let output = tokio::select! {
                output = cmd.output() => output.unwrap(),
                _ = listener.accept() => panic!("unexpected network call for {args:?}, direct={direct}"),
            };
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success());
            assert!(
                stderr.contains("hybrid-required bundles support at most 64 holders (got 65)"),
                "{stderr}"
            );
        }
    }
}

#[tokio::test]
async fn hybrid_64_and_classical_65_reach_threshold_validation() {
    let dir = holder_keyrings();
    let url = "http://127.0.0.1:1";
    for (profile, count) in [("hybrid-required", "64"), ("classical", "65")] {
        let output = command(Path::new(env!("CARGO_BIN_EXE_caution")), dir.path(), url)
            .env("CAUTION_NO_UPDATE_CHECK", "1")
            .args([
                "quorum",
                "init",
                &format!("{count}.asc"),
                "--profile",
                profile,
            ])
            .args(["--max", count, "--threshold", "66"])
            .args(["--keymaker-url", url, "--no-upload"])
            .output()
            .await
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(
            stderr.contains(&format!("got threshold=66, max={count}")),
            "{stderr}"
        );
        assert!(
            stderr
                .lines()
                .any(|line| line.contains("--threshold") && line.contains(count)),
            "{stderr}"
        );
    }
}

#[tokio::test]
async fn a_refused_bundle_id_is_escaped() {
    use axum::routing::post;
    let work = project();
    let fixture: serde_json::Value = serde_json::from_str(V2).unwrap();
    let cert = fixture["data"]["keyring"][1]["Classical"]["cert"]
        .as_str()
        .unwrap();
    fs::write(work.path().join("holders.asc"), cert).unwrap();
    // The proof is not evidence, so this CLI rejects what the Platform says it stored.
    let answer = json!({"id": "stored\u{1b}[2J\r\nid", "data": fixture});
    let app = Router::new().route(
        "/api/quorum-bundles/from-org-users",
        post(move || async move { Json(answer) }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let output = command(Path::new(env!("CARGO_BIN_EXE_caution")), work.path(), &url)
        .env("CAUTION_NO_UPDATE_CHECK", "1")
        .args(["quorum", "init", "--keyring", "holders.asc"])
        .output()
        .await
        .unwrap();
    server.abort();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
    assert!(
        stderr.contains(
            r"Platform stored bundle stored\u{1b}[2J\u{d}\u{a}id, but this CLI rejected it;"
        ),
        "{stderr}"
    );
}

// The pre-M2 binary calls the group "secret". Its send-shard path needs an
// application lookup before it reads the bundle. No destination is contacted.
#[tokio::test]
#[ignore = "requires CAUTION_OLD_CLI_BIN pointing to the pre-M2 523ff12 caution binary"]
async fn old_cli_rejects_v2_fixture() {
    let old = std::env::var_os("CAUTION_OLD_CLI_BIN").expect("set CAUTION_OLD_CLI_BIN");
    let old = fs::canonicalize(old).unwrap();
    let work = project();
    let app = Router::new().route("/api/resources/fixture",get(|| async {
        Json(json!({"id":"fixture","state":"running","provider_resource_id":"test","public_ip":"127.0.0.1"}))
    }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    for args in [
        &["secret", "encrypt"][..],
        &["secret", "inspect"],
        &["secret", "inspect", "--unverified"],
        &["secret", "upload"],
        &["secret", "send-shard", "--app", "fixture"],
        &[
            "secret",
            "import-legacy",
            "--bundle",
            ".caution/quorum-bundle.json",
            "--output",
            "import.json",
        ],
        &["quorum", "inspect"],
    ] {
        let result = command(&old, work.path(), &url)
            .args(args)
            .output()
            .await
            .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(!result.status.success(), "{args:?} unexpectedly succeeded");
        let expected = match (args[0], args[1]) {
            ("quorum", _) => "unrecognized subcommand",
            (_, "import-legacy") => "expected original unversioned V0 bundle",
            _ => "unknown variant `V2`",
        };
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
        assert!(!work.path().join(".caution/secrets").exists());
        assert!(!work.path().join("import.json").exists());
        assert!(!String::from_utf8_lossy(&result.stdout).contains("BEGIN PGP MESSAGE"));
    }
    server.abort();
}

#[tokio::test]
async fn unverified_v2_inspection_is_display_only() {
    let work = project();
    let mut envelope: serde_json::Value = serde_json::from_str(V2).unwrap();
    envelope["necroproof"] = json!([]);
    let path = work.path().join(".caution/quorum-bundle.json");
    fs::write(&path, envelope.to_string()).unwrap();
    let inspect = || {
        let mut cmd = command(
            Path::new(env!("CARGO_BIN_EXE_caution")),
            work.path(),
            "http://127.0.0.1:1",
        );
        cmd.args(["--verbose", "quorum", "inspect"]);
        cmd
    };
    let display = inspect().arg("--unverified").output().await.unwrap();
    let text = String::from_utf8_lossy(&display.stderr);
    assert!(display.status.success(), "{text}");
    assert!(text.contains("UNVERIFIED") && text.contains("hybrid-openpgp-v1"));
    assert!(text.contains("  Post-quantum  ") && text.contains("  Classical  "));
    assert!(text.contains("Bundle hash") && !text.contains("Proof verified"));
    assert!(!text.contains("does not check"), "{text}");
    assert!(!inspect().output().await.unwrap().status.success());
    assert_eq!(fs::read_to_string(path).unwrap(), envelope.to_string());
}

#[cfg(feature = "e2e-testing-unsafe")]
#[tokio::test]
async fn verified_v2_recipient_reaches_secret_encrypt_and_inspect() {
    use keymaker_models::generate_quorum::{GenerateQuorumBundle, GenerateQuorumResponse};
    use sequoia_openpgp::{Packet, PacketPile, parse::Parse};
    let work = project();
    let response: GenerateQuorumResponse = serde_json::from_str(V2).unwrap();
    let GenerateQuorumBundle::V2(bundle) = response.data else {
        panic!("V2 fixture")
    };
    for args in [
        ["secret", "encrypt"].as_slice(),
        &["quorum", "inspect", "--verbose"],
    ] {
        let result = command(
            Path::new(env!("CARGO_BIN_EXE_caution")),
            work.path(),
            "http://127.0.0.1:1",
        )
        .env("CAUTION_UNSAFE_KEY_SERVICE_E2E", "1")
        .args(args)
        .output()
        .await
        .unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(result.status.success(), "{args:?}: {stderr}");
        if args[1] == "inspect" {
            assert!(
                stderr.contains(&bundle.crypto_profile)
                    && stderr.contains(&bundle.minimum_share_transport),
                "{stderr}"
            );
            for key in bundle
                .keyring
                .iter()
                .map(|h| h.encryption_key())
                .chain([&bundle.application_key])
            {
                assert!(stderr.contains(&hex::encode(key.fingerprint())), "{stderr}");
            }
        }
    }
    let mut packets = PacketPile::from_file(work.path().join(".caution/secrets/TOKEN.asc"))
        .unwrap()
        .into_children();
    assert!(
        matches!(packets.next(), Some(Packet::PKESK(p)) if bundle.application_key.matches_pkesk(&p))
    );
    assert!(matches!(packets.next(), Some(Packet::SEIP(p)) if p.version()==1));
    assert!(packets.next().is_none());
}

#[cfg(feature = "e2e-testing-unsafe")]
mod pinning {
    use super::*;
    use axum::routing::post;
    use keymaker_models::generate_quorum::{
        GenerateQuorumBundle, GenerateQuorumResponse, deterministic_bundle_hash_v2,
        deterministic_necroproof_nonce_v2,
        v2::{ApplicationScope, Holder},
    };
    use sequoia_openpgp::{Cert, parse::Parse};
    use sha2::{Digest, Sha256};
    use std::{path::PathBuf, process::Output};
    use tokio::io::AsyncWriteExt;

    const URL: &str = "http://127.0.0.1:1";
    const BUNDLE: &str = ".caution/quorum-bundle.json";
    const INSPECT: &[&str] = &["quorum", "inspect"];
    const REPLACE: &[&str] = &["quorum", "trust", "--replace", BUNDLE];

    fn pins(dir: &Path, url: &str) -> PathBuf {
        let config = if cfg!(target_os = "macos") {
            "Library/Application Support"
        } else {
            "config"
        };
        dir.join(config)
            .join("caution-cli/services")
            .join(hex::encode(Sha256::digest(url.as_bytes())))
            .join("bundles.json")
    }

    async fn run(
        dir: &Path,
        url: &str,
        args: &[&str],
        answer: Option<&str>,
        success: bool,
    ) -> Output {
        let mut cmd = command(Path::new(env!("CARGO_BIN_EXE_caution")), dir, url);
        cmd.env("CAUTION_UNSAFE_KEY_SERVICE_E2E", "1")
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if answer.is_some() {
            cmd.stdin(Stdio::piped());
        }
        let mut child = cmd.spawn().unwrap();
        if let Some(input) = answer {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .await
                .unwrap();
        }
        let result = child.wait_with_output().await.unwrap();
        assert_eq!(
            result.status.success(),
            success,
            "{args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        result
    }

    // Same ID and keys, different authenticated scope and synthetic proof.
    fn replacement() -> GenerateQuorumResponse {
        let mut response: GenerateQuorumResponse = serde_json::from_str(V2).unwrap();
        let GenerateQuorumBundle::V2(bundle) = &mut response.data else {
            unreachable!()
        };
        bundle.application_scope = ApplicationScope::Organization {
            organization_id: [3; 16],
        };
        response.necroproof =
            deterministic_necroproof_nonce_v2(&deterministic_bundle_hash_v2(bundle)).to_vec();
        response
    }

    #[tokio::test]
    async fn encrypt_warns_only_for_selected_values_with_outer_whitespace() {
        let work = project();
        let dir = work.path();
        fs::write(
            dir.join(".env"),
            "LEADING=' private-one'\nTRAILING=\"private-two\t\"\nINSIDE='a b'\nSKIP=' c '\n",
        )
        .unwrap();
        let output = run(
            dir,
            URL,
            &["secret", "encrypt", "LEADING", "TRAILING", "INSIDE"],
            None,
            true,
        )
        .await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        for key in ["LEADING", "TRAILING"] {
            assert!(
                stderr
                    .lines()
                    .any(|line| line.contains(key) && line.contains("will be trimmed")),
                "{stderr}"
            );
            assert!(dir.join(format!(".caution/secrets/{key}.asc")).is_file());
        }
        assert_eq!(stderr.matches("will be trimmed").count(), 2, "{stderr}");
        assert!(!stderr.contains("private-"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("private-"));
    }

    #[tokio::test]
    async fn first_verify_pins() {
        let work = project();
        let dir = work.path();
        let path = pins(dir, URL);
        run(dir, URL, &["quorum", "inspect", "--unverified"], None, true).await;
        assert!(!path.exists());
        fs::write(dir.join(BUNDLE), include_str!("fixtures/imported-v0.json")).unwrap();
        let legacy = run(dir, URL, INSPECT, None, true).await;
        assert!(String::from_utf8_lossy(&legacy.stderr).contains("no Keymaker generation proof"));
        assert!(!path.exists());
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/v1-contract.json")).unwrap();
        let v1 = &fixture["quorum"];
        let nonce = hex::decode(v1["proof_nonce_hex"].as_str().unwrap()).unwrap();
        fs::write(
            dir.join(BUNDLE),
            json!({"data":v1["data"],"necroproof":nonce}).to_string(),
        )
        .unwrap();
        run(dir, URL, INSPECT, None, true).await;
        let v1_hash = v1["sha256"].as_str().unwrap();
        assert!(fs::read_to_string(&path).unwrap().contains(v1_hash));
        fs::write(dir.join(BUNDLE), V2).unwrap();
        run(dir, URL, &["secret", "encrypt"], None, true).await;
        let response: GenerateQuorumResponse = serde_json::from_str(V2).unwrap();
        let GenerateQuorumBundle::V2(bundle) = response.data else {
            unreachable!()
        };
        let saved = fs::read_to_string(&path).unwrap();
        assert!(saved.contains(v1_hash));
        assert!(saved.contains(&hex::encode(deterministic_bundle_hash_v2(&bundle))));
        run(dir, &format!("{URL}/"), INSPECT, None, true).await;
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);
        assert!(!dir.join(".caution/bundles.json").exists());
        fs::write(&path, "{").unwrap();
        run(dir, URL, INSPECT, None, false).await;
        assert_eq!(fs::read_to_string(path).unwrap(), "{");
    }

    enum Download {
        App,
        AppOtherFirst,
        AppOtherLast,
        Deployment,
    }

    async fn check_download(
        data: &str,
        target: Download,
        expected_error: &str,
        valid: bool,
    ) -> String {
        let deployment = matches!(target, Download::Deployment);
        let work = project();
        let dir = work.path();
        fs::remove_file(dir.join(BUNDLE)).unwrap();
        let app_id = uuid::Uuid::new_v4();
        let id = uuid::Uuid::new_v4().to_string();
        let trust = dir.join(format!(".caution/deployments/{id}"));
        fs::create_dir_all(&trust).unwrap();
        fs::copy(
            dir.join(".caution/trusted_hashes.json"),
            trust.join("trusted_hashes.json"),
        )
        .unwrap();
        let response: GenerateQuorumResponse = serde_json::from_str(V2).unwrap();
        let GenerateQuorumBundle::V2(bundle) = response.data else {
            unreachable!()
        };
        let hash = hex::encode(deterministic_bundle_hash_v2(&bundle));
        // Serve the literal envelope. A Value round trip would erase duplicate fields.
        let row = format!(r#"{{"bundle_hash":"{hash}","data":{data}}}"#);
        let other = r#"{"bundle_hash":"other","data":{"unsupported":true}}"#;
        let rows = match target {
            Download::App => row,
            Download::AppOtherFirst | Download::Deployment => format!("{other},{row}"),
            Download::AppOtherLast => format!("{row},{other}"),
        };
        let view = json!({
            "id": id, "app_id": app_id, "role": "candidate", "status": "running",
            "commit_sha": "b6e8c92", "public_ip": "127.0.0.1", "bundle_hash": hash,
            "tls_after_switch": false, "created_at": "2026-10-12T10:00:00Z",
        });
        let app = Router::new()
            .route(&format!("/api/resources/{app_id}"), get(move || async move {
                Json(json!({"id":app_id,"state":"running","provider_resource_id":"test","public_ip":"127.0.0.1"}))
            }))
            .route(&format!("/api/deployments/{id}"), get(move || async move { Json(view) }))
            .route("/api/quorum-bundles", get(move || async move { format!("[{rows}]") }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        // Stop positive controls at holder selection, before connecting to a destination.
        let app_id = app_id.to_string();
        let (flag, target) = if deployment {
            ("-d", &id)
        } else {
            ("--app", &app_id)
        };
        let result = run(
            dir,
            &url,
            &["quorum", "send-shard", flag, target, "--holder", "unknown"],
            None,
            false,
        )
        .await;
        server.abort();
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            !stderr.contains("Checking destination attestation"),
            "{stderr}"
        );
        assert_eq!(pins(dir, &url).exists(), valid, "{stderr}");
        assert!(stderr.contains(expected_error), "{stderr}");
        let download = dir.join(".caution/secrets/bundle.json");
        if valid && !deployment {
            assert_eq!(fs::read_to_string(download).unwrap(), data.trim());
        } else {
            assert!(!download.exists());
        }
        stderr.into_owned()
    }

    #[tokio::test]
    async fn app_download_requires_a_choice_before_pinning_or_saving() {
        for target in [Download::AppOtherLast, Download::AppOtherFirst] {
            check_download(V2, target, "specify -d or --bundle", false).await;
        }
    }

    #[tokio::test]
    async fn download_rejects_duplicate_field_before_pinning() {
        let duplicate = V2.replacen(r#""threshold": 2"#, r#""threshold": 1, "threshold": 2"#, 1);
        assert_ne!(duplicate, V2);
        let stderr = check_download(
            &duplicate,
            Download::App,
            "Failed to parse or verify the quorum bundle",
            false,
        )
        .await;
        assert!(stderr.contains("duplicate field `threshold`"), "{stderr}");
    }

    #[tokio::test]
    async fn deployment_download_rejects_duplicate_field_before_pinning() {
        let duplicate = V2.replacen(r#""threshold": 2"#, r#""threshold": 1, "threshold": 2"#, 1);
        assert_ne!(duplicate, V2);
        check_download(
            &duplicate,
            Download::Deployment,
            "cannot select the bundle",
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn deployment_download_rejects_wrong_content_before_pinning() {
        let changed = serde_json::to_string(&replacement()).unwrap();
        check_download(
            &changed,
            Download::Deployment,
            "cannot select the bundle",
            false,
        )
        .await;
    }

    #[tokio::test]
    async fn download_pins_only_the_matching_envelope() {
        for target in [Download::Deployment, Download::App] {
            check_download(V2, target, "Unable to select share holder", true).await;
        }
    }

    #[tokio::test]
    async fn replaced_bundle_refused_everywhere() {
        let work = project();
        let dir = work.path();
        let changed = replacement();
        let GenerateQuorumBundle::V2(bundle) = &changed.data else {
            unreachable!()
        };
        let [
            Holder::Hybrid { cert: hybrid, .. },
            Holder::Classical {
                cert: classical, ..
            },
        ] = bundle.keyring.as_slice()
        else {
            unreachable!()
        };
        let fingerprint = Cert::from_bytes(classical).unwrap().fingerprint().to_hex();
        fs::write(dir.join("holders.asc"), format!("{hybrid}\n{classical}")).unwrap();
        let stored = json!({"data":changed,"id":"stored"});
        let download = stored.clone();
        let app = Router::new()
            .route("/api/resources/fixture",get(||async{
                Json(json!({"id":"fixture","state":"running","provider_resource_id":"test","public_ip":"127.0.0.1"}))
            }))
            .route("/api/access-tokens/me",get(||async{
                Json(json!({"organization_id":uuid::Uuid::from_bytes([3;16])}))
            }))
            .route("/api/quorum-bundles/from-org-users",post(move ||async move {Json(stored)}))
            .route("/api/quorum-bundles",get(move ||async move {Json(vec![download])}));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        run(dir, &url, INSPECT, None, true).await;
        fs::write(dir.join(BUNDLE), serde_json::to_vec(&changed).unwrap()).unwrap();
        for args in [
            &["secret", "encrypt"][..],
            INSPECT,
            &["quorum", "inspect", "--unverified"],
            &["secret", "upload"],
            &["secret", "send-shard", "--app", "fixture"],
            &[
                "quorum",
                "init",
                "--profile",
                "hybrid-required",
                "--keyring",
                "holders.asc",
                "--threshold",
                "2",
                "--classical-holder",
                &fingerprint,
            ],
        ] {
            if args[1] == "init" {
                fs::write(dir.join(BUNDLE), V2).unwrap();
            }
            let result = run(dir, &url, args, None, false).await;
            let stderr = String::from_utf8_lossy(&result.stderr);
            assert!(
                stderr.contains("quorum trust --replace"),
                "{args:?}: {stderr}"
            );
            assert!(!dir.join(".caution/secrets").exists());
        }
        assert_eq!(fs::read_to_string(dir.join(BUNDLE)).unwrap(), V2);
        fs::remove_file(dir.join(BUNDLE)).unwrap();
        let result = run(
            dir,
            &url,
            &["secret", "send-shard", "--app", "fixture"],
            None,
            false,
        )
        .await;
        assert!(String::from_utf8_lossy(&result.stderr).contains("quorum trust --replace"));
        assert!(!dir.join(".caution/secrets/bundle.json").exists());
        server.abort();
    }

    #[tokio::test]
    async fn explicit_replace_updates_pin() {
        let work = project();
        let dir = work.path();
        let path = pins(dir, URL);
        run(dir, URL, REPLACE, Some("y\n"), false).await;
        assert!(!path.exists());
        run(dir, URL, INSPECT, None, true).await;
        let old = fs::read(&path).unwrap();
        let mut bad = replacement();
        bad.necroproof[0] ^= 1;
        fs::write(dir.join(BUNDLE), serde_json::to_vec(&bad).unwrap()).unwrap();
        run(dir, URL, REPLACE, Some("y\n"), false).await;
        assert_eq!(fs::read(&path).unwrap(), old);
        fs::write(
            dir.join(BUNDLE),
            serde_json::to_vec(&replacement()).unwrap(),
        )
        .unwrap();
        run(dir, URL, REPLACE, Some("n\n"), false).await;
        run(dir, URL, REPLACE, None, false).await;
        assert_eq!(fs::read(&path).unwrap(), old);
        run(dir, URL, REPLACE, Some("y\n"), true).await;
        run(dir, URL, INSPECT, None, true).await;
        assert_ne!(fs::read(&path).unwrap(), old);
        assert!(
            fs::read_dir(path.parent().unwrap())
                .unwrap()
                .flatten()
                .any(
                    |file| file.file_name().to_string_lossy().starts_with("previous-")
                        && fs::read(file.path()).unwrap() == old
                )
        );
        fs::write(dir.join(BUNDLE), V2).unwrap();
        run(dir, URL, INSPECT, None, false).await;
        run(dir, "http://127.0.0.1:2", INSPECT, None, true).await;
    }
}

/// Bundles with passkey holders, created against a mock Platform.
mod passkey_creation {
    use super::{hybrid::hybrid_cert, passkey_bundle::*, *};
    use axum::{http::StatusCode, routing::post};
    use sequoia_openpgp::Cert;
    use std::{
        process::Output,
        sync::{Arc, Mutex},
    };

    fn passkey_member(name: &str) -> serde_json::Value {
        json!({"user_id": uuid::Uuid::new_v4(), "username": name, "pgp_keys": [],
            "webauthn_credentials": 2, "webauthn_uv_credentials": 1})
    }

    fn pgp_member(name: &str, cert: &Cert) -> serde_json::Value {
        json!({"user_id": uuid::Uuid::new_v4(), "username": name, "pgp_keys": [{
                "id": uuid::Uuid::new_v4(), "fingerprint": cert.fingerprint().to_hex(),
                "public_key": armor(cert)}],
            "webauthn_credentials": 0, "webauthn_uv_credentials": 0})
    }

    struct Run {
        work: tempfile::TempDir,
        output: Output,
        /// Bodies of the requests to generate a bundle, on the Platform or on a direct Keymaker.
        requests: Vec<serde_json::Value>,
    }

    impl Run {
        fn stderr(&self) -> String {
            String::from_utf8_lossy(&self.output.stderr).into_owned()
        }
        fn saved(&self) -> Option<String> {
            fs::read_to_string(self.work.path().join(".caution/quorum-bundle.json")).ok()
        }
    }

    /// `quorum init --profile hybrid-required` with these arguments. `DIRECT` stands for the
    /// mock's own URL.
    async fn init(
        members: &[serde_json::Value],
        args: &[&str],
        (status, answer): (StatusCode, serde_json::Value),
    ) -> Run {
        let work = project();
        fs::remove_file(work.path().join(".caution/quorum-bundle.json")).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let members = json!(members);
        let generate = || {
            let (requests, answer) = (requests.clone(), answer.clone());
            post(move |Json(body): Json<serde_json::Value>| async move {
                requests.lock().unwrap().push(body);
                (status, Json(answer))
            })
        };
        let app = Router::new()
            .route(
                "/api/access-tokens/me",
                get(|| async {
                    Json(json!({"organization_id": uuid::Uuid::from_bytes(ORGANIZATION)}))
                }),
            )
            .route(
                "/api/quorum-bundles/participants",
                get(move || async move { Json(members) }),
            )
            .route("/api/quorum-bundles/from-org-users", generate())
            .route("/generate_quorum", generate());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let output = command(Path::new(env!("CARGO_BIN_EXE_caution")), work.path(), &url)
            .env("CAUTION_NO_UPDATE_CHECK", "1")
            .env("CAUTION_UNSAFE_KEY_SERVICE_E2E", "1")
            .args(["quorum", "init", "--profile", "hybrid-required"])
            .args(
                args.iter()
                    .map(|arg| if *arg == "DIRECT" { &url } else { *arg }),
            )
            .output()
            .await
            .unwrap();
        server.abort();
        let requests = requests.lock().unwrap().clone();
        Run {
            work,
            output,
            requests,
        }
    }

    #[tokio::test]
    async fn platform_refusal_reaches_the_user_unchanged() {
        let text = "post-quantum bundles with passkey holders are not enabled on this platform";
        let run = init(
            &[passkey_member("alice")],
            &["--holder", "alice=webauthn"],
            (StatusCode::FORBIDDEN, json!({"error": text})),
        )
        .await;
        let stderr = run.stderr();
        assert!(!run.output.status.success());
        assert!(
            stderr.contains("HTTP 403") && stderr.contains(text),
            "{stderr}"
        );
        assert_eq!(run.requests.len(), 1);
        let body = &run.requests[0];
        assert_eq!(body["profile"], "hybrid_required");
        assert_eq!(body["allow_caution_backed_keys"], true);
        assert_eq!(body["participants"][0]["key_source"], "caution_backed_pgp");
        assert_eq!(body["pgp_certificates"], json!([]));
        assert!(body.get("classical_holders").is_none());
        assert_eq!(run.saved(), None);
    }

    #[tokio::test]
    async fn direct_keymaker_refuses_passkey_holders() {
        let cert = hybrid_cert(1);
        let run = init(
            &[passkey_member("alice"), pgp_member("bob", &cert)],
            &[
                "--holder",
                "bob=external-pgp",
                "--holder",
                "alice=webauthn",
                "--keymaker-url",
                "DIRECT",
                "--no-upload",
            ],
            (StatusCode::OK, json!({})),
        )
        .await;
        let stderr = run.stderr();
        assert!(!run.output.status.success());
        assert!(
            stderr.contains("WebAuthn holders require hosted Keymaker."),
            "{stderr}"
        );
        assert!(run.requests.is_empty());
    }

    #[tokio::test]
    async fn preflight_counts_the_whole_quorum() {
        let card = hybrid_cert(0);
        let card_fp = card.fingerprint().to_hex();
        let hybrid = hybrid_cert(1);
        let members = [
            pgp_member("alice", &card),
            pgp_member("bob", &hybrid),
            pgp_member("erin", &hybrid),
            passkey_member("carol"),
            passkey_member("dave"),
        ];
        let card_and_passkeys = [
            "--holder",
            "alice=external-pgp",
            "--holder",
            "carol=webauthn",
            "--holder",
            "dave=webauthn",
            "--classical-holder",
            &card_fp,
        ];
        let twice = [
            "--holder",
            "bob=external-pgp",
            "--holder",
            "carol=webauthn",
            "--holder",
            "erin=external-pgp",
        ];
        for (holders, threshold, expected) in [
            (
                &card_and_passkeys[..],
                "1",
                Some("classical holder count 1 must be less than threshold 1"),
            ),
            (&card_and_passkeys[..], "2", None),
            (&card_and_passkeys[..], "3", None),
            (
                &card_and_passkeys[..],
                "4",
                Some("Set --threshold between 1 and 3"),
            ),
            (&twice[..], "3", Some("duplicate holder certificate")),
        ] {
            let mut args = holders.to_vec();
            args.extend(["--threshold", threshold]);
            let answer = (StatusCode::FORBIDDEN, json!({"error": "stop here"}));
            let run = init(&members, &args, answer).await;
            let stderr = run.stderr();
            assert!(!run.output.status.success());
            assert_eq!(
                run.requests.len(),
                usize::from(expected.is_none()),
                "{stderr}"
            );
            assert!(stderr.contains(expected.unwrap_or("stop here")), "{stderr}");
        }
    }

    #[cfg(feature = "e2e-testing-unsafe")]
    mod verified {
        use super::*;
        use keymaker_models::generate_quorum::v2::{ApplicationScope, Holder};

        const PASSKEY: &str = "Passkey (post-quantum share)";
        const APPROVALS: &str = "Passkey approvals use P-256, which is not post-quantum: an attacker who breaks it could forge an approval.";

        fn stored(
            data: keymaker_models::generate_quorum::v2::GenerateQuorumResponse,
        ) -> (StatusCode, serde_json::Value) {
            let answer = json!({"id": "stored-id", "data": proofed(data)});
            (StatusCode::OK, answer)
        }

        #[tokio::test]
        async fn passkey_only_bundle_is_created_and_inspected() {
            let data = bundle(
                vec![passkey(&hybrid_cert(1), 2), passkey(&hybrid_cert(1), 2)],
                2,
            );
            let run = init(
                &[passkey_member("alice"), passkey_member("bob")],
                &[
                    "--holder",
                    "alice=webauthn",
                    "--holder",
                    "bob=webauthn",
                    "--threshold",
                    "2",
                ],
                stored(data),
            )
            .await;
            let stderr = run.stderr();
            assert!(run.output.status.success(), "{stderr}");
            // Once per holder in the plan, and once per holder in the created bundle.
            assert_eq!(stderr.matches(PASSKEY).count(), 4, "{stderr}");
            assert!(!stderr.contains("Classical"), "{stderr}");
            assert!(
                stderr.contains("For stored shares, an attacker who breaks every classical key still needs 2 of the post-quantum shares."),
                "{stderr}"
            );
            assert!(stderr.contains(APPROVALS), "{stderr}");
            assert!(
                stderr.contains(&format!(
                    "Key-service generation 2, as stated in the bundle. {UNCHECKED}"
                )),
                "{stderr}"
            );
            assert!(run.saved().unwrap().contains("service_generation"));

            let inspect = command(
                Path::new(env!("CARGO_BIN_EXE_caution")),
                run.work.path(),
                "http://127.0.0.1:1",
            )
            .env("CAUTION_UNSAFE_KEY_SERVICE_E2E", "1")
            .args(["quorum", "inspect"])
            .output()
            .await
            .unwrap();
            let text = String::from_utf8_lossy(&inspect.stderr);
            assert!(inspect.status.success(), "{text}");
            assert!(text.contains("2 of 2 holders required"), "{text}");
            assert_eq!(text.matches("Passkey (any of 2)").count(), 2, "{text}");
            assert!(
                text.contains("Not checked: whose passkeys the bundle lists"),
                "{text}"
            );
            assert!(!text.contains("Classical"), "{text}");
        }

        #[tokio::test]
        async fn mixed_bundle_keeps_the_requested_order() {
            let (hybrid, card) = (hybrid_cert(1), hybrid_cert(0));
            let card_fp = card.fingerprint().to_hex();
            let data = bundle(
                vec![pgp(&card), passkey(&hybrid_cert(1), 7), pgp(&hybrid)],
                2,
            );
            let run = init(
                &[
                    pgp_member("alice", &hybrid),
                    passkey_member("bob"),
                    pgp_member("carol", &card),
                ],
                &[
                    "--holder",
                    "carol=external-pgp",
                    "--holder",
                    "bob=webauthn",
                    "--holder",
                    "alice=external-pgp",
                    "--threshold",
                    "2",
                    "--classical-holder",
                    &card_fp,
                ],
                stored(data),
            )
            .await;
            let stderr = run.stderr();
            assert!(run.output.status.success(), "{stderr}");
            assert_eq!(stderr.matches(PASSKEY).count(), 2, "{stderr}");
            assert_eq!(
                stderr.matches("Classical storage subkey").count(),
                1,
                "{stderr}"
            );
            assert_eq!(
                stderr.matches("Hybrid storage subkey").count(),
                1,
                "{stderr}"
            );
            assert!(
                stderr.contains("For stored shares, an attacker who breaks every classical key still needs 1 of the post-quantum shares."),
                "{stderr}"
            );
            assert!(stderr.contains(APPROVALS), "{stderr}");
            assert!(stderr.contains("Key-service generation 7"), "{stderr}");
        }

        /// The Platform's answer is proofed, but it is not the quorum that was asked for.
        #[tokio::test]
        async fn a_different_quorum_is_refused() {
            let alice = hybrid_cert(1);
            let other = hybrid_cert(1);
            let web = || passkey(&hybrid_cert(1), 2);
            let good = || vec![pgp(&alice), web(), web()];
            let scoped = |scope| {
                let mut data = bundle(good(), 2);
                data.application_scope = scope;
                data
            };
            for (name, data, accepted) in [
                ("as requested", bundle(good(), 2), true),
                (
                    "PGP holder instead of a passkey",
                    bundle(vec![pgp(&alice), pgp(&other), web()], 2),
                    false,
                ),
                (
                    "passkey instead of the PGP holder",
                    bundle(vec![web(), web(), web()], 2),
                    false,
                ),
                (
                    "PGP certificate as a passkey",
                    bundle(vec![passkey(&alice, 2), web(), web()], 2),
                    false,
                ),
                (
                    "another PGP holder",
                    bundle(vec![pgp(&other), web(), web()], 2),
                    false,
                ),
                (
                    "another order",
                    bundle(vec![web(), pgp(&alice), web()], 2),
                    false,
                ),
                (
                    "two generations",
                    bundle(vec![pgp(&alice), web(), passkey(&other, 3)], 2),
                    false,
                ),
                ("another threshold", bundle(good(), 3), false),
                ("fewer holders", bundle(vec![pgp(&alice), web()], 2), false),
                (
                    "more holders",
                    bundle(vec![pgp(&alice), web(), web(), web()], 2),
                    false,
                ),
                ("standalone", scoped(ApplicationScope::Standalone), false),
                (
                    "another organization",
                    scoped(ApplicationScope::Organization {
                        organization_id: [4; 16],
                    }),
                    false,
                ),
            ] {
                assert!(
                    data.keyring
                        .iter()
                        .any(|h| matches!(h, Holder::WebAuthn { .. }))
                );
                let run = init(
                    &[
                        pgp_member("alice", &alice),
                        passkey_member("bob"),
                        passkey_member("carol"),
                    ],
                    &[
                        "--holder",
                        "alice=external-pgp",
                        "--holder",
                        "bob=webauthn",
                        "--holder",
                        "carol=webauthn",
                        "--threshold",
                        "2",
                    ],
                    stored(data),
                )
                .await;
                let stderr = run.stderr();
                assert_eq!(run.output.status.success(), accepted, "{name}: {stderr}");
                assert_eq!(run.saved().is_some(), accepted, "{name}: {stderr}");
                assert_eq!(
                    stderr.contains("differ from selection")
                        || stderr.contains("does not match the requested quorum"),
                    !accepted,
                    "{name}: {stderr}"
                );
                assert_eq!(
                    stderr.contains("Platform stored bundle stored-id, but this CLI rejected it"),
                    !accepted,
                    "{name}: {stderr}"
                );
            }
        }
    }
}

const UNCHECKED: &str = "This CLI does not check the key-service generation, that the key service issued the passkey holders' certificates, or whose passkey credentials the bundle lists.";
const V2_PASSKEY: &str = include_str!("fixtures/v2-passkey-bundle.json");

/// Writes `fixtures/v2-passkey-bundle.json`; see `fixtures/README.md`.
#[test]
#[ignore = "regenerates a fixture"]
fn write_v2_passkey_fixture() {
    use passkey_bundle::*;
    let holders = vec![
        passkey(&hybrid::hybrid_cert(1), 2),
        pgp(&hybrid::hybrid_cert(1)),
        pgp(&hybrid::hybrid_cert(0)),
    ];
    let text = serde_json::to_string_pretty(&proofed(bundle(holders, 2))).unwrap();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v2-passkey-bundle.json");
    fs::write(path, text + "\n").unwrap();
}

#[tokio::test]
async fn inspection_lists_v2_passkey_holders() {
    let work = project();
    fs::write(work.path().join(".caution/quorum-bundle.json"), V2_PASSKEY).unwrap();
    let inspect = async |verbose: &[&str]| {
        let output = command(
            Path::new(env!("CARGO_BIN_EXE_caution")),
            work.path(),
            "http://127.0.0.1:1",
        )
        .args(verbose)
        .args(["quorum", "inspect", "--unverified"])
        .output()
        .await
        .unwrap();
        let text = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{text}");
        // The number of credentials, never the credentials.
        assert!(!text.contains("synthetic credential"), "{text}");
        text
    };

    let text = inspect(&[]).await;
    assert!(text.contains("Profile    Post-quantum\nQuorum     2 of 3 holders required"));
    let table: Vec<Vec<_>> = text
        .lines()
        .skip_while(|line| !line.starts_with("HOLDER"))
        .take(4)
        .map(|line| {
            line.split("  ")
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .collect()
        })
        .collect();
    let columns: Vec<_> = table.iter().map(|row| row[..3].to_vec()).collect();
    assert_eq!(
        columns,
        [
            ["HOLDER", "APPROVES WITH", "SHARE"],
            ["Holder 1", "Passkey (any of 2)", "Post-quantum"],
            ["Holder 2", "External PGP", "Post-quantum"],
            ["Holder 3", "External PGP", "Classical"],
        ],
        "{text}"
    );
    // Nothing in an unverified bundle is checked, so no single gap is named.
    assert!(!text.contains("Not checked"), "{text}");
    for detail in [UNCHECKED, "algorithm 35", "generation", "hybrid-openpgp-v1"] {
        assert!(!text.contains(detail), "{detail}: {text}");
    }

    let text = inspect(&["--verbose"]).await;
    assert!(!text.contains("ot check"), "{text}");
    let key = |holder: &str| {
        let name = format!("  Key of {holder}");
        text.lines().find(|line| line.starts_with(&name)).unwrap()
    };
    assert!(key("Holder 1").contains("(algorithm 35)"), "{text}");
    assert!(
        key("Holder 1").ends_with(" · key service generation 2"),
        "{text}"
    );
    for holder in ["Holder 2", "Holder 3"] {
        assert!(!key(holder).contains("generation"), "{text}");
    }
}
