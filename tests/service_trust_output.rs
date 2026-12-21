// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Saved hosted-service output must be offline, unambiguous and read-only.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpListener,
    process::Command,
};

struct Fixture {
    root: TempDir,
    listener: TcpListener,
    platform: String,
    record_path: PathBuf,
}

impl Fixture {
    async fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let platform = format!("http://{}", listener.local_addr().unwrap());
        let config = if cfg!(target_os = "macos") {
            root.path().join("Library/Application Support")
        } else {
            root.path().join("config")
        };
        let record_path = config
            .join("caution-cli/services")
            .join(hex::encode(Sha256::digest(platform.as_bytes())))
            .join("keymaker.json");
        fs::create_dir_all(record_path.parent().unwrap()).unwrap();
        fs::create_dir_all(root.path().join("project/.caution")).unwrap();
        Self {
            root,
            listener,
            platform,
            record_path,
        }
    }

    fn record(&self) -> Value {
        json!({
            "version": 1,
            "platform": self.platform,
            "service": "keymaker",
            "endpoint": "https://keys.example.com",
            "verified_at": "2026-12-17T12:00:00Z",
            "source": {"app_source": {"commit": "11".repeat(20)}},
            "policy": policy("11"),
            "tls": null
        })
    }

    fn save(&self, record: &Value) {
        fs::write(
            &self.record_path,
            serde_json::to_vec_pretty(record).unwrap(),
        )
        .unwrap();
    }

    async fn run(&self, args: &[&str], override_path: Option<&Path>) -> Output {
        let before = fs::read(&self.record_path).ok();
        let modified = fs::metadata(&self.record_path)
            .map(|metadata| metadata.modified().unwrap())
            .ok();
        let entries = directory_entries(self.record_path.parent().unwrap());
        let mut command = Command::new(env!("CARGO_BIN_EXE_caution"));
        command
            .env_clear()
            .env("HOME", self.root.path())
            .env("TOKIO_WORKER_THREADS", "1")
            .env("XDG_CONFIG_HOME", self.root.path().join("config"))
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(self.root.path().join("project"))
            .stdin(Stdio::null())
            .args(["--url", &self.platform, "verify"])
            .args(args)
            .kill_on_drop(true);
        if let Some(path) = override_path {
            command.env("KEYMAKER_PCR_POLICY_PATH", path);
        }
        let output = tokio::select! {
            biased;
            request = async {
                // Ignore unrelated loopback probes. Discovery and update checks
                // both request this Platform document.
                loop {
                    let (socket, _) = self.listener.accept().await.unwrap();
                    let mut request = String::new();
                    let mut reader = BufReader::new(socket);
                    if reader.read_line(&mut request).await.is_ok()
                        && request.starts_with("GET /.well-known/caution/build-inputs ")
                    {
                        break request;
                    }
                }
            } => {
                panic!("saved service output attempted Platform access: {request:?}");
            }
            output = tokio::time::timeout(Duration::from_secs(15), command.output()) => {
                output.expect("CLI output must not wait for discovery or input").unwrap()
            }
        };
        assert_eq!(
            fs::read(&self.record_path).ok(),
            before,
            "record bytes changed"
        );
        assert_eq!(
            fs::metadata(&self.record_path)
                .map(|metadata| metadata.modified().unwrap())
                .ok(),
            modified,
            "record was rewritten"
        );
        assert_eq!(
            directory_entries(self.record_path.parent().unwrap()),
            entries,
            "output created a backup or staged trust record"
        );
        output
    }
}

fn directory_entries(path: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<_> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    entries
}

fn policy(measurement: &str) -> Value {
    json!({"sets": [{"pcrs": {
        "0": measurement.repeat(48),
        "1": "22".repeat(48),
        "2": "33".repeat(48)
    }}]})
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "CLI failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "unexpected diagnostics: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_failure(output: &Output) {
    assert!(!output.status.success(), "CLI unexpectedly succeeded");
    assert!(
        output.stdout.is_empty(),
        "failure leaked machine-readable output: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(!output.stderr.is_empty(), "failure needs a diagnostic");
}

#[tokio::test]
async fn saved_policy_output_is_only_policy_json_and_does_not_discover_or_write() {
    let fixture = Fixture::new().await;
    let record = fixture.record();
    fixture.save(&record);

    let output = fixture
        .run(&["--service", "keymaker", "--print-policy"], None)
        .await;
    assert_success(&output);
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        record["policy"]
    );
    assert_eq!(
        output.stdout,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&record["policy"]).unwrap()
        )
        .as_bytes()
    );
}

#[tokio::test]
async fn saved_path_output_is_only_the_absolute_record_path_without_writes() {
    let fixture = Fixture::new().await;
    fixture.save(&fixture.record());

    let output = fixture
        .run(&["--service", "keymaker", "--print-path"], None)
        .await;
    assert_success(&output);
    assert!(fixture.record_path.is_absolute());
    assert_eq!(
        output.stdout,
        format!("{}\n", fixture.record_path.display()).as_bytes()
    );
}

#[tokio::test]
async fn saved_output_ignores_project_and_environment_policy_overrides() {
    let fixture = Fixture::new().await;
    let record = fixture.record();
    fixture.save(&record);
    let local_path = fixture
        .root
        .path()
        .join("project/.caution/keymaker-pcr-policy.json");
    let override_path = fixture.root.path().join("override-policy.json");
    fs::write(&local_path, serde_json::to_vec(&policy("44")).unwrap()).unwrap();
    fs::write(&override_path, serde_json::to_vec(&policy("55")).unwrap()).unwrap();

    for explicit_override in [None, Some(override_path.as_path())] {
        for flag in ["--print-policy", "--print-path"] {
            let output = fixture
                .run(&["--service", "keymaker", flag], explicit_override)
                .await;
            assert_success(&output);
            if flag == "--print-policy" {
                assert_eq!(
                    serde_json::from_slice::<Value>(&output.stdout).unwrap(),
                    record["policy"]
                );
            } else {
                assert_eq!(
                    output.stdout,
                    format!("{}\n", fixture.record_path.display()).as_bytes()
                );
            }
        }
    }
    assert_eq!(
        fs::read(&local_path).unwrap(),
        serde_json::to_vec(&policy("44")).unwrap()
    );
    assert_eq!(
        fs::read(&override_path).unwrap(),
        serde_json::to_vec(&policy("55")).unwrap()
    );
}

#[tokio::test]
async fn missing_saved_record_fails_offline_even_with_a_local_policy() {
    let fixture = Fixture::new().await;
    let override_path = fixture
        .root
        .path()
        .join("project/.caution/keymaker-pcr-policy.json");
    fs::write(&override_path, serde_json::to_vec(&policy("44")).unwrap()).unwrap();

    for flag in ["--print-policy", "--print-path"] {
        let output = fixture
            .run(&["--service", "keymaker", flag], Some(&override_path))
            .await;
        assert_failure(&output);
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("verify --service keymaker"),
            "missing record must explain how to establish trust: {output:?}"
        );
    }
}

#[tokio::test]
async fn invalid_saved_records_are_never_printed_or_repaired() {
    let fixture = Fixture::new().await;
    let valid = fixture.record();
    let mut invalid_records = vec![b"not JSON".to_vec()];
    for (field, value) in [
        ("version", json!(2)),
        ("platform", json!("https://another-platform.example.com")),
        ("service", json!("key-service")),
        ("endpoint", json!("http://keys.example.com")),
        ("policy", json!({"sets": []})),
        (
            "policy",
            json!({"sets": [{"pcrs": {"0": "11".repeat(48)}}]}),
        ),
    ] {
        let mut record = valid.clone();
        record[field] = value;
        invalid_records.push(serde_json::to_vec(&record).unwrap());
    }
    for bytes in invalid_records {
        fs::write(&fixture.record_path, bytes).unwrap();
        for flag in ["--print-policy", "--print-path"] {
            let output = fixture.run(&["--service", "keymaker", flag], None).await;
            assert_failure(&output);
        }
    }
}

#[tokio::test]
async fn saved_output_flags_require_service_and_reject_verification_inputs() {
    let fixture = Fixture::new().await;
    fixture.save(&fixture.record());
    for flag in ["--print-policy", "--print-path"] {
        let missing_service = fixture.run(&[flag], None).await;
        assert_failure(&missing_service);
        assert_eq!(missing_service.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&missing_service.stderr).contains("--service"));

        for conflicting in [
            vec!["--print-policy", "--print-path"],
            vec![flag, "--no-cache"],
            vec![flag, "--attestation-url", "https://keys.example.com"],
            vec![flag, "--deployment", "deployment-id"],
            vec![flag, "--from-local"],
            vec![flag, "--from-tarball", "source.tar"],
            vec![
                flag,
                "--app-source-url",
                "https://source.example.com/app.git",
            ],
            vec![flag, "--pcrs", "pcrs.json"],
            vec![flag, "--save-pcrs"],
            vec![flag, "--inspect-attestation"],
        ] {
            let mut args = vec!["--service", "keymaker"];
            args.extend(conflicting);
            let output = fixture.run(&args, None).await;
            assert_failure(&output);
            assert_eq!(output.status.code(), Some(2), "{args:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("cannot be used with"),
                "expected a conflict diagnostic for {args:?}: {output:?}"
            );
        }
    }
}
