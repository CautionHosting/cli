// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use std::{path::Path, process::Command};

fn secret_error(dir: &Path, subcommand: &str, args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_caution"))
        .env_clear()
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("CAUTION_BACKEND_URL", "http://127.0.0.1:1")
        .env("CAUTION_NO_UPDATE_CHECK", "1")
        .current_dir(dir)
        .args(["secret", subcommand])
        .args(args)
        .output()
        .unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn missing_bundles_show_the_attempted_path_and_how_to_retry() {
    let dir = tempfile::tempdir().unwrap();
    for (args, path) in [
        (&[][..], ".caution/quorum-bundle.json"),
        (&["--bundle", "saved/custom.json"][..], "saved/custom.json"),
    ] {
        let stderr = secret_error(dir.path(), "inspect", args);
        let path = dir.path().canonicalize().unwrap().join(path);
        assert!(
            stderr.contains(&format!("quorum bundle not found at '{}'", path.display())),
            "{stderr}"
        );
        assert!(stderr.contains("project directory containing .caution/quorum-bundle.json"));
        assert!(stderr.contains("caution secret inspect --bundle /path/to/quorum-bundle.json"));
    }
}

#[test]
fn unreadable_bundle_is_not_reported_as_missing() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("bundle.json")).unwrap();
    let stderr = secret_error(dir.path(), "inspect", &["--bundle", "bundle.json"]);
    assert!(
        stderr.contains("could not read quorum bundle at"),
        "{stderr}"
    );
    assert!(stderr.contains("bundle.json"), "{stderr}");
    assert!(!stderr.contains("not found"), "{stderr}");
}

#[test]
fn upload_and_legacy_import_name_the_missing_bundle_and_retry_command() {
    let dir = tempfile::tempdir().unwrap();
    for command in ["upload", "import-legacy"] {
        let stderr = secret_error(dir.path(), command, &["--bundle", "absent.json"]);
        assert!(stderr.contains("quorum bundle not found at"), "{stderr}");
        assert!(stderr.contains("absent.json"), "{stderr}");
        assert!(
            stderr.contains(&format!("caution secret {command} --bundle")),
            "{stderr}"
        );
    }
}

#[test]
fn inspect_distinguishes_unreadable_policy_invalid_policy_and_rejected_proof() {
    let dir = tempfile::tempdir().unwrap();
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/v1-contract.json")).unwrap();
    let bundle = serde_json::json!({"data": fixture["quorum"]["data"], "necroproof": [1]});
    std::fs::write(dir.path().join("bundle.json"), bundle.to_string()).unwrap();
    let policy = dir.path().join("test-policy.json");
    let args = [
        "--bundle",
        "bundle.json",
        "--keymaker-pcr-policy",
        "test-policy.json",
    ];
    let valid_policy = serde_json::json!({"sets": [{"pcrs": {
        "0": "ab".repeat(48), "1": "ab".repeat(48), "2": "ab".repeat(48)
    }}]});
    for (contents, expected) in [
        (None, "could not read Keymaker policy"),
        (Some("{}".to_owned()), "invalid Keymaker policy"),
        (
            Some(valid_policy.to_string()),
            "unable to verify quorum bundle with Keymaker policy",
        ),
    ] {
        if let Some(contents) = contents {
            std::fs::write(&policy, contents).unwrap();
        }
        let stderr = secret_error(dir.path(), "inspect", &args);
        assert!(stderr.contains(expected), "{stderr}");
        assert!(stderr.contains("test-policy.json"), "{stderr}");
    }
}

#[test]
fn encrypt_names_missing_environment_file_and_keeps_debug_details_verbose_only() {
    let dir = tempfile::tempdir().unwrap();
    for (args, file) in [
        (&[][..], ".env"),
        (
            &["--env-file", "config/custom.env"][..],
            "config/custom.env",
        ),
    ] {
        let stderr = secret_error(dir.path(), "encrypt", args);
        let path = dir.path().canonicalize().unwrap().join(file);
        assert!(
            stderr.contains(&format!(
                "Error: No secrets file found at {}",
                path.display()
            )),
            "{stderr}"
        );
        assert!(stderr.contains("By default, Caution looks for secrets in .env."));
        assert!(stderr.contains("You can specify any file containing KEY=VALUE pairs:"));
        assert!(stderr.contains("caution secret encrypt --env-file /path/to/secrets"));
        assert!(
            !stderr.contains("Caused by:") && !stderr.contains(".rs:"),
            "{stderr}"
        );
    }
    let verbose = secret_error(dir.path(), "encrypt", &["--verbose"]);
    // Source paths are relative to the workspace, which can be a parent of this repository.
    let root = file!().strip_suffix("tests/quorum_inspect.rs").unwrap();
    assert!(
        verbose.contains(&format!("command execution failed [{root}src/lib.rs:")),
        "{verbose}"
    );
    assert!(
        verbose.contains(&format!(
            "Failed to encrypt env file [{root}src/secrets.rs:"
        )),
        "{verbose}"
    );
    assert!(verbose.contains("No secrets file found at"));
}
