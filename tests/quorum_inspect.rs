// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use std::{path::Path, process::Command};

fn inspect_error(dir: &Path, args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_caution"))
        .env_clear()
        .env("HOME", dir)
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("CAUTION_BACKEND_URL", "http://127.0.0.1:1")
        .env("CAUTION_NO_UPDATE_CHECK", "1")
        .current_dir(dir)
        .args(["secret", "inspect"])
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
        let stderr = inspect_error(dir.path(), args);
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
    let stderr = inspect_error(dir.path(), &["--bundle", "bundle.json"]);
    assert!(
        stderr.contains("could not read quorum bundle at"),
        "{stderr}"
    );
    assert!(stderr.contains("bundle.json"), "{stderr}");
    assert!(!stderr.contains("not found"), "{stderr}");
}
