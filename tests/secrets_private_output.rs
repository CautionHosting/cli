// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

#![cfg(unix)]

use sequoia_openpgp::{cert::prelude::*, serialize::SerializeInto};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output},
};

fn encrypt(root: &Path, keys: &[&str]) -> Output {
    // Set umask only in the subprocess, never in the parallel Rust test runner.
    Command::new("sh")
        .args(["-c", "umask 022; exec \"$@\"", "encrypt-test"])
        .arg(env!("CARGO_BIN_EXE_caution"))
        .args(["--url", "http://127.0.0.1:9", "secret", "encrypt"])
        .args(keys)
        .args([
            "--env-file",
            "input.env",
            "--bundle",
            "bundle.json",
            "--secrets-dir",
            "encrypted",
            "--allow-legacy",
        ])
        .current_dir(root)
        .env("HOME", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("CAUTION_NO_UPDATE_CHECK", "1")
        .env("CAUTION_ACCEPT_ENV_RISK", "1")
        .output()
        .unwrap()
}

#[test]
fn bulk_and_single_encryption_create_and_replace_private_ciphertext_under_umask_022() {
    let (cert, _) = CertBuilder::new()
        .add_storage_encryption_subkey()
        .generate()
        .unwrap();
    let mut bundle: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/imported-v0.json")).unwrap();
    bundle["original"]["public_key"] = String::from_utf8(cert.armored().to_vec().unwrap())
        .unwrap()
        .into();

    for keys in [&[][..], &["ALPHA"][..]] {
        let work = tempfile::tempdir().unwrap();
        let root = work.path();
        fs::write(
            root.join("bundle.json"),
            serde_json::to_vec(&bundle).unwrap(),
        )
        .unwrap();
        fs::write(root.join("input.env"), "ALPHA=first\nBETA=second\nEMPTY=\n").unwrap();
        let names = if keys.is_empty() {
            &["ALPHA", "BETA"][..]
        } else {
            &["ALPHA"][..]
        };
        for replacing in [false, true] {
            let result = encrypt(root, keys);
            assert!(
                result.status.success(),
                "keys={keys:?}, replacing={replacing}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            let output = root.join("encrypted");
            assert_eq!(fs::read_dir(&output).unwrap().count(), names.len());
            for name in names {
                let path = output.join(format!("{name}.asc"));
                assert_eq!(
                    fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "keys={keys:?}, replacing={replacing}, name={name}"
                );
                assert!(
                    fs::read_to_string(&path)
                        .unwrap()
                        .starts_with("-----BEGIN PGP MESSAGE-----")
                );
                // The next invocation must replace an old world-readable file,
                // rather than preserve its permissions by truncating in place.
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            }
        }
    }
}
