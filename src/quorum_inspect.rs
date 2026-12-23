// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use crate::{
    ApiClient, output,
    quorum_init::{self, InitError, InitErrorCtx as Ctx},
    quorum_legacy::{self, DEFAULT_BUNDLE},
    share_release::{self, HolderNames, terminal_label},
};
use dterror::ResultExt;
use keymaker_models::generate_quorum::{
    GenerateQuorumBundle, GenerateQuorumResponse,
    v1::{self, Key},
    v2::{self, Holder, KeyIdentity},
};
use locksmith::bundle::{LoadedBundle, RecoverySource};
use sequoia_openpgp::{Cert, parse::Parse};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, num::NonZeroU32, path::PathBuf, time::SystemTime};

#[derive(clap::Args, Debug)]
pub(crate) struct Options {
    /// Saved quorum bundle to inspect. Relative paths resolve from the current directory.
    #[arg(long, default_value = DEFAULT_BUNDLE)]
    bundle: PathBuf,
    /// Trusted Keymaker policy (otherwise environment, project policy, or saved Platform trust).
    #[arg(long, conflicts_with = "unverified")]
    keymaker_pcr_policy: Option<PathBuf>,
    /// Show unauthenticated contents without proof verification or Platform lookup.
    #[arg(long)]
    unverified: bool,
}

// A display model has no recovery or encryption API. Even verbose inspection
// of an unverified envelope must never construct a loaded V2 bundle.
struct Inspection {
    id: [u8; 16],
    hash: String,
    label: BTreeMap<String, String>,
    threshold: u8,
    max: u8,
    keyring: Vec<Key>,
    public_key: String,
    v2: Option<HybridDetails>,
}

struct HybridDetails {
    crypto_profile: String,
    derivation_profile: String,
    minimum_share_transport: String,
    application_key: KeyIdentity,
    subkeys: Vec<HybridSubkey>,
}

struct HybridSubkey {
    share: &'static str,
    key: KeyIdentity,
    /// Only for passkey holders.
    service_generation: Option<NonZeroU32>,
}

impl Inspection {
    fn v1(data: v1::GenerateQuorumResponse, hash: String) -> Self {
        Self {
            id: data.bundle_id,
            hash,
            label: data.label.into_iter().collect(),
            threshold: data.threshold,
            max: data.max,
            keyring: data.keyring,
            public_key: data.public_key,
            v2: None,
        }
    }

    fn v2(data: &v2::GenerateQuorumResponse, hash: String) -> Self {
        let (keyring, subkeys) = data
            .keyring
            .iter()
            .map(|holder| {
                let share = match holder {
                    Holder::Hybrid { .. } | Holder::WebAuthn { .. } => "Post-quantum",
                    Holder::Classical { .. } => "Classical",
                };
                let cert = holder.cert().to_owned();
                let key = match holder.credential() {
                    Some(credential) => Key::WebAuthn {
                        credential: credential.to_vec(),
                        cert,
                    },
                    None => Key::OpenPGP { cert },
                };
                let subkey = HybridSubkey {
                    share,
                    key: holder.encryption_key().clone(),
                    service_generation: holder.service_generation(),
                };
                (key, subkey)
            })
            .unzip();
        Self {
            id: data.bundle_id,
            hash,
            label: data.label.clone(),
            threshold: data.threshold,
            max: data.max,
            keyring,
            public_key: data.public_key.clone(),
            v2: Some(HybridDetails {
                crypto_profile: data.crypto_profile.clone(),
                derivation_profile: data.derivation_profile.clone(),
                minimum_share_transport: data.minimum_share_transport.clone(),
                application_key: data.application_key.clone(),
                subkeys,
            }),
        }
    }

    fn unverified(data: GenerateQuorumBundle) -> Result<Self, InitError> {
        let hash = crate::secrets::unverified_content_hash(&data)
            .ok_or_else(|| InitError::invalid("unable to hash unverified quorum bundle"))?;
        Ok(match data {
            GenerateQuorumBundle::V1(v) => Self::v1(v, hash),
            GenerateQuorumBundle::V2(v) => Self::v2(&v, hash),
        })
    }
}

fn load(
    text: &str,
    options: &Options,
    client: Option<&ApiClient>,
) -> Result<(Inspection, Option<SystemTime>), InitError> {
    if options.unverified {
        let response: GenerateQuorumResponse = serde_json::from_str(text)
            .with_context(Ctx::new("invalid proofed V1 or V2 quorum bundle JSON"))?;
        let display = Inspection::unverified(response.data)?;
        if let Some(client) = client {
            crate::quorum_trust::check_unverified(&client.base_url, display.id, &display.hash)?;
        }
        return Ok((display, None));
    }
    let (loaded, at) =
        crate::quorum_legacy::load(text, false, options.keymaker_pcr_policy.as_deref(), client)?;
    let hash = loaded
        .content_hash()
        .with_context(Ctx::new("hash verified bundle"))?;
    let data = match loaded {
        LoadedBundle::V1(v1) => Inspection::v1(v1, hash),
        LoadedBundle::V2(v2) => Inspection::v2(v2.data(), hash),
        LoadedBundle::ImportedV0(_) => return Err(InitError::invalid("expected a proofed bundle")),
    };
    Ok((data, at))
}

fn selected_key(key: &KeyIdentity) -> String {
    format!(
        "{} (algorithm {}) · packet SHA-256 {}",
        hex::encode(key.fingerprint()),
        key.algorithm(),
        hex::encode(key.packet_sha256())
    )
}

fn summary(
    data: &Inspection,
    generation_time: Option<SystemTime>,
    names: &HolderNames,
    options: &Options,
    verbose: bool,
    platform: Option<&str>,
    platform_name: Option<&str>,
) -> Result<String, InitError> {
    if data.threshold == 0
        || data.threshold > data.max
        || usize::from(data.max) != data.keyring.len()
    {
        return Err(InitError::invalid(
            "invalid bundle threshold or holder count",
        ));
    }
    let id = uuid::Uuid::from_bytes(data.id).to_string();
    let platform_name = platform_name
        .filter(|_| !options.unverified)
        .filter(|name| !name.trim().is_empty());
    let title = platform_name
        .or_else(|| data.label.get("name").map(String::as_str))
        .filter(|name| !name.is_empty())
        .map(|name| format!("{} · {}", terminal_label(name), &id[..8]))
        .unwrap_or_else(|| format!("Bundle {}", &id[..8]));
    let status = if options.unverified {
        "UNVERIFIED: these contents have not been authenticated"
    } else if generation_time.is_some() {
        "✓ Proof verified: generated by a Keymaker your policy trusts"
    } else {
        "TEST ONLY: synthetic proof accepted; no authenticated generation time"
    };
    let mut lines = vec![format!("{title}\n{status}\n")];
    let mut field = |name: &str, value: String| lines.push(format!("{name:<9}  {value}"));
    let profile = if data.v2.is_some() {
        "Post-quantum"
    } else {
        "Classical"
    };
    field("Profile", profile.into());
    field(
        "Quorum",
        format!("{} of {} holders required", data.threshold, data.max),
    );
    if let Some(at) = generation_time.filter(|_| !options.unverified) {
        let at: chrono::DateTime<chrono::Utc> = at.into();
        let format = if verbose {
            "%d %b %Y, %H:%M:%S UTC"
        } else {
            "%d %b %Y, %H:%M UTC"
        };
        field("Generated", at.format(format).to_string());
    }
    for (key, value) in data.label.iter().filter(|(key, _)| key.as_str() != "name") {
        field(
            "Label",
            format!("{} = {}", terminal_label(key), terminal_label(value)),
        );
    }
    let mut rows = Vec::new();
    for (index, key) in data.keyring.iter().enumerate() {
        let (cert, approval) = match key {
            Key::OpenPGP { cert } => (cert, "External PGP".to_owned()),
            Key::WebAuthn { cert, credential } if credential.len() == 1 => {
                (cert, "Passkey".to_owned())
            }
            // Any one of them approves; they still make one share.
            Key::WebAuthn { cert, credential } => {
                (cert, format!("Passkey (any of {})", credential.len()))
            }
        };
        let fingerprint = Cert::from_bytes(cert.as_bytes())
            .with_context(Ctx::new("invalid holder certificate"))?
            .fingerprint()
            .to_string();
        let name = names
            .get(&fingerprint)
            .filter(|name| names.values().filter(|other| *other == *name).count() == 1)
            .map(|name| terminal_label(name))
            .unwrap_or_else(|| format!("Holder {}", index + 1));
        let certificate = if verbose {
            fingerprint
        } else {
            share_release::short_fingerprint(&fingerprint)
        };
        let share = data.v2.as_ref().map(|v2| v2.subkeys[index].share);
        rows.push([
            Some(name),
            Some(approval),
            share.map(str::to_owned),
            Some(certificate),
        ]);
    }
    lines.push(String::new());
    lines.extend(table(
        ["HOLDER", "APPROVES WITH", "SHARE", "CERTIFICATE"],
        &rows,
    ));
    let passkeys = data
        .keyring
        .iter()
        .any(|key| matches!(key, Key::WebAuthn { .. }));
    // Without a Platform name, the title is the label the proof covers.
    let from_platform = match (platform_name, names.is_empty()) {
        (Some(_), _) => Some("Names come"),
        (None, false) => Some("Holder names come"),
        (None, true) => None,
    };
    if verbose {
        lines.push("\nDetails".into());
        let mut detail = |name: &str, value: String| lines.push(format!("  {name:<16}  {value}"));
        detail("Bundle ID", id);
        detail("Bundle hash", data.hash.clone());
        // Match Dashboard hashing of the exact UTF-8 public-key text.
        detail(
            "Public key hash",
            hex::encode(Sha256::digest(data.public_key.as_bytes())),
        );
        if let Some(v2) = &data.v2 {
            detail(
                "Format",
                format!("V2 · {} · {}", v2.crypto_profile, v2.derivation_profile),
            );
            detail(
                "Share transport",
                format!(
                    "{}; apps without X-Wing are refused",
                    v2.minimum_share_transport
                ),
            );
            detail("Application key", selected_key(&v2.application_key));
            for (row, subkey) in rows.iter().zip(&v2.subkeys) {
                let mut key = selected_key(&subkey.key);
                if let Some(generation) = subkey.service_generation {
                    key.push_str(&format!(" · key service generation {generation}"));
                }
                detail(
                    &format!("Key of {}", row[0].as_deref().unwrap_or_default()),
                    key,
                );
            }
        } else {
            detail("Format", "V1".into());
            detail(
                "Share transport",
                "no minimum; X-Wing where the app supports it".into(),
            );
        }
        if !options.unverified {
            let path = quorum_init::policy_path(options.keymaker_pcr_policy.as_deref());
            let origin = if options.keymaker_pcr_policy.is_some()
                || std::env::var_os("KEYMAKER_PCR_POLICY_PATH").is_some()
                || path.exists()
            {
                terminal_label(&path.display().to_string())
            } else {
                "saved Keymaker trust for the selected Platform".to_owned()
            };
            detail("Keymaker policy", origin);
        }
    }
    lines.push(String::new());
    if let Some(subject) = from_platform.filter(|_| !options.unverified) {
        lines.push(format!(
            "{subject} from {} and are not part of the proof.",
            platform.map_or_else(|| "Platform".to_owned(), terminal_label)
        ));
    }
    // An unverified bundle has nothing checked, so naming only this would mislead.
    if passkeys && data.v2.is_some() && !options.unverified {
        lines.push(if verbose {
            quorum_init::V2_PASSKEY_UNCHECKED.into()
        } else {
            "Not checked: whose passkeys the bundle lists, and who issued their certificates."
                .to_owned()
        });
    }
    if !verbose {
        lines.push("Add -v for full fingerprints, keys and hashes.".into());
    }
    Ok(lines.join("\n").trim_end().to_owned())
}

/// Left-aligned columns, two spaces apart. A column without a value in any row is left out.
pub(crate) fn table<const N: usize>(
    headers: [&str; N],
    rows: &[[Option<String>; N]],
) -> Vec<String> {
    let mut lines = vec![String::new(); rows.len() + 1];
    for (column, header) in headers.into_iter().enumerate() {
        if rows.iter().all(|row| row[column].is_none()) {
            continue;
        }
        let cells = std::iter::once(header).chain(
            rows.iter()
                .map(|row| row[column].as_deref().unwrap_or_default()),
        );
        let width = cells
            .clone()
            .map(|cell| cell.chars().count())
            .max()
            .unwrap_or(0);
        for (line, cell) in lines.iter_mut().zip(cells) {
            line.push_str(&format!("{cell:<width$}  "));
        }
    }
    lines
        .into_iter()
        .map(|line| line.trim_end().to_owned())
        .collect()
}

pub(crate) async fn run(client: &ApiClient, options: Options) -> Result<(), InitError> {
    let text = quorum_legacy::read_saved_bundle(&options.bundle, "inspect")?;
    if locksmith::legacy::is_imported_json(&text).with_context(Ctx::new("invalid bundle format"))? {
        let bundle = locksmith::legacy::ImportedV0::from_json(&text)
            .with_context(Ctx::new("invalid imported legacy bundle"))?;
        let envelope = serde_json::from_str(&text).with_context(Ctx::new("invalid bundle JSON"))?;
        let display = if options.unverified {
            share_release::BundleDisplay::default()
        } else {
            share_release::bundle_display(client, &envelope, "inspect").await
        };
        let view = bundle.recovery();
        let mut lines = vec![
            "Legacy V0 — no Keymaker generation proof".to_owned(),
            "Profile      ImportedV0 · no fixed subkey selection or minimum share transport"
                .to_owned(),
            format!(
                "Quorum       {} of {} holders · External PGP",
                view.threshold, view.max
            ),
            format!(
                "Content hash {}",
                bundle
                    .content_hash()
                    .with_context(Ctx::new("hash legacy artifact"))?
            ),
        ];
        for key in view.keyring {
            let Key::OpenPGP { cert } = key else {
                unreachable!("validated legacy PGP holder")
            };
            let fingerprint = Cert::from_bytes(cert)
                .with_context(Ctx::new("parse holder"))?
                .fingerprint()
                .to_string();
            lines.push(share_release::holder_label(
                view.keyring,
                &fingerprint,
                false,
                &display.holders,
            ));
        }
        lines.push("Public structure checked; encrypted metadata is rechecked by each releasing holder. Encryption and release require --allow-legacy.".into());
        output::status(lines.join("\n"));
        return Ok(());
    }
    let (bundle, at) = load(&text, &options, Some(client))?;
    let display = if options.unverified {
        share_release::BundleDisplay::default()
    } else {
        let envelope =
            serde_json::from_str(&text).with_context(Ctx::new("invalid quorum bundle JSON"))?;
        share_release::bundle_display(client, &envelope, "inspect").await
    };
    output::status(summary(
        &bundle,
        at,
        &display.holders,
        &options,
        client.verbose,
        Some(&client.base_url),
        display.name.as_deref(),
    )?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use sequoia_openpgp::{cert::CertBuilder, serialize::SerializeInto};

    fn fixture() -> GenerateQuorumBundle {
        let (cert, _) = CertBuilder::new()
            .add_userid("test")
            .add_storage_encryption_subkey()
            .generate()
            .unwrap();
        let cert = String::from_utf8(cert.armored().to_vec().unwrap()).unwrap();
        GenerateQuorumBundle::V1(v1::GenerateQuorumResponse {
            bundle_id: [1; 16],
            label: [("name".into(), "test\x1b[31m\nspoof".into())].into(),
            keyring: vec![
                Key::OpenPGP { cert: cert.clone() },
                Key::WebAuthn {
                    cert,
                    credential: vec!["private snapshot".into(); 2],
                },
            ],
            threshold: 2,
            max: 2,
            shardfile: "encrypted shares".into(),
            public_key: "abc".into(),
        })
    }
    fn options() -> Options {
        Options {
            bundle: "bundle.json".into(),
            keymaker_pcr_policy: None,
            unverified: true,
        }
    }
    fn envelope(bundle: &GenerateQuorumBundle) -> String {
        serde_json::json!({"data": bundle, "necroproof": []}).to_string()
    }

    #[test]
    fn summary_covers_custody_counts_hashes_and_sanitization() {
        let mut bundle = fixture();
        for kind in ["mixed", "pgp", "passkey"] {
            let GenerateQuorumBundle::V1(data) = &mut bundle else {
                panic!("V1 fixture")
            };
            if kind == "pgp" {
                data.keyring.remove(1);
                data.max = 1;
                data.threshold = 1;
            }
            if kind == "passkey" {
                let Key::OpenPGP { cert } = &data.keyring[0] else {
                    unreachable!()
                };
                data.keyring[0] = Key::WebAuthn {
                    cert: cert.clone(),
                    credential: vec!["snapshot".into(); 2],
                };
            }
            let text = summary(
                &Inspection::unverified(bundle.clone()).unwrap(),
                None,
                &HolderNames::new(),
                &options(),
                false,
                None,
                None,
            )
            .unwrap();
            assert!(text.contains("UNVERIFIED"));
            assert!(text.contains("01010101"));
            assert!(text.contains("Holder 1"));
            assert!(!text.contains("Public key hash"));
            assert!(!text.contains('\x1b'));
            assert!(!text.contains("\nspoof"));
            assert!(!text.contains("snapshot"));
            assert!(!text.contains("BEGIN PGP"));
            assert!(!text.contains("encrypted shares"));
            assert!(!text.contains("Bundle hash"));
            assert_eq!(text.contains("External PGP"), kind != "passkey");
            assert_eq!(text.contains("Passkey (any of 2)"), kind != "pgp");
            assert!(text.ends_with("Add -v for full fingerprints, keys and hashes."));
        }
    }

    #[test]
    fn verbose_and_verified_timestamp_are_explicit() {
        let bundle = fixture();
        let GenerateQuorumBundle::V1(data) = &bundle else {
            panic!("V1 fixture")
        };
        let Key::OpenPGP { cert } = &data.keyring[0] else {
            unreachable!()
        };
        let fingerprint = Cert::from_bytes(cert.as_bytes())
            .unwrap()
            .fingerprint()
            .to_string();
        let names = [(fingerprint.clone(), "alice".into())].into();
        let bundle = Inspection::unverified(bundle).unwrap();
        let mut opts = options();
        opts.unverified = false;
        opts.keymaker_pcr_policy = Some("trusted.json".into());
        let text = summary(
            &bundle,
            Some(SystemTime::UNIX_EPOCH),
            &names,
            &opts,
            true,
            Some("https://platform.test"),
            None,
        )
        .unwrap();
        assert!(text.contains("✓ Proof verified"));
        assert!(text.contains("Generated  01 Jan 1970, 00:00:00 UTC"));
        assert!(text.contains(&fingerprint));
        assert!(text.contains("alice   Passkey"));
        assert!(text.contains("alice   External PGP"));
        assert!(text.contains("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
        assert!(text.contains(
            "Holder names come from https://platform.test and are not part of the proof."
        ));
        assert!(text.contains("Keymaker policy   trusted.json"));
        assert!(text.contains("Bundle hash "));
        assert!(
            summary(&bundle, None, &names, &opts, false, None, None)
                .unwrap()
                .contains("TEST ONLY")
        );
        let unverified = summary(
            &bundle,
            Some(SystemTime::UNIX_EPOCH),
            &HolderNames::new(),
            &options(),
            true,
            None,
            None,
        )
        .unwrap();
        assert!(!unverified.contains("Generated"));
        assert!(!unverified.contains("Keymaker policy"));
    }

    #[test]
    fn platform_title_overrides_saved_name_only_in_verified_mode() {
        let bundle = Inspection::unverified(fixture()).unwrap();
        let mut opts = options();
        opts.unverified = false;
        let text = summary(
            &bundle,
            None,
            &HolderNames::new(),
            &opts,
            false,
            None,
            Some("Current\x1bname"),
        )
        .unwrap();
        assert!(text.starts_with("Current\\u{1b}name · 01010101"));
        assert!(text.contains("Names come from Platform and are not part of the proof."));
        let fallback =
            summary(&bundle, None, &HolderNames::new(), &opts, false, None, None).unwrap();
        assert!(fallback.starts_with("test\\u{1b}"));
        opts.unverified = true;
        assert!(
            !summary(
                &bundle,
                None,
                &HolderNames::new(),
                &opts,
                false,
                None,
                Some("Current")
            )
            .unwrap()
            .contains("Current")
        );
    }

    #[test]
    fn unverified_skips_policy_but_rejects_malformed_contents() {
        let bundle = fixture();
        let (loaded, at) = load(&envelope(&bundle), &options(), None).unwrap();
        assert_eq!(at, None);
        assert_eq!(loaded.id, [1; 16]);
        assert_eq!(
            loaded.hash,
            crate::secrets::unverified_content_hash(&bundle).unwrap()
        );
        assert!(load("{}", &options(), None).is_err());
        assert!(load("not json", &options(), None).is_err());
        let mut bundle = fixture();
        let GenerateQuorumBundle::V1(data) = &mut bundle else {
            panic!("V1 fixture")
        };
        data.threshold = 0;
        let bundle = Inspection::unverified(bundle).unwrap();
        assert!(
            summary(
                &bundle,
                None,
                &HolderNames::new(),
                &options(),
                false,
                None,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn verification_never_falls_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.json");
        let opts = Options {
            keymaker_pcr_policy: Some(path.clone()),
            unverified: false,
            ..options()
        };
        let text = envelope(&fixture());
        assert!(load(&text, &opts, None).is_err());
        std::fs::write(&path, "{}").unwrap();
        assert!(load(&text, &opts, None).is_err());
        std::fs::write(&path, serde_json::json!({"sets":[{"pcrs":{"0":"11".repeat(48),"1":"11".repeat(48),"2":"11".repeat(48)}}]}).to_string()).unwrap();
        assert!(load(&text, &opts, None).is_err());
    }

    #[test]
    fn inspect_arguments_and_conflict() {
        assert!(crate::Cli::try_parse_from(["caution", "secret", "inspect"]).is_ok());
        assert!(
            crate::Cli::try_parse_from(["caution", "secret", "inspect", "--unverified"]).is_ok()
        );
        assert!(
            crate::Cli::try_parse_from([
                "caution",
                "secret",
                "inspect",
                "--unverified",
                "--keymaker-pcr-policy",
                "policy.json"
            ])
            .is_err()
        );
    }
}
