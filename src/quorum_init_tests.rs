use super::*;
use clap::Parser;
use keymaker_models::generate_quorum::GenerateQuorumBundle;

#[derive(Parser)]
struct TestCli {
    #[command(subcommand)]
    secret: crate::SecretCommands,
}

#[test]
fn init_and_visible_new_alias_match() {
    for command in ["init", "new"] {
        let parsed = TestCli::try_parse_from([
            "caution",
            command,
            "keys.asc",
            "--threshold",
            "2",
            "--no-upload",
        ])
        .unwrap();
        let crate::SecretCommands::Init(options) = parsed.secret else {
            panic!("wrong command")
        };
        assert_eq!(options.threshold, Some(2));
        assert!(options.no_upload);
    }
}

#[test]
fn endpoint_defaults_and_override_precedence() {
    assert_eq!(endpoint(None, None).unwrap(), None);
    for blank in ["", " \t\n"] {
        assert_eq!(endpoint(None, Some(blank)).unwrap(), None);
        assert_eq!(
            endpoint(Some("https://explicit/"), Some(blank))
                .unwrap()
                .as_deref(),
            Some("https://explicit")
        );
        assert!(endpoint(Some(blank), Some("https://environment")).is_err());
    }
    assert_eq!(
        endpoint(Some("https://explicit/"), Some("https://environment"))
            .unwrap()
            .as_deref(),
        Some("https://explicit")
    );
    assert_eq!(
        endpoint(None, Some("http://localhost:8080"))
            .unwrap()
            .as_deref(),
        Some("http://localhost:8080")
    );
    assert!(endpoint(Some("file:///tmp/keymaker"), None).is_err());
}

#[test]
fn direct_rejects_mixed_and_webauthn() {
    let pgp = Participant {
        user_id: Uuid::new_v4(),
        key_source: "existing_pgp",
        pgp_key_id: Some(Uuid::new_v4()),
        primary_fingerprint: Some("AB".repeat(20)),
    };
    let web = Participant {
        user_id: Uuid::new_v4(),
        key_source: "caution_backed_pgp",
        pgp_key_id: None,
        primary_fingerprint: None,
    };
    assert!(validate_direct(true, std::slice::from_ref(&pgp)).is_ok());
    assert!(validate_direct(false, std::slice::from_ref(&web)).is_ok());
    for participants in [vec![web.clone()], vec![pgp, web]] {
        assert!(
            validate_direct(true, &participants)
                .unwrap_err()
                .to_string()
                .contains(DIRECT_WEBAUTHN_ERROR)
        );
    }
}

#[test]
fn pgp_override_accepts_user_selector_and_registration_uuid() {
    assert!("bad=value".parse::<PgpSelection>().is_err());
    let user = Uuid::new_v4();
    let key = Uuid::new_v4();
    let parsed = [user.to_string(), key.to_string()]
        .join("=")
        .parse::<PgpSelection>()
        .unwrap();
    assert_eq!(parsed.user, UserSelector::Id(user));
    assert_eq!(parsed.key, PgpKeySelector::Id(key));
}

fn registered_key(profile: sequoia_openpgp::Profile) -> RegisteredKey {
    let (cert, _) = sequoia_openpgp::cert::CertBuilder::new()
        .set_profile(profile)
        .unwrap()
        .generate()
        .unwrap();
    RegisteredKey {
        id: Uuid::new_v4(),
        fingerprint: cert.fingerprint().to_hex(),
        public_key: armor(&cert),
    }
}

#[test]
fn fingerprints_resolve_to_the_same_registration_uuid_payload() {
    for profile in [
        sequoia_openpgp::Profile::RFC4880,
        sequoia_openpgp::Profile::RFC9580,
    ] {
        let key = registered_key(profile);
        let fingerprint = key.fingerprint.clone();
        let member = Member {
            user_id: Uuid::new_v4(),
            username: "alice".into(),
            webauthn_credentials: 2,
            webauthn_uv_credentials: 1,
            pgp_keys: vec![key],
        };
        let mut opts = options(vec![member.user_id]);
        let expected =
            select_participants(&opts, std::slice::from_ref(&member), false, false).unwrap();
        let spaced = fingerprint
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(" ");
        for selector in [
            member.pgp_keys[0].id.to_string(),
            fingerprint.to_uppercase(),
            fingerprint.to_lowercase(),
            format!(" \t{spaced}\n"),
        ] {
            opts.pgp_keys = vec![format!("alice={selector}").parse().unwrap()];
            let actual =
                select_participants(&opts, std::slice::from_ref(&member), false, false).unwrap();
            assert_eq!(
                serde_json::to_value(&actual.0).unwrap(),
                serde_json::to_value(&expected.0).unwrap()
            );
            assert_eq!(actual.1, expected.1);
            assert_eq!(actual.0[0].pgp_key_id, Some(member.pgp_keys[0].id));
        }
    }
    for invalid in [
        "",
        "abcd",
        "a".repeat(39).as_str(),
        "a".repeat(41).as_str(),
        "g".repeat(40).as_str(),
        "0x0123456789012345678901234567890123456789",
    ] {
        assert!(format!("alice={invalid}").parse::<PgpSelection>().is_err());
    }
}

#[test]
fn fingerprint_selection_is_user_scoped_and_requires_one_active_match() {
    let alice = Member {
        user_id: Uuid::new_v4(),
        username: "alice".into(),
        webauthn_credentials: 1,
        webauthn_uv_credentials: 1,
        pgp_keys: vec![registered_key(sequoia_openpgp::Profile::RFC4880)],
    };
    let bob = Member {
        user_id: Uuid::new_v4(),
        username: "bob".into(),
        pgp_keys: vec![registered_key(sequoia_openpgp::Profile::RFC4880)],
        ..alice.clone()
    };
    let mut opts = options(vec![alice.user_id]);
    for wrong in [
        bob.pgp_keys[0].fingerprint.clone(),
        bob.pgp_keys[0].id.to_string(),
        "ef".repeat(20),
    ] {
        opts.pgp_keys = vec![format!("alice={wrong}").parse().unwrap()];
        assert!(select_participants(&opts, &[alice.clone(), bob.clone()], false, false).is_err());
    }
    opts.pgp_keys = vec![
        format!("alice={}", alice.pgp_keys[0].fingerprint)
            .parse()
            .unwrap(),
    ];
    let mut removed = alice.clone();
    removed.pgp_keys.clear(); // Discovery omits removed registrations.
    assert!(select_participants(&opts, &[removed], false, false).is_err());
    let mut ambiguous = alice.clone();
    ambiguous.pgp_keys.push(RegisteredKey {
        id: Uuid::new_v4(),
        ..alice.pgp_keys[0].clone()
    });
    assert!(
        select_participants(&opts, &[ambiguous.clone()], false, false)
            .unwrap_err()
            .to_string()
            .contains("ambiguous")
    );
    opts.pgp_keys = vec![format!("alice={}", alice.pgp_keys[0].id).parse().unwrap()];
    assert!(select_participants(&opts, &[ambiguous.clone()], false, false).is_ok());
    ambiguous.pgp_keys[1].id = ambiguous.pgp_keys[0].id;
    assert!(select_participants(&opts, &[ambiguous], false, false).is_err());
}

#[test]
fn single_key_and_uuid_selection_check_the_registered_primary() {
    let mut key = registered_key(sequoia_openpgp::Profile::RFC4880);
    key.fingerprint = "ab".repeat(20);
    let member = Member {
        user_id: Uuid::new_v4(),
        username: "alice".into(),
        webauthn_credentials: 0,
        webauthn_uv_credentials: 0,
        pgp_keys: vec![key],
    };
    let mut opts = options(vec![member.user_id]);
    for selection in [
        vec![],
        vec![format!("alice={}", member.pgp_keys[0].id).parse().unwrap()],
    ] {
        opts.pgp_keys = selection;
        let error =
            select_participants(&opts, std::slice::from_ref(&member), false, false).unwrap_err();
        assert!(error.to_string().contains("registered PGP fingerprint"));
    }
}

#[test]
fn creation_summary_uses_names_custody_and_fingerprints() {
    let member = Member {
        user_id: Uuid::new_v4(),
        username: "alice".into(),
        webauthn_credentials: 2,
        webauthn_uv_credentials: 1,
        pgp_keys: vec![registered_key(sequoia_openpgp::Profile::RFC4880)],
    };
    let mut participant = Participant {
        user_id: member.user_id,
        key_source: "existing_pgp",
        pgp_key_id: Some(member.pgp_keys[0].id),
        primary_fingerprint: Some(member.pgp_keys[0].fingerprint.clone()),
    };
    let summary = |participant: Participant| {
        let rows = holder_rows(&[], &[participant], std::slice::from_ref(&member), None);
        creation_summary(None, (1, 1), "the hosted Keymaker", &rows, None)
    };
    assert_eq!(
        summary(participant.clone()),
        format!(
            "New quorum: classical, 1 of 1 holders required, created by the hosted Keymaker\n\n\
             HOLDER  APPROVES WITH  CERTIFICATE\n\
             alice   External PGP   {}",
            member.pgp_keys[0].fingerprint
        )
    );
    participant.key_source = "caution_backed_pgp";
    participant.pgp_key_id = None;
    participant.primary_fingerprint = None;
    assert_eq!(
        summary(participant),
        "New quorum: classical, 1 of 1 holders required, created by the hosted Keymaker\n\n\
         HOLDER  APPROVES WITH\n\
         alice   Passkey"
    );
    let menu = pgp_selection_menu(&member);
    assert!(menu.starts_with("Select PGP key for alice:"));
    assert!(menu.contains(&format!(
        "1: PGP {} ({})",
        member.pgp_keys[0].fingerprint, member.pgp_keys[0].id
    )));
    assert!(!menu.contains("Passkey"));
    assert!(!menu.lines().any(|line| line.trim_start().starts_with("0:")));
}

#[test]
fn multiple_registered_keys_prompt_without_a_selector() {
    let member = Member {
        user_id: Uuid::new_v4(),
        username: "alice".into(),
        webauthn_credentials: 2,
        webauthn_uv_credentials: 1,
        pgp_keys: vec![
            registered_key(sequoia_openpgp::Profile::RFC4880),
            registered_key(sequoia_openpgp::Profile::RFC4880),
        ],
    };
    let mut opts = options(vec![]);
    opts.holders = vec!["alice=external-pgp".parse().unwrap()];
    let mut prompts = 0;
    let (selected, certificates) =
        select_participants_with_choice(&opts, std::slice::from_ref(&member), true, false, |_| {
            prompts += 1;
            Ok(2)
        })
        .unwrap();
    assert_eq!(prompts, 1);
    assert_eq!(selected[0].pgp_key_id, Some(member.pgp_keys[1].id));
    assert_eq!(certificates, vec![member.pgp_keys[1].public_key.clone()]);
    for index in [0, 3, usize::MAX] {
        assert!(
            select_participants_with_choice(
                &opts,
                std::slice::from_ref(&member),
                true,
                false,
                |_| Ok(index),
            )
            .is_err(),
            "out-of-range selection {index} must not fall back to WebAuthn"
        );
    }
    for profile in [Profile::Classical, Profile::HybridRequired] {
        opts.profile = profile;
        let error = select_participants_with_choice(
            &opts,
            std::slice::from_ref(&member),
            false,
            false,
            |_| panic!("noninteractive prompt"),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("--pgp-key USER=KEY"), "{error}");
        assert!(!error.contains("WebAuthn"), "{error}");
    }
}

fn options(users: Vec<Uuid>) -> Options {
    Options {
        keyring: None,
        keyring_file: None,
        hybrid_local: None,
        profile: Profile::Classical,
        classical_holders: vec![],
        threshold: None,
        max: None,
        no_upload: false,
        name: None,
        labels: vec![],
        holders: users
            .into_iter()
            .map(|user| HolderSelection {
                user: UserSelector::Id(user),
                webauthn: false,
            })
            .collect(),
        pgp_keys: vec![],
        keymaker_url: None,
        keymaker_pcr_policy: None,
    }
}

#[test]
fn selection_requires_explicit_webauthn_and_pgp_ownership() {
    let user = Uuid::new_v4();
    let key = Uuid::new_v4();
    let mut member = Member {
        user_id: user,
        username: "holder".into(),
        pgp_keys: vec![],
        webauthn_credentials: 2,
        webauthn_uv_credentials: 1,
    };
    let mut opts = options(vec![user]);
    for interactive in [false, true] {
        assert!(
            select_participants_with_choice(
                &opts,
                std::slice::from_ref(&member),
                interactive,
                false,
                |_| panic!("a missing external PGP key must not prompt or fall back to WebAuthn"),
            )
            .is_err()
        );
    }
    opts.holders[0].webauthn = true;
    let (holders, certs) = select_participants(&opts, &[member.clone()], false, false).unwrap();
    assert_eq!(holders.len(), 1);
    assert_eq!(holders[0].key_source, "caution_backed_pgp");
    assert!(certs.is_empty());
    member.pgp_keys.push(RegisteredKey {
        id: key,
        ..registered_key(sequoia_openpgp::Profile::RFC4880)
    });
    opts.pgp_keys.push(PgpSelection {
        user: UserSelector::Id(user),
        key: PgpKeySelector::Id(key),
    });
    assert!(select_participants(&opts, &[member.clone()], false, false).is_err());
    opts.holders[0].webauthn = false;
    let (holders, certs) = select_participants(&opts, &[member.clone()], false, false).unwrap();
    assert_eq!(holders[0].key_source, "existing_pgp");
    assert_eq!(certs, vec![member.pgp_keys[0].public_key.clone()]);
    opts.pgp_keys[0].key = PgpKeySelector::Id(Uuid::new_v4());
    assert!(select_participants(&opts, &[member], false, false).is_err());
}

#[test]
fn selection_without_custody_fails_before_prompting() {
    let user = Uuid::new_v4();
    let member = Member {
        user_id: user,
        username: "holder".into(),
        pgp_keys: vec![],
        webauthn_credentials: 0,
        webauthn_uv_credentials: 0,
    };
    for interactive in [false, true] {
        let mut opts = options(vec![user]);
        opts.holders[0].webauthn = true;
        let error = select_participants(&opts, std::slice::from_ref(&member), interactive, false)
            .unwrap_err();
        assert!(error.to_string().contains("no registered credentials"));
    }
}

#[test]
fn duplicate_users_and_overrides_are_rejected() {
    let user = Uuid::new_v4();
    let member = Member {
        user_id: user,
        username: "holder".into(),
        pgp_keys: vec![],
        webauthn_credentials: 1,
        webauthn_uv_credentials: 1,
    };
    let mut opts = options(vec![user, user]);
    for holder in &mut opts.holders {
        holder.webauthn = true;
    }
    assert!(select_participants(&opts, std::slice::from_ref(&member), false, false).is_err());
    opts.holders.pop();
    opts.holders[0].webauthn = false;
    opts.pgp_keys = vec![
        PgpSelection {
            user: UserSelector::Id(user),
            key: PgpKeySelector::Id(Uuid::new_v4())
        };
        2
    ];
    assert!(select_participants(&opts, &[member], false, false).is_err());
}

#[test]
fn trust_policy_is_required_and_fake_proofs_are_rejected() {
    assert!(parse_policy(r#"{"sets":[]}"#).is_err());
    assert!(parse_policy(r#"{"sets":[{"pcrs":{"0":"aa"}}]}"#).is_err());
    assert!(load_policy(Path::new("/nonexistent/pr391-policy.json")).is_err());
    let policy_json = serde_json::json!({"sets":[{"pcrs":{"0":"ab".repeat(48),"1":"cd".repeat(48),"2":"ef".repeat(48)}}]}).to_string();
    let policy = parse_policy(&policy_json).unwrap();
    let response = keymaker_models::Proofed {
        data: GenerateQuorumBundle::V1(v1::GenerateQuorumResponse {
            threshold: 1,
            max: 1,
            bundle_id: [1; 16],
            label: HashMap::new(),
            keyring: vec![],
            public_key: String::new(),
            shardfile: String::new(),
        }),
        necroproof: vec![1, 2, 3],
    };
    assert!(locksmith::bundle::load_response(response, &policy).is_err());
}

#[test]
fn local_keyring_keeps_all_holders_and_rejects_duplicates() {
    let make = || {
        let (cert, _) = sequoia_openpgp::cert::CertBuilder::new()
            .add_userid("test holder")
            .add_signing_subkey()
            .add_authentication_subkey()
            .add_storage_encryption_subkey()
            .generate()
            .unwrap();
        let mut bytes = Vec::new();
        cert.armored().serialize(&mut bytes).unwrap();
        String::from_utf8(bytes).unwrap()
    };
    let first = make();
    let second = make();
    let certs = public_certificates(&[first.clone(), second].concat()).unwrap();
    assert_eq!(certs.len(), 2);
    assert!(unique_certificates(&certs).is_ok());
    assert!(unique_certificates(&[first.clone(), first]).is_err());
}

fn armored_holder(suite: sequoia_openpgp::cert::CipherSuite) -> (String, String) {
    let (cert, _) = sequoia_openpgp::cert::CertBuilder::new()
        .set_cipher_suite(suite)
        .add_userid("ecc warning holder")
        .add_signing_subkey()
        .add_authentication_subkey()
        .add_storage_encryption_subkey()
        .generate()
        .unwrap();
    let mut bytes = Vec::new();
    cert.armored().serialize(&mut bytes).unwrap();
    (
        String::from_utf8(bytes).unwrap(),
        cert.fingerprint().to_string(),
    )
}

#[test]
fn warns_on_cv25519_encryption_subkey() {
    use sequoia_openpgp::cert::CipherSuite;
    let (cv25519, cv_fingerprint) = armored_holder(CipherSuite::Cv25519);
    let (p256, p256_fingerprint) = armored_holder(CipherSuite::P256);
    let warnings = unique_certificates(&[cv25519, p256]).unwrap();
    assert_eq!(
        warnings,
        [
            format!(
                "Holder {cv_fingerprint} uses a 256-bit curve key (Cv25519). Prefer RSA-3072 or larger, or P-384. This holder still works."
            ),
            format!(
                "Holder {p256_fingerprint} uses a 256-bit curve key (NIST P-256). Prefer RSA-3072 or larger, or P-384. This holder still works."
            ),
        ]
    );
}

/// An RSA-3072 holder plus one extra storage-encryption subkey that Sequoia cannot generate.
fn armored_holder_with_extra_subkey(
    algo: sequoia_openpgp::types::PublicKeyAlgorithm,
    mpis: sequoia_openpgp::crypto::mpi::PublicKey,
) -> (String, String) {
    use sequoia_openpgp::{
        cert::{CertBuilder, CipherSuite},
        packet::{
            Key, Packet,
            key::{Key4, PublicParts, SubordinateRole},
            signature::SignatureBuilder,
        },
        types::{KeyFlags, SignatureType},
    };
    let (cert, _) = CertBuilder::new()
        .set_cipher_suite(CipherSuite::RSA3k)
        .add_userid("extra subkey holder")
        .add_signing_subkey()
        .add_authentication_subkey()
        .add_storage_encryption_subkey()
        .generate()
        .unwrap();
    let key: Key<PublicParts, SubordinateRole> =
        Key4::new(std::time::SystemTime::now(), algo, mpis)
            .unwrap()
            .into();
    let mut signer = cert
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .unwrap()
        .into_keypair()
        .unwrap();
    let binding = key
        .bind(
            &mut signer,
            &cert,
            SignatureBuilder::new(SignatureType::SubkeyBinding)
                .set_key_flags(KeyFlags::empty().set_storage_encryption())
                .unwrap(),
        )
        .unwrap();
    let (cert, _) = cert
        .insert_packets(vec![Packet::from(key), binding.into()])
        .unwrap();
    let mut bytes = Vec::new();
    cert.armored().serialize(&mut bytes).unwrap();
    (
        String::from_utf8(bytes).unwrap(),
        cert.fingerprint().to_string(),
    )
}

#[test]
fn warns_for_secp256k1_and_x25519_subkeys_through_the_real_path() {
    use sequoia_openpgp::{
        crypto::mpi::{MPI, PublicKey},
        types::{Curve, HashAlgorithm, PublicKeyAlgorithm, SymmetricAlgorithm},
    };
    let mut point = vec![0x04u8];
    point.extend_from_slice(&[7u8; 64]);
    let (secp256k1, secp_fingerprint) = armored_holder_with_extra_subkey(
        PublicKeyAlgorithm::ECDH,
        PublicKey::ECDH {
            curve: Curve::from_oid(&[0x2B, 0x81, 0x04, 0x00, 0x0A]),
            q: MPI::new(&point),
            hash: HashAlgorithm::SHA256,
            sym: SymmetricAlgorithm::AES256,
        },
    );
    let (x25519, x25519_fingerprint) = armored_holder_with_extra_subkey(
        PublicKeyAlgorithm::X25519,
        PublicKey::X25519 { u: [9; 32] },
    );
    // Each holder also has an RSA-3072 storage-encryption subkey and is otherwise valid.
    let warnings = unique_certificates(&[secp256k1, x25519]).unwrap();
    assert_eq!(
        warnings,
        [
            format!(
                "Holder {secp_fingerprint} uses a 256-bit curve key (secp256k1). Prefer RSA-3072 or larger, or P-384. This holder still works."
            ),
            format!(
                "Holder {x25519_fingerprint} uses a 256-bit curve key (X25519). Prefer RSA-3072 or larger, or P-384. This holder still works."
            ),
        ]
    );
}

#[test]
fn warns_once_per_holder_with_several_matching_subkeys() {
    use sequoia_openpgp::cert::CipherSuite;
    let (cert, _) = sequoia_openpgp::cert::CertBuilder::new()
        .set_cipher_suite(CipherSuite::Cv25519)
        .add_userid("two encryption subkeys")
        .add_signing_subkey()
        .add_authentication_subkey()
        .add_storage_encryption_subkey()
        .add_storage_encryption_subkey()
        .generate()
        .unwrap();
    let mut bytes = Vec::new();
    cert.armored().serialize(&mut bytes).unwrap();
    let warnings = unique_certificates(&[String::from_utf8(bytes).unwrap()]).unwrap();
    assert_eq!(warnings.len(), 1);
}

#[test]
fn no_warning_for_rsa3072_or_p384() {
    use sequoia_openpgp::cert::CipherSuite;
    let holders = [CipherSuite::RSA3k, CipherSuite::P384]
        .map(|suite| armored_holder(suite).0)
        .to_vec();
    assert!(unique_certificates(&holders).unwrap().is_empty());
}

#[test]
fn ecc_256_labels_cover_every_listed_key_type() {
    use sequoia_openpgp::{
        crypto::mpi::{MPI, PublicKey},
        types::{Curve, HashAlgorithm, PublicKeyAlgorithm, SymmetricAlgorithm},
    };
    let ecdh = |curve| PublicKey::ECDH {
        curve,
        q: MPI::new(&[4]),
        hash: HashAlgorithm::SHA256,
        sym: SymmetricAlgorithm::AES256,
    };
    let label = |curve| ecc_256_label(PublicKeyAlgorithm::ECDH, &ecdh(curve));
    assert_eq!(label(Curve::Cv25519), Some("Cv25519"));
    assert_eq!(label(Curve::NistP256), Some("NIST P-256"));
    assert_eq!(label(Curve::BrainpoolP256), Some("brainpoolP256r1"));
    assert_eq!(
        label(Curve::from_oid(&[0x2B, 0x81, 0x04, 0x00, 0x0A])),
        Some("secp256k1")
    );
    assert_eq!(label(Curve::NistP384), None);
    assert_eq!(label(Curve::NistP521), None);
    assert_eq!(label(Curve::BrainpoolP512), None);
    let rsa = PublicKey::RSA {
        e: MPI::new(&[1, 0, 1]),
        n: MPI::new(&[1]),
    };
    assert_eq!(
        ecc_256_label(PublicKeyAlgorithm::RSAEncryptSign, &rsa),
        None
    );
    assert_eq!(
        ecc_256_label(
            PublicKeyAlgorithm::X25519,
            &PublicKey::X25519 { u: [9; 32] }
        ),
        Some("X25519")
    );
}

mod recipients {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/quorum_certificates.rs"
    ));
}

#[test]
fn rejects_shared_recipients_including_notations_and_expired_keys() {
    for notation in [
        None,
        Some("organization-id@caution.co"),
        Some("bundle-id@caution.co"),
    ] {
        for expired in [false, true] {
            for different_timestamps in [false, true] {
                let certs = recipients::shared_recipient(notation, expired, different_timestamps);
                for cert in &certs {
                    assert!(public_certificates(cert).is_ok());
                }
                assert!(
                    unique_certificates(&certs)
                        .unwrap_err()
                        .to_string()
                        .contains("share an encryption key")
                );
            }
        }
    }
}

#[test]
fn quorum_parameters_match_original_selection() {
    // Both hosted and direct creation call this check after proof verification.
    let mut bundle = v1::GenerateQuorumResponse {
        bundle_id: [1; 16],
        label: HashMap::new(),
        keyring: vec![],
        public_key: String::new(),
        shardfile: String::new(),
        threshold: 3,
        max: 5,
    };
    assert!(check_quorum_parameters(&bundle, 3, 5).is_ok());
    bundle.threshold = 1;
    assert!(check_quorum_parameters(&bundle, 3, 5).is_err());
    bundle.threshold = 3;
    bundle.max = 4;
    assert!(check_quorum_parameters(&bundle, 3, 5).is_err());
}

#[test]
fn name_label_must_match_explicit_name() {
    let labels = HashMap::from([("name".into(), "prod".into())]);
    assert!(check_name_label(Some("staging"), &labels).is_err());
    assert!(check_name_label(Some("prod"), &labels).is_ok());
    assert!(check_name_label(None, &labels).is_ok());
    assert!(check_name_label(Some("prod"), &HashMap::new()).is_ok());
}

#[test]
fn saved_policy_is_preserved_and_replacement_is_rejected() {
    let dir = std::env::temp_dir().join(format!("quorum-policy-{}", Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("policy.json");
    let value = serde_json::json!({"sets":[{"pcrs":{
        "0":"ab".repeat(48), "1":"cd".repeat(48), "2":"ef".repeat(48)
    }}]});
    let text = value.to_string();
    let policy = parse_policy(&text).unwrap();
    assert!(check_saved_policy(&path, &policy).is_ok());
    save_policy_if_absent(&path, &text, &policy).unwrap();
    let formatted = serde_json::to_string_pretty(&value).unwrap();
    fs::write(&path, &formatted).unwrap();
    check_saved_policy(&path, &policy).unwrap();
    save_policy_if_absent(&path, &text, &policy).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), formatted);
    let other = parse_policy(&text.replace("abab", "acac")).unwrap();
    assert!(check_saved_policy(&path, &other).is_err());
    assert!(save_policy_if_absent(&path, "unused", &other).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), formatted);
    fs::write(&path, "broken").unwrap();
    let error = check_saved_policy(&path, &policy).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("saved local PCR policy is invalid")
    );
    assert!(std::error::Error::source(&error).is_some());
    assert!(save_policy_if_absent(&path, &text, &policy).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "broken");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn verified_hashes_are_saved_in_runtime_compatible_format() {
    let flat = serde_json::json!({
        "pcr0": "ab".repeat(48), "pcr1": "cd".repeat(48), "pcr2": "ef".repeat(48),
        "verified_at": "2026-09-24T13:10:39Z",
        "tls": {"domain": "keymaker.example.com", "certfp": "metadata"}
    })
    .to_string();
    let normalized = normalize_policy(&flat).unwrap();
    // Exercise the unchanged, pinned Locksmith parser, not only the CLI parser.
    let policy = KeymakerPcrPolicy::from_json(&normalized).unwrap();
    assert_eq!(policy.sets.len(), 1);
    assert_eq!(policy.sets[0].pcrs[&0], vec![0xab; 48]);
    assert_eq!(policy.sets[0].expires_at_unix_seconds, None);
    let dir = std::env::temp_dir().join(format!("quorum-normalize-{}", Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("policy.json");
    save_policy_if_absent(&path, &normalized, &policy).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), normalized);
    // Also support selecting a flat file already at the destination path.
    fs::write(&path, &flat).unwrap();
    check_saved_policy(&path, &policy).unwrap();
    save_policy_if_absent(&path, &normalized, &policy).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), normalized);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn normalization_preserves_multiple_sets_and_expiries() {
    let text = serde_json::json!({"sets": [
        {"pcrs": {"0": "ab".repeat(48), "1": "cd".repeat(48), "2": "ef".repeat(48)},
         "expires_at_unix_seconds": 42},
        {"pcrs": {"0": "12".repeat(48), "1": "34".repeat(48), "2": "56".repeat(48)}}
    ]})
    .to_string();
    assert_eq!(normalize_policy(&text).unwrap(), text);
    let policy = parse_policy(&text).unwrap();
    assert_eq!(policy.sets.len(), 2);
    assert_eq!(policy.sets[0].expires_at_unix_seconds, Some(42));
}

#[test]
fn normalization_rejects_incomplete_debug_and_ambiguous_inputs() {
    let valid = serde_json::json!({
        "pcr0": "ab".repeat(48), "pcr1": "cd".repeat(48), "pcr2": "ef".repeat(48)
    });
    for field in ["pcr0", "pcr1", "pcr2"] {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(normalize_policy(&missing.to_string()).is_err());
        for bad in [
            "00".repeat(48),
            "zz".repeat(48),
            "ab".repeat(47),
            "ab".repeat(49),
        ] {
            let mut input = valid.clone();
            input[field] = bad.into();
            assert!(normalize_policy(&input.to_string()).is_err());
        }
    }
    for (field, value) in [
        ("sets", serde_json::json!([])),
        ("expires_at_unix_seconds", serde_json::json!(42)),
        ("pcr3", serde_json::json!("ab".repeat(48))),
    ] {
        let mut input = valid.clone();
        input[field] = value;
        assert!(normalize_policy(&input.to_string()).is_err());
    }
}

/// Uses downloaded envelopes from the mock stack and a loopback app lookup.
/// No enclave connection or real share release is attempted.
#[cfg(feature = "e2e-testing-unsafe")]
#[tokio::test]
#[ignore = "run make test-quorum-mock"]
async fn downloaded_bundles_require_explicit_noninteractive_holder() {
    let work = PathBuf::from(std::env::var("QUORUM_RECOVERY_TEST_DIR").unwrap());
    let base_url = std::env::var("PUBLIC_CERTIFICATE_SERVICE_URL").unwrap();
    let config_path = work.join("recovery-client.json");
    fs::write(&config_path, serde_json::to_vec(&serde_json::json!({
        "session_id":"mock-recovery", "expires_at":"2099-01-01T00:00:00Z", "server_url":base_url,
    })).unwrap()).unwrap();
    fs::write(
        work.join(".caution/trusted_hashes.json"),
        serde_json::to_vec(&serde_json::json!({
            "pcr0":"ab".repeat(48), "pcr1":"ab".repeat(48), "pcr2":"ab".repeat(48),
        }))
        .unwrap(),
    )
    .unwrap();
    let client = ApiClient {
        base_url,
        client: reqwest::Client::new(),
        config_path,
        deployment_path: None,
        verbose: false,
        qr: false,
        access_token: None,
        workdir: Some(work.clone()),
        waiting: None,
    };
    for name in ["webauthn.json", "mixed.json"] {
        let error = crate::secrets::send_shard(
            &client,
            Some("quorum-test".into()),
            None,
            Some(work.join(name)),
            None,
            crate::share_release::Options::default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(error, crate::secrets::SendShardError::SelectHolder { .. }),
            "{name}: {error}"
        );
    }
}

#[test]
fn selector_parsing_and_uuid_precedence() {
    for blank in ["", "  "] {
        assert!(blank.parse::<UserSelector>().is_err());
    }
    assert_eq!(
        " ALIce ".parse::<UserSelector>().unwrap(),
        UserSelector::Username("alice".into())
    );
    let id = Uuid::new_v4();
    let member = Member {
        user_id: Uuid::new_v4(),
        username: id.to_string(),
        pgp_keys: vec![],
        webauthn_credentials: 1,
        webauthn_uv_credentials: 1,
    };
    let selector: UserSelector = id.to_string().parse().unwrap();
    assert!(
        selector.resolve(std::slice::from_ref(&member)).is_err(),
        "UUIDs never fall back to usernames"
    );
    let actual = Member {
        user_id: id,
        username: "alice".into(),
        ..member.clone()
    };
    assert_eq!(selector.resolve(&[member, actual]).unwrap().user_id, id);
    let key = Uuid::new_v4();
    let parsed = format!(" ALICE = {key} ").parse::<PgpSelection>().unwrap();
    assert_eq!(parsed.user, UserSelector::Username("alice".into()));
    for input in [format!("={key}"), "alice=bad-key".into(), "alice".into()] {
        assert!(input.parse::<PgpSelection>().is_err());
    }
    let parsed = TestCli::try_parse_from([
        "caution",
        "init",
        "--holder",
        "alice=external-pgp",
        "--holder",
        &format!("{id}=webauthn"),
        "--pgp-key",
        &format!("alice={key}"),
    ])
    .unwrap();
    let crate::SecretCommands::Init(options) = parsed.secret else {
        panic!("wrong command")
    };
    assert_eq!(
        options
            .holders
            .iter()
            .map(|holder| &holder.user)
            .collect::<Vec<_>>(),
        vec![
            &UserSelector::Username("alice".into()),
            &UserSelector::Id(id)
        ]
    );
    assert!(!options.holders[0].webauthn);
    assert!(options.holders[1].webauthn);
    assert!(TestCli::try_parse_from(["caution", "init", "--holder", "alice"]).is_err());
}

#[test]
fn username_resolution_preserves_order_and_uuid_payloads() {
    let members: Vec<_> = ["alice", "bob"]
        .into_iter()
        .map(|name| Member {
            user_id: Uuid::new_v4(),
            username: name.into(),
            webauthn_credentials: 1,
            webauthn_uv_credentials: 1,
            pgp_keys: vec![registered_key(sequoia_openpgp::Profile::RFC4880)],
        })
        .collect();
    let ids = options(vec![members[1].user_id, members[0].user_id]);
    let mut names = options(vec![]);
    names.holders = vec![
        " BOB =external-pgp".parse().unwrap(),
        HolderSelection {
            user: UserSelector::Id(members[0].user_id),
            webauthn: false,
        },
    ];
    names.pgp_keys = vec![PgpSelection {
        user: "bob".parse().unwrap(),
        key: PgpKeySelector::Id(members[1].pgp_keys[0].id),
    }];
    let expected = select_participants(&ids, &members, false, false).unwrap();
    let actual = select_participants(&names, &members, false, false).unwrap();
    assert_eq!(
        serde_json::to_value(&actual.0).unwrap(),
        serde_json::to_value(&expected.0).unwrap()
    );
    assert_eq!(actual.1, expected.1);
    // Overrides can use a different spelling of the same selected user.
    names.pgp_keys.push(PgpSelection {
        user: "ALICE".parse().unwrap(),
        key: PgpKeySelector::Id(members[0].pgp_keys[0].id),
    });
    assert!(select_participants(&names, &members, true, true).is_ok());
    names.pgp_keys.pop();
    names.holders[1].webauthn = true;
    assert!(
        select_participants(&names, &members, true, true)
            .unwrap_err()
            .to_string()
            .contains(DIRECT_WEBAUTHN_ERROR)
    );
    names.holders[1].webauthn = false;
    names.holders.push("alice=external-pgp".parse().unwrap());
    assert!(
        select_participants(&names, &members, false, false)
            .unwrap_err()
            .to_string()
            .contains("duplicate organization holder")
    );
    names.holders.pop();
    names.pgp_keys.push(PgpSelection {
        user: UserSelector::Id(members[1].user_id),
        key: PgpKeySelector::Id(members[1].pgp_keys[0].id),
    });
    assert!(
        select_participants(&names, &members, false, false)
            .unwrap_err()
            .to_string()
            .contains("distinct selected users")
    );
    names.pgp_keys.pop();
    names.holders = vec!["alice=external-pgp".parse().unwrap()];
    assert!(
        select_participants(&names, &members, false, false)
            .unwrap_err()
            .to_string()
            .contains("distinct selected users")
    );
    names.pgp_keys = vec![PgpSelection {
        user: "alice".parse().unwrap(),
        key: PgpKeySelector::Id(members[1].pgp_keys[0].id),
    }];
    assert!(
        select_participants(&names, &members, false, false)
            .unwrap_err()
            .to_string()
            .contains("does not belong")
    );
}

#[test]
fn unknown_partial_and_ambiguous_names_are_rejected() {
    let first = Member {
        user_id: Uuid::new_v4(),
        username: "Alice".into(),
        pgp_keys: vec![],
        webauthn_credentials: 1,
        webauthn_uv_credentials: 1,
    };
    for name in ["unknown", "ali"] {
        assert!(
            name.parse::<UserSelector>()
                .unwrap()
                .resolve(std::slice::from_ref(&first))
                .err()
                .unwrap()
                .to_string()
                .contains("unknown")
        );
    }
    let second = Member {
        user_id: Uuid::new_v4(),
        username: "alice".into(),
        ..first.clone()
    };
    assert!(
        "alice"
            .parse::<UserSelector>()
            .unwrap()
            .resolve(&[first, second])
            .err()
            .unwrap()
            .to_string()
            .contains("ambiguous")
    );
}

#[test]
fn per_holder_custody_is_explicit_and_mixed() {
    let alice = Uuid::new_v4();
    let bob = Uuid::new_v4();
    let members = vec![
        Member {
            user_id: alice,
            username: "alice".into(),
            pgp_keys: vec![],
            webauthn_credentials: 1,
            webauthn_uv_credentials: 1,
        },
        Member {
            user_id: bob,
            username: "bob".into(),
            pgp_keys: vec![registered_key(sequoia_openpgp::Profile::RFC4880)],
            webauthn_credentials: 1,
            webauthn_uv_credentials: 1,
        },
    ];
    let mut options = options(vec![]);
    options.holders = vec!["alice=webauthn".parse().unwrap()];
    assert_eq!(
        select_participants(&options, &members, false, false)
            .unwrap()
            .0[0]
            .key_source,
        "caution_backed_pgp"
    );
    options.holders = vec![
        "alice=webauthn".parse().unwrap(),
        "bob=external-pgp".parse().unwrap(),
    ];
    let (participants, _) = select_participants(&options, &members, false, false).unwrap();
    assert_eq!(participants.len(), 2);
    assert_eq!(participants[0].key_source, "caution_backed_pgp");
    assert_eq!(participants[1].key_source, "existing_pgp");
    assert_eq!(participants[1].pgp_key_id, Some(members[1].pgp_keys[0].id));
    options.holders = vec!["alice=external-pgp".parse().unwrap()];
    assert!(select_participants(&options, &members, false, false).is_err());
    options.holders = vec![
        "alice=webauthn".parse().unwrap(),
        "alice=webauthn".parse().unwrap(),
    ];
    assert!(select_participants(&options, &members, false, false).is_err());
    assert!("alice=pgp".parse::<HolderSelection>().is_err());
}

#[test]
fn holder_flags_parse_and_reject_removed_selector_styles() {
    assert!(
        TestCli::try_parse_from([
            "caution",
            "init",
            "--holder",
            "alice=webauthn",
            "--holder",
            "bob=external-pgp"
        ])
        .is_ok()
    );
    assert!(
        TestCli::try_parse_from([
            "caution",
            "init",
            "--holder",
            "alice=webauthn",
            "--from-org-users",
            "bob"
        ])
        .is_err()
    );
    assert!(
        TestCli::try_parse_from([
            "caution",
            "init",
            "--holder",
            "alice=webauthn",
            "--caution-backed"
        ])
        .is_err()
    );
}

#[test]
fn rejects_shared_ecdh_recipients_with_different_kdf_parameters() {
    use sequoia_openpgp::types::{HashAlgorithm, SymmetricAlgorithm};
    for kdf in [
        (HashAlgorithm::SHA512, SymmetricAlgorithm::AES256),
        (HashAlgorithm::SHA256, SymmetricAlgorithm::AES128),
        (HashAlgorithm::SHA512, SymmetricAlgorithm::AES128),
    ] {
        let certs = recipients::shared_recipient_with_kdf(None, false, false, Some(kdf), false);
        for cert in &certs {
            assert!(unique_certificates(std::slice::from_ref(cert)).is_ok());
        }
        assert!(
            unique_certificates(&certs)
                .unwrap_err()
                .to_string()
                .contains("share an encryption key")
        );
    }
}

#[test]
fn accepts_repeated_ecdh_keys_within_one_holder_only() {
    use sequoia_openpgp::{
        parse::Parse,
        policy::StandardPolicy,
        types::{HashAlgorithm, SymmetricAlgorithm},
    };
    for kdf in [
        (HashAlgorithm::SHA512, SymmetricAlgorithm::AES256),
        (HashAlgorithm::SHA256, SymmetricAlgorithm::AES128),
        (HashAlgorithm::SHA512, SymmetricAlgorithm::AES128),
    ] {
        let certs = recipients::shared_recipient_with_kdf(None, false, false, Some(kdf), true);
        let repeated_cert = sequoia_openpgp::Cert::from_bytes(certs[0].as_bytes()).unwrap();
        assert_eq!(
            repeated_cert
                .keys()
                .with_policy(&StandardPolicy::new(), None)
                .supported()
                .alive()
                .revoked(false)
                .for_storage_encryption()
                .count(),
            3
        );
        let repeated = certs[0].clone();
        let shared = certs[1].clone();
        let independent = recipients::shared_recipient(None, false, false).remove(0);
        assert!(unique_certificates(std::slice::from_ref(&repeated)).is_ok());
        assert!(unique_certificates(&[repeated.clone(), independent]).is_ok());
        for pair in [[repeated.clone(), shared.clone()], [shared, repeated]] {
            assert!(
                unique_certificates(&pair)
                    .unwrap_err()
                    .to_string()
                    .contains("share an encryption key")
            );
        }
    }
}

#[test]
fn passkey_eligibility_fails_closed_on_unknown_uv_and_oversized_snapshots() {
    let mut value = serde_json::json!({"user_id":Uuid::new_v4(), "username":"holder", "pgp_keys":[], "webauthn_credentials":1});
    let member: Member = serde_json::from_value(value.clone()).unwrap();
    assert!(member.custody_error().unwrap().contains("verify a passkey"));
    let mut opts = options(vec![member.user_id]);
    opts.holders[0].webauthn = true;
    assert!(select_participants(&opts, &[member], false, false).is_err());
    value["webauthn_uv_credentials"] = serde_json::json!(1);
    for count in [0, 1, 64, 65] {
        value["webauthn_credentials"] = serde_json::json!(count);
        let member: Member = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(member.custody_error().is_none(), (1..=64).contains(&count));
        let mut opts = options(vec![member.user_id]);
        opts.holders[0].webauthn = true;
        assert_eq!(
            select_participants(&opts, std::slice::from_ref(&member), false, false).is_ok(),
            (1..=64).contains(&count)
        );
        assert!(!pgp_selection_menu(&member).contains("Passkey"));
    }
}

#[test]
fn profile_defaults_to_classical() {
    let parsed = TestCli::try_parse_from(["caution", "init", "pgp.asc"]).unwrap();
    let crate::SecretCommands::Init(opts) = parsed.secret else {
        panic!("init")
    };
    assert_eq!(opts.profile, Profile::Classical);
    let parsed = crate::Cli::try_parse_from([
        "caution",
        "quorum",
        "init",
        "--keyring",
        "pgp.asc",
        "--profile",
        "hybrid-required",
        "--classical-holder",
        &"AB".repeat(20),
        "--threshold",
        "2",
    ])
    .unwrap();
    let crate::Commands::Secret {
        command: crate::SecretCommands::Init(opts),
    } = parsed.command
    else {
        panic!("init")
    };
    assert_eq!(opts.profile, Profile::HybridRequired);
    assert_eq!(opts.classical_holders, ["ab".repeat(20)]);
}

#[test]
fn creation_summary_says_how_many_pq_shares_an_unlock_needs() {
    let row = |name: &str, approval: &str, share: &str| -> HolderRow {
        let certificate = (approval == "External PGP").then(|| "AB".repeat(20));
        let [name, approval, share] = [name, approval, share].map(|cell| Some(cell.to_owned()));
        [name, approval, share, certificate]
    };
    let card = row("Holder 1", "External PGP", "Classical");
    let summary = |rows: &[HolderRow], needed| {
        creation_summary(
            Some("db\u{202e}"),
            (2, rows.len()),
            "the Keymaker at https://k",
            rows,
            Some(needed),
        )
    };
    assert_eq!(
        summary(&[card.clone(), row("bob", "Passkey", "Post-quantum")], 1),
        format!(
            "New quorum db\\u{{202e}}: post-quantum, 2 of 2 holders required, created by the Keymaker at https://k\n\n\
             HOLDER    APPROVES WITH  SHARE         CERTIFICATE\n\
             Holder 1  External PGP   Classical     {}\n\
             bob       Passkey        Post-quantum\n\n\
             Every unlock needs at least 1 post-quantum share.\n\
             Passkey approvals use P-256, which is not post-quantum.",
            "AB".repeat(20)
        )
    );
    let pgp_only = summary(&[card, row("al", "External PGP", "Post-quantum")], 2);
    assert!(pgp_only.ends_with("Every unlock needs at least 2 post-quantum shares."));
}

#[test]
fn hybrid_preflight_accepts_webauthn_below_the_classical_limit() {
    let mut opts = options(vec![Uuid::new_v4()]);
    opts.profile = Profile::HybridRequired;
    opts.holders[0].webauthn = true;
    opts.prepare().unwrap();
    // Passkey holders never raise the number of classical holders that a threshold allows.
    opts.classical_holders = vec!["11".repeat(20)];
    assert!(opts.prepare().is_err());
    opts.threshold = Some(2);
    opts.prepare().unwrap();
}

#[test]
fn hybrid_rejects_classical_at_threshold() {
    let mut opts = options(vec![]);
    opts.profile = Profile::HybridRequired;
    opts.threshold = Some(2);
    opts.classical_holders = vec!["11".repeat(20), "22".repeat(20)];
    let error = opts.validate_profile().unwrap_err().to_string();
    assert!(
        error.contains("classical holder count 2") && error.contains("threshold 2"),
        "{error}"
    );
    opts.profile = Profile::Classical;
    assert!(opts.validate_profile().is_err());
}

use crate::tests::hybrid::hybrid_cert;

fn armor(cert: &Cert) -> String {
    let mut bytes = Vec::new();
    cert.armored().serialize(&mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn hybrid_selects_exactly_one_live_subkey_per_holder() {
    let a = hybrid_cert(1);
    let b = hybrid_cert(1);
    let certs = [armor(&a), armor(&b)];
    let classical = [hex::encode(b.fingerprint().as_bytes())];
    let holders = select_hybrid_holders(&certs, &classical, 2, 0).unwrap();
    assert!(matches!(holders[0], v2::Holder::Hybrid { .. }));
    assert_eq!(holders[0].encryption_key().algorithm(), 35);
    assert!(matches!(holders[1], v2::Holder::Classical { .. }));
    assert_eq!(holders[1].encryption_key().algorithm(), 18);
    assert!(select_hybrid_holders(&certs, &["aa".repeat(20)], 2, 0).is_err());
    for count in [0, 2] {
        let bad = hybrid_cert(count);
        let error = select_hybrid_holders(&[armor(&bad)], &[], 1, 0)
            .unwrap_err()
            .to_string();
        for word in [
            &bad.fingerprint().to_string(),
            "sq",
            "rPGP",
            "OpenPGP.js",
            "GopenPGP",
            "GnuPG",
        ] {
            assert!(error.contains(word), "{error}");
        }
    }
}

#[tokio::test]
async fn hybrid_failure_does_not_retry_v1() {
    use axum::{
        Json, Router,
        http::StatusCode,
        routing::{get, post},
    };
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex};
    let dir = tempfile::tempdir().unwrap();
    let keyring = dir.path().join("keys.asc");
    let policy = dir.path().join("policy.json");
    let classical = hybrid_cert(0);
    let fp = hex::encode(classical.fingerprint().as_bytes());
    fs::write(
        &keyring,
        [armor(&hybrid_cert(1)), armor(&classical)].concat(),
    )
    .unwrap();
    fs::write(
        &policy,
        json!({"sets":[{"pcrs":{"0":"ab".repeat(48),"1":"ab".repeat(48),"2":"ab".repeat(48)}}]})
            .to_string(),
    )
    .unwrap();
    for (direct, profile, status) in [
        (false, Profile::Classical, StatusCode::BAD_REQUEST),
        (false, Profile::HybridRequired, StatusCode::BAD_REQUEST),
        (
            false,
            Profile::HybridRequired,
            StatusCode::TEMPORARY_REDIRECT,
        ),
        (
            true,
            Profile::HybridRequired,
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    ] {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let posts = calls.clone();
        let path = if direct {
            "/generate_quorum"
        } else {
            "/api/quorum-bundles/from-org-users"
        };
        let app = Router::new()
            .route(
                "/api/access-tokens/me",
                get(|| async { Json(json!({"organization_id":Uuid::from_u128(1)})) }),
            )
            .route(
                path,
                post(move |Json(body): Json<Value>| {
                    posts.lock().unwrap().push(body);
                    async move {
                        (
                            status,
                            [("location", path)],
                            Json(json!({"error":"unsupported profile"})),
                        )
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = ApiClient {
            base_url: url.clone(),
            client: reqwest::Client::new(),
            config_path: dir.path().join("session.json"),
            deployment_path: None,
            verbose: false,
            qr: false,
            access_token: Some("test-token".into()),
            workdir: None,
            waiting: None,
        };
        let mut opts = options(vec![]);
        opts.threshold = Some(2);
        opts.profile = profile;
        if profile == Profile::HybridRequired {
            opts.classical_holders.push(fp.clone());
        }
        opts.keyring = Some(keyring.clone());
        opts.keymaker_pcr_policy = Some(policy.clone());
        opts.keymaker_url = direct.then_some(url);
        opts.no_upload = direct;
        let error = run_inner(&client, opts, false, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(status.as_str()) && error.contains("not retried"),
            "{error}"
        );
        server.abort();
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let body = &calls[0];
        if direct {
            assert_eq!(body["version"], "V2");
            assert_eq!(body["application_scope"], "Standalone");
            assert_eq!(
                body["keyring"][0]["Hybrid"]["encryption_key"]["algorithm"],
                35
            );
        } else if profile == Profile::HybridRequired {
            assert_eq!(body["profile"], "hybrid_required");
            assert_eq!(body["classical_holders"], json!([fp]));
            assert_eq!(body["allow_caution_backed_keys"], false);
        } else {
            assert!(body.get("profile").is_none() && body.get("classical_holders").is_none());
        }
    }
}

#[test]
fn hybrid_response_must_match_scope_profile_and_selected_keys() {
    let certs = [armor(&hybrid_cert(1)), armor(&hybrid_cert(1))];
    let keyring = select_hybrid_holders(&certs, &[], 2, 0).unwrap();
    let scope = ApplicationScope::Organization {
        organization_id: [3; 16],
    };
    let selection = HybridSelection::new(keyring.clone(), 2, &[], scope).unwrap();
    // Exercise the selection comparison separately from Locksmith's proof and packet checks.
    let mut data = v2::GenerateQuorumResponse {
        bundle_id: [1; 16],
        label: Default::default(),
        threshold: 2,
        max: 2,
        keyring: keyring.clone(),
        application_scope: selection.scope.clone(),
        crypto_profile: v2::CRYPTO_PROFILE.into(),
        derivation_profile: v2::DERIVATION_PROFILE.into(),
        minimum_share_transport: v2::MINIMUM_SHARE_TRANSPORT.into(),
        shardfile: String::new(),
        public_key: String::new(),
        application_key: keyring[0].encryption_key().clone(),
    };
    selection.check(&data).unwrap();
    data.application_scope = ApplicationScope::Standalone;
    assert!(selection.check(&data).is_err());
    data.application_scope = ApplicationScope::Organization {
        organization_id: [4; 16],
    };
    assert!(selection.check(&data).is_err());
    data.application_scope = selection.scope.clone();
    data.crypto_profile = "classical".into();
    assert!(selection.check(&data).is_err());
    data.crypto_profile = v2::CRYPTO_PROFILE.into();
    let Holder::Hybrid { encryption_key, .. } = &mut data.keyring[0] else {
        unreachable!()
    };
    *encryption_key = keyring[1].encryption_key().clone();
    assert!(selection.check(&data).is_err());
}

#[test]
fn classical_holder_needs_one_classical_storage_subkey() {
    use sequoia_openpgp::cert::CertBuilder;
    let (card, _) = CertBuilder::new()
        .add_userid("ambiguous")
        .add_signing_subkey()
        .add_authentication_subkey()
        .add_storage_encryption_subkey()
        .add_storage_encryption_subkey()
        .generate()
        .unwrap();
    let fp = card.fingerprint();
    let error = select_hybrid_holders(
        &[armor(&card), armor(&hybrid_cert(1))],
        &[hex::encode(fp.as_bytes())],
        2,
        0,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains(&fp.to_string()) && error.contains("exactly one live classical"));
}

#[test]
fn passkey_slots_match_only_passkey_holders_of_one_generation() {
    let participant = |key_source| Participant {
        user_id: Uuid::new_v4(),
        key_source,
        pgp_key_id: None,
        primary_fingerprint: None,
    };
    let certs = [armor(&hybrid_cert(1)), armor(&hybrid_cert(1))];
    let pgp = select_hybrid_holders(&certs, &[], 4, 2).unwrap();
    let web = |generation: u32| {
        let holder = &select_hybrid_holders(&[armor(&hybrid_cert(1))], &[], 1, 0).unwrap()[0];
        Holder::webauthn(
            vec!["credential".into()],
            holder.cert().to_owned(),
            holder.encryption_key().clone(),
            generation.try_into().unwrap(),
        )
        .unwrap()
    };
    // One local certificate, then a passkey, a registered certificate and a passkey.
    let participants = ["caution_backed_pgp", "existing_pgp", "caution_backed_pgp"];
    let selection = HybridSelection::new(
        pgp.clone(),
        1,
        &participants.map(participant),
        ApplicationScope::Standalone,
    )
    .unwrap();
    let good = [pgp[0].clone(), web(2), pgp[1].clone(), web(2)];
    assert!(selection.holders_match(&good));
    let replaced = |position: usize, holder: Holder| {
        let mut changed = good.clone();
        changed[position] = holder;
        changed
    };
    for (name, returned) in [
        ("PGP holder in a passkey slot", replaced(1, pgp[1].clone())),
        ("passkey in a PGP slot", replaced(2, web(2))),
        ("another PGP holder", replaced(0, pgp[1].clone())),
        ("another generation", replaced(3, web(3))),
    ] {
        assert!(!selection.holders_match(&returned), "{name}");
    }
    assert!(!selection.holders_match(&good[..3]));
    assert!(!selection.holders_match(&[&good[..], &[web(2)]].concat()));
    // A direct Keymaker request never carries passkey holders.
    let error = selection.direct_keyring().unwrap_err().to_string();
    assert!(error.contains(DIRECT_WEBAUTHN_ERROR), "{error}");
}

/// The refusal and its cause.
fn refusal(result: Result<Vec<Holder>, InitError>) -> String {
    let error = result.unwrap_err();
    let cause = std::error::Error::source(&error).map(ToString::to_string);
    format!("{error}: {}", cause.unwrap_or_default())
}

fn fingerprints(certs: &[Cert]) -> Vec<String> {
    certs
        .iter()
        .map(|cert| hex::encode(cert.fingerprint().as_bytes()))
        .collect()
}

#[test]
fn preflight_beside_passkeys_agrees_with_the_check_of_the_whole_quorum() {
    let web = |cert: &Cert| {
        let holder = &select_hybrid_holders(&[armor(cert)], &[], 1, 0).unwrap()[0];
        let key = holder.encryption_key().clone();
        let generation = 2.try_into().unwrap();
        Holder::webauthn(vec!["credential".into()], armor(cert), key, generation).unwrap()
    };
    let hybrid: Vec<_> = (0..64).map(|_| hybrid_cert(1)).collect();
    let classical: Vec<_> = (0..63).map(|_| hybrid_cert(0)).collect();
    // Numbers of classical, hybrid and passkey holders, and the lowest and highest threshold.
    for (cards, keys, passkeys, lowest, highest) in [
        (0, 0, 1, 1, 1),
        (1, 0, 1, 2, 2),
        (2, 0, 1, 3, 3),
        (2, 0, 3, 3, 5),
        (1, 1, 1, 2, 3),
        (0, 2, 1, 1, 3),
        (63, 0, 1, 64, 64),
        (0, 1, 63, 1, 64),
        (62, 1, 1, 63, 64),
    ] {
        let pgp = [&classical[..cards], &hybrid[..keys]].concat();
        let certs: Vec<_> = pgp.iter().map(armor).collect();
        let declared = fingerprints(&classical[..cards]);
        let webs: Vec<_> = hybrid[keys..].iter().take(passkeys).map(web).collect();
        assert_eq!(webs.len(), passkeys);
        let total = cards + keys + passkeys;
        for threshold in [0, lowest - 1, lowest, highest, highest + 1, highest + 2] {
            let accepted = (lowest..=highest).contains(&threshold);
            let name = format!("{threshold} of {cards}+{keys}+{passkeys}");
            let result = select_hybrid_holders(&certs, &declared, threshold, passkeys);
            assert_eq!(result.is_ok(), accepted, "{name}");
            let Ok(holders) = result else { continue };
            // Only the PGP holders come back.
            assert_eq!(holders.len(), pgp.len(), "{name}");
            for (holder, cert) in holders.iter().zip(&certs) {
                assert_eq!(holder.cert(), cert, "{name}");
            }
            let whole = [holders, webs.clone()].concat();
            v2::openpgp::validate_holders(threshold, total as u8, &whole, SystemTime::now())
                .unwrap();
        }
    }
}

#[test]
fn classical_holders_beside_passkeys_are_checked_like_the_whole_quorum() {
    use sequoia_openpgp::{cert::prelude::SubkeyBuilder, types::KeyFlags};
    // Each has its own live subkey, and an expired one with the same key as the other's. The
    // check of the whole quorum ignores expired subkeys.
    let expired = recipients::shared_recipient(None, true, false);
    let certs: Vec<_> = expired
        .iter()
        .map(|text| Cert::from_bytes(text.as_bytes()).unwrap())
        .collect();
    select_hybrid_holders(&expired, &fingerprints(&certs), 3, 1).unwrap();

    let donor = hybrid_cert(0);
    let policy = StandardPolicy::new();
    let shared = donor
        .keys()
        .with_policy(&policy, None)
        .for_signing()
        .secret()
        .next()
        .unwrap()
        .key()
        .clone();
    let certs = [hybrid_cert(0), hybrid_cert(0)].map(|cert| {
        SubkeyBuilder::new(
            cert.with_policy(&policy, None).unwrap(),
            shared
                .clone()
                .parts_into_secret()
                .unwrap()
                .role_into_subordinate(),
            KeyFlags::empty().set_signing(),
        )
        .unwrap()
        .attach_cert()
        .unwrap()
    });
    let armored = certs.each_ref().map(armor);
    let error = refusal(select_hybrid_holders(&armored, &fingerprints(&certs), 3, 1));
    assert!(
        error.contains("holders must not share a signing key"),
        "{error}"
    );
}
