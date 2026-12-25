// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use super::{encrypt_env_file, openpgp, write_secret_file_atomically};
use openpgp::cert::prelude::*;
use openpgp::parse::Parse;
use openpgp::parse::stream::{
    DecryptionHelper, DecryptorBuilder, MessageStructure, VerificationHelper,
};
use openpgp::policy::StandardPolicy;
use openpgp::serialize::SerializeInto;
use std::io::Read;

#[test]
fn ciphertext_replacement_leaves_existing_readers_on_complete_old_file() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("SECRET.asc");
    std::fs::write(&path, "old ciphertext").unwrap();
    let mut old_reader = std::fs::File::open(&path).unwrap();

    write_secret_file_atomically(&path, "complete new ciphertext").unwrap();

    let mut old_content = String::new();
    old_reader.read_to_string(&mut old_content).unwrap();
    assert_eq!(old_content, "old ciphertext");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "complete new ciphertext"
    );
    assert_eq!(std::fs::read_dir(work.path()).unwrap().count(), 1);
}

#[test]
fn ciphertext_persist_failure_preserves_destination_and_cleans_temporary_file() {
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("SECRET.asc");
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("existing"), "untouched").unwrap();

    let error = write_secret_file_atomically(&path, "new ciphertext").unwrap_err();

    assert!(matches!(
        error,
        super::WriteSecretFileAtomicallyError::Rename { .. }
    ));
    assert_eq!(
        std::fs::read_to_string(path.join("existing")).unwrap(),
        "untouched"
    );
    assert_eq!(std::fs::read_dir(work.path()).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn ciphertext_write_does_not_follow_stale_temp_or_destination_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("SECRET.asc");
    let victim = work.path().join("unrelated");
    let stale = work
        .path()
        .join(format!(".SECRET.asc.tmp.{}", std::process::id()));
    std::fs::write(&victim, "untouched").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&victim, &stale).unwrap();
    symlink(&victim, &path).unwrap();

    write_secret_file_atomically(&path, "complete ciphertext").unwrap();

    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
    assert_eq!(std::fs::read_link(&stale).unwrap(), victim);
    assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "complete ciphertext"
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(std::fs::read_dir(work.path()).unwrap().count(), 3);
}

struct Recipient(openpgp::crypto::KeyPair);

impl VerificationHelper for Recipient {
    fn get_certs(&mut self, _: &[openpgp::KeyHandle]) -> openpgp::Result<Vec<Cert>> {
        Ok(Vec::new())
    }

    fn check(&mut self, structure: MessageStructure) -> openpgp::Result<()> {
        use openpgp::parse::stream::MessageLayer;
        let mut layers = structure.iter();
        assert!(matches!(
            layers.next(),
            Some(MessageLayer::Encryption {
                sym_algo: openpgp::types::SymmetricAlgorithm::AES256,
                aead_algo: None,
            })
        ));
        assert!(
            layers.next().is_none(),
            "no compression or signature layers"
        );
        Ok(())
    }
}

impl DecryptionHelper for Recipient {
    fn decrypt(
        &mut self,
        pkesks: &[openpgp::packet::PKESK],
        _: &[openpgp::packet::SKESK],
        algorithm: Option<openpgp::types::SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(
            Option<openpgp::types::SymmetricAlgorithm>,
            &openpgp::crypto::SessionKey,
        ) -> bool,
    ) -> openpgp::Result<Option<Cert>> {
        for pkesk in pkesks {
            if let Some((algorithm, key)) = pkesk.decrypt(&mut self.0, algorithm)
                && decrypt(algorithm, &key)
            {
                return Ok(None);
            }
        }
        panic!("ciphertext must be decryptable by the generated test recipient");
    }
}

#[test]
fn encrypt_env_file_preserves_values_without_shell_quoting() {
    let work = tempfile::tempdir().unwrap();
    let env = work.path().join("input.env");
    let bundle = work.path().join("bundle.json");
    let output = work.path().join("secrets");
    let (cert, _) = CertBuilder::new()
        .add_storage_encryption_subkey()
        .generate()
        .unwrap();
    let policy = StandardPolicy::new();
    let key = cert
        .keys()
        .secret()
        .with_policy(&policy, None)
        .for_storage_encryption()
        .next()
        .unwrap()
        .key()
        .clone()
        .into_keypair()
        .unwrap();
    // Reuse the offline ImportedV0 envelope to exercise the production file path.
    // Its explicit opt-in affects bundle admission, not plaintext handling.
    let mut imported: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/imported-v0.json")).unwrap();
    imported["original"]["public_key"] =
        serde_json::json!(String::from_utf8(cert.armored().to_vec().unwrap()).unwrap());
    std::fs::write(&bundle, serde_json::to_vec(&imported).unwrap()).unwrap();
    std::fs::write(
        &env,
        r#"URL=postgres://user:pass@localhost/db?sslmode=require
SPACES="value with spaces"
QUOTES="say \"hello\" to O'Brien"
BACKSLASH='C:\test\file'
LITERAL='$(echo not-executed); $HOME # literal'
PADDED=" padded "
EMPTY=
QUOTED_EMPTY=''
"#,
    )
    .unwrap();
    let expected = [
        ("URL", "postgres://user:pass@localhost/db?sslmode=require"),
        ("SPACES", "value with spaces"),
        ("QUOTES", "say \"hello\" to O'Brien"),
        ("BACKSLASH", r"C:\test\file"),
        ("LITERAL", "$(echo not-executed); $HOME # literal"),
        ("PADDED", " padded "),
    ];
    let encrypted_count = encrypt_env_file(&env, &bundle, &output, &[], true, None).unwrap();
    for (name, value) in expected {
        let mut plaintext = Vec::new();
        DecryptorBuilder::from_file(output.join(format!("{name}.asc")))
            .unwrap()
            .with_policy(&policy, None, Recipient(key.clone()))
            .unwrap()
            .read_to_end(&mut plaintext)
            .unwrap();
        assert_eq!(plaintext, value.as_bytes(), "decrypted value for {name}");
    }
    assert_eq!(encrypted_count, expected.len());
    assert!(!output.join("EMPTY.asc").exists());
    assert!(!output.join("QUOTED_EMPTY.asc").exists());
}

#[test]
fn v2_secret_has_single_pkesk_for_application_key() {
    use keymaker_models::v2::KeyIdentity;
    use openpgp::{Packet, PacketPile, types::PublicKeyAlgorithm};
    let cert = crate::tests::hybrid::hybrid_cert(1);
    let subkey = cert
        .keys()
        .subkeys()
        .find(|k| k.key().pk_algo() == PublicKeyAlgorithm::MLKEM768_X25519)
        .unwrap();
    let key = KeyIdentity::from_subkey(
        &cert,
        &subkey.key().fingerprint(),
        std::time::SystemTime::now(),
    )
    .unwrap();
    let pair = subkey
        .key()
        .clone()
        .parts_into_secret()
        .unwrap()
        .into_keypair()
        .unwrap();
    let recipient = super::Recipient::V2 {
        cert: cert.clone(),
        key: key.clone(),
    };
    let encrypted = super::encrypt_secret_value(&recipient, b"test").unwrap();
    let mut packets = PacketPile::from_bytes(&encrypted).unwrap().into_children();
    assert!(matches!(packets.next(), Some(Packet::PKESK(p)) if key.matches_pkesk(&p)));
    assert!(matches!(packets.next(), Some(Packet::SEIP(p)) if p.version()==1));
    assert!(packets.next().is_none());
    let mut plaintext = Vec::new();
    DecryptorBuilder::from_bytes(&encrypted)
        .unwrap()
        .with_policy(&StandardPolicy::new(), None, Recipient(pair))
        .unwrap()
        .read_to_end(&mut plaintext)
        .unwrap();
    assert_eq!(&plaintext, b"test");
    let missing = super::Recipient::V2 {
        cert: crate::tests::hybrid::hybrid_cert(0),
        key,
    };
    assert!(super::encrypt_secret_value(&missing, b"test").is_err());
}

#[test]
fn v1_selection_unchanged() {
    use openpgp::{KeyHandle, Packet, PacketPile};
    for storage in [true, false] {
        let mut builder = CertBuilder::new()
            .add_userid("V1")
            .add_transport_encryption_subkey();
        if storage {
            builder = builder
                .add_storage_encryption_subkey()
                .add_storage_encryption_subkey();
        }
        let (cert, _) = builder.generate().unwrap();
        let policy = StandardPolicy::new();
        let expected: Vec<_> = cert
            .keys()
            .with_policy(&policy, None)
            .filter(|k| {
                if storage {
                    k.for_storage_encryption()
                } else {
                    k.for_transport_encryption()
                }
            })
            .map(|k| KeyHandle::from(k.key().keyid()))
            .collect();
        let encrypted = super::encrypt_secret_value(&super::Recipient::V1(cert), b"test").unwrap();
        let mut packets = PacketPile::from_bytes(&encrypted).unwrap().into_children();
        assert_eq!(expected.len(), if storage { 2 } else { 1 });
        for key in expected {
            assert!(
                matches!(packets.next(),Some(Packet::PKESK(p)) if p.version()==3 && p.recipient()==Some(key))
            );
        }
        assert!(matches!(packets.next(),Some(Packet::SEIP(p)) if p.version()==1));
        assert!(packets.next().is_none());
    }
}
