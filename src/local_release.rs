// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Exercise the CLI holder selection and Locksmith sender against a loopback receiver.
use keyfork_derive_openpgp::{XPrv, derive_util::DerivationIndex};
use keyfork_shard::{Format, openpgp::OpenPGP};
use keymaker_models::generate_quorum::v1;
use locksmith::{models::SendSignedEncryptedShardResponse, transport::Transport};
use sequoia_openpgp::{
    Cert, cert::CertBuilder, parse::Parse, serialize::SerializeInto, types::KeyFlags,
};
use std::{io::IsTerminal, path::PathBuf, time::Duration};
use tokio::time::timeout;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "make test-release-local"]
async fn software() -> TestResult {
    let (holder, _) = CertBuilder::new()
        .add_userid("Disposable local release test")
        .add_signing_subkey()
        .add_storage_encryption_subkey()
        .generate()
        .unwrap();
    let dir = tempfile::tempdir()?;
    let keyring = dir.path().join("holder.asc");
    std::fs::write(&keyring, holder.as_tsk().armored().to_vec()?)?;
    run(holder.strip_secret_key_material(), Some(keyring)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "make test-smartcard CARD_CERT=/path/to/public.asc"]
async fn smartcard() -> TestResult {
    assert!(
        std::io::stdin().is_terminal(),
        "interactive terminal required"
    );
    let holder = Cert::from_file(std::env::var_os("CARD_CERT").expect("set CARD_CERT"))?;
    assert!(
        !holder.is_tsk(),
        "CARD_CERT must contain only a public certificate"
    );
    eprintln!(
        "Testing decryption and signing with card holder {}",
        holder.fingerprint()
    );
    run(holder, None).await
}

// Match Keymaker's V1 account-zero primary key so Locksmith can validate recovery.
fn public_key(secret: [u8; 32]) -> String {
    let seed = keyfork_mnemonic::Mnemonic::from_array(secret).generate_seed(None);
    let path = keyfork_derive_path_data::paths::OPENPGP
        .clone()
        .chain_push(DerivationIndex::new(0, true).unwrap());
    let key = XPrv::new(seed).unwrap().derive_path(&path).unwrap();
    let cert = keyfork_derive_openpgp::derive(
        &key,
        &[KeyFlags::empty().set_certification()],
        &sequoia_openpgp::packet::UserID::from("Keymaker-generated key"),
    )
    .unwrap();
    String::from_utf8(cert.armored().to_vec().unwrap()).unwrap()
}

async fn run(holder: Cert, keyring: Option<PathBuf>) -> TestResult {
    assert_eq!(
        std::env::var("CAUTION_UNSAFE_KEY_SERVICE_E2E").as_deref(),
        Ok("1")
    );
    let secret = rand::random::<[u8; 32]>();
    let mut shards = Vec::new();
    OpenPGP
        .shard_and_encrypt(1, 1, &secret, std::slice::from_ref(&holder), &mut shards)
        .unwrap();
    let bundle = v1::GenerateQuorumResponse {
        bundle_id: rand::random(),
        label: Default::default(),
        threshold: 1,
        max: 1,
        keyring: vec![v1::Key::OpenPGP {
            cert: String::from_utf8(holder.armored().to_vec().unwrap()).unwrap(),
        }],
        shardfile: String::from_utf8(shards).unwrap(),
        public_key: public_key(secret),
    };
    let (selected, passkey) = crate::share_release::select_holder(
        &bundle.keyring,
        None,
        keyring.as_deref(),
        &Default::default(),
    )
    .unwrap();
    assert!(!passkey);
    assert_eq!(selected, holder.fingerprint().to_string());

    let address = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let copy = bundle.clone();
    let receiver =
        tokio::spawn(async move { locksmith::server::receive_shards(address, &copy).await });
    let pcrs = (0..3).map(|slot| (slot, vec![0xab; 48])).collect();
    // A normal CLI preflight must still reject this test receiver. Only the
    // test sender below uses Locksmith's explicitly synthetic evidence policy.
    let rejected = timeout(
        Duration::from_secs(5),
        super::preflight_destination(address, &pcrs, std::path::Path::new("test-policy")),
    )
    .await
    .expect("local Locksmith failed to start")
    .unwrap_err();
    assert!(
        !receiver.is_finished(),
        "local Locksmith stopped during startup"
    );
    assert!(matches!(
        rejected,
        super::SendShardError::DestinationVerification { .. }
    ));
    let sent = timeout(
        Duration::from_secs(180),
        locksmith::client::send_selected_shard(address, pcrs, &bundle, keyring, Some(selected)),
    )
    .await
    .expect("release timed out")?;
    assert!(matches!(sent.transport, Transport::XWing));
    assert!(matches!(
        sent.response,
        SendSignedEncryptedShardResponse::Accepted { remaining: 0 }
    ));
    let result = timeout(Duration::from_secs(5), receiver)
        .await
        .expect("recovery timed out")?;
    let recovered = result?;
    assert!(recovered == secret, "recovered test secret differs");
    eprintln!("Local Locksmith accepted the signed share and recovered the test secret.");
    Ok(())
}
