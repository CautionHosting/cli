use super::destination::{OLD_KEY_SERVICE, ReleaseDestination, X_WING_REQUIRED, post_prepare};
use axum::{Router, http::StatusCode, routing::post};
use locksmith::{
    models::DestinationEnvelope,
    release::{PrepareRequest, PreparedXWing, Version},
    transport::{SUITE, Transport, USER_DATA_TAG, v2::DestinationKey, wire::encode_hex},
};

const NONCE: [u8; 32] = [0x11; 32];
const BUNDLE: [u8; 32] = [0x22; 32];

fn nonce_hex() -> String {
    encode_hex(&NONCE)
}

fn bundle_hex() -> String {
    encode_hex(&BUNDLE)
}

/// What an M1 receiver attests (`tag || commitment`) and sends beside it.
fn xwing_receiver() -> (Vec<u8>, DestinationEnvelope, PreparedXWing) {
    let key = DestinationKey::generate(NONCE, BUNDLE);
    let envelope = key.envelope().clone();
    let mut user_data = USER_DATA_TAG.to_vec();
    user_data.extend_from_slice(&key.commitment());
    let expected = PreparedXWing {
        suite: SUITE.to_owned(),
        destination_commitment: encode_hex(&key.commitment()),
        connection_id: envelope.connection_id.clone(),
    };
    (user_data, envelope, expected)
}

fn classify(
    user_data: &[u8],
    envelope: Option<&DestinationEnvelope>,
) -> Result<ReleaseDestination, crate::quorum_init::InitError> {
    ReleaseDestination::classify(user_data, envelope, &nonce_hex(), &bundle_hex())
}

#[test]
fn legacy_receiver_stays_on_v1_and_must_attest_the_same_key() {
    let key = [7u8; 32];
    let destination = classify(&key, None).unwrap();
    assert_eq!(destination.version(), Version::V1);
    assert_eq!(destination.transport(), Transport::LegacyX25519);
    assert!(destination.envelope().is_none());
    destination.check_prepared(Some(key), None).unwrap();
    // Another key, no key, or an X-Wing description of an X25519 destination.
    assert!(destination.check_prepared(Some([8; 32]), None).is_err());
    assert!(destination.check_prepared(None, None).is_err());
    let (_, _, xwing) = xwing_receiver();
    assert!(destination.check_prepared(Some(key), Some(&xwing)).is_err());
    assert!(destination.check_prepared(None, Some(&xwing)).is_err());
}

#[test]
fn xwing_receiver_uses_v2_with_the_verified_envelope() {
    let (user_data, envelope, expected) = xwing_receiver();
    let destination = classify(&user_data, Some(&envelope)).unwrap();
    assert_eq!(destination.version(), Version::V2);
    assert_eq!(destination.transport(), Transport::XWing);
    assert_eq!(destination.envelope().as_ref(), Some(&envelope));
    destination.check_prepared(None, Some(&expected)).unwrap();
}

#[test]
fn v2_bundles_need_an_x_wing_destination() {
    use keymaker_models::generate_quorum::{GenerateQuorumBundle, GenerateQuorumResponse, v1};
    let v2: GenerateQuorumResponse =
        serde_json::from_str(include_str!("../../tests/fixtures/v2-passkey-bundle.json")).unwrap();
    let v1 = GenerateQuorumBundle::V1(v1::GenerateQuorumResponse {
        bundle_id: [1; 16],
        label: Default::default(),
        threshold: 1,
        max: 1,
        keyring: vec![],
        shardfile: String::new(),
        public_key: String::new(),
    });
    let legacy = classify(&[7; 32], None).unwrap();
    let error = legacy.check_bundle(&v2.data).unwrap_err().to_string();
    assert!(error.contains(X_WING_REQUIRED), "{error}");
    assert_eq!(
        X_WING_REQUIRED,
        "This post-quantum bundle needs an application runtime with X-Wing support. Rebuild and redeploy the application."
    );
    legacy.check_bundle(&v1).unwrap();
    let (user_data, envelope, _) = xwing_receiver();
    let xwing = classify(&user_data, Some(&envelope)).unwrap();
    xwing.check_bundle(&v1).unwrap();
    xwing.check_bundle(&v2.data).unwrap();
}

#[test]
fn prepared_must_match_what_the_cli_computed_locally() {
    let (user_data, envelope, expected) = xwing_receiver();
    let destination = classify(&user_data, Some(&envelope)).unwrap();
    let altered = |change: &dyn Fn(&mut PreparedXWing)| {
        let mut prepared = expected.clone();
        change(&mut prepared);
        prepared
    };
    let other = xwing_receiver().2;
    for prepared in [
        altered(&|p| p.suite = "xwing-draft10-hkdf-sha256-aes256gcm-v1".into()),
        altered(&|p| p.suite.clear()),
        altered(&|p| p.destination_commitment = other.destination_commitment.clone()),
        altered(&|p| p.destination_commitment = expected.destination_commitment.to_uppercase()),
        altered(&|p| p.connection_id = other.connection_id.clone()),
        altered(&|p| p.connection_id.clear()),
    ] {
        assert!(
            destination.check_prepared(None, Some(&prepared)).is_err(),
            "{prepared:?}"
        );
    }
    // No description at all, or an X25519 key next to (or instead of) it.
    assert!(destination.check_prepared(None, None).is_err());
    assert!(
        destination
            .check_prepared(Some([7; 32]), Some(&expected))
            .is_err()
    );
    assert!(destination.check_prepared(Some([7; 32]), None).is_err());
}

#[test]
fn stripped_or_unexpected_envelopes_never_fall_back_to_x25519() {
    let (user_data, envelope, _) = xwing_receiver();
    // A man in the middle removed the envelope from an M1 receiver's answer.
    let stripped = classify(&user_data, None).err().unwrap().to_string();
    assert!(stripped.contains("envelope"), "{stripped}");
    // An envelope next to a bare X25519 key is not something a receiver sends.
    let unexpected = classify(&[7; 32], Some(&envelope))
        .err()
        .unwrap()
        .to_string();
    assert!(unexpected.contains("envelope"), "{unexpected}");
}

#[test]
fn a_swapped_or_replayed_envelope_is_refused() {
    let (user_data, _, _) = xwing_receiver();
    // Another receiver's envelope, with the commitment this receiver attested.
    let (_, foreign, _) = xwing_receiver();
    assert!(classify(&user_data, Some(&foreign)).is_err());
    // The same receiver's envelope for another client nonce or another bundle.
    let (user_data, envelope, _) = xwing_receiver();
    let wrong_nonce = ReleaseDestination::classify(
        &user_data,
        Some(&envelope),
        &encode_hex(&[0x33; 32]),
        &bundle_hex(),
    );
    assert!(wrong_nonce.is_err());
    let wrong_bundle = ReleaseDestination::classify(
        &user_data,
        Some(&envelope),
        &nonce_hex(),
        &encode_hex(&[0x44; 32]),
    );
    assert!(wrong_bundle.is_err());
}

#[test]
fn malformed_nonce_bundle_hash_and_user_data_are_refused() {
    let (user_data, envelope, _) = xwing_receiver();
    for nonce in [
        "",
        "11",
        &"AB".repeat(32),
        &"zz".repeat(32),
        &"11".repeat(33),
    ] {
        assert!(
            ReleaseDestination::classify(&user_data, Some(&envelope), nonce, &bundle_hex())
                .is_err(),
            "nonce {nonce:?}"
        );
    }
    for hash in [
        "",
        "22",
        &"AB".repeat(32),
        &"22".repeat(31),
        &"22".repeat(33),
    ] {
        assert!(
            ReleaseDestination::classify(&user_data, Some(&envelope), &nonce_hex(), hash).is_err(),
            "bundle hash {hash:?}"
        );
    }
    let mut untagged = user_data.clone();
    untagged[0] ^= 1;
    for bad in [
        Vec::new(),
        vec![7; 31],
        vec![7; 33],
        vec![7; 63],
        vec![7; 64],
        untagged,
        [user_data.clone(), vec![0]].concat(),
    ] {
        assert!(
            classify(&bad, Some(&envelope)).is_err() && classify(&bad, None).is_err(),
            "{} bytes",
            bad.len()
        );
    }
}

/// A key service that answers every prepare with `status`.
async fn prepare_against(status: StatusCode, version: Version) -> Result<(), String> {
    let app = Router::new().route(
        "/v1/releases/prepare",
        post(move || async move { (status, "body the CLI must not echo") }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let request = PrepareRequest {
        version,
        session_id: "session".into(),
        destination_attestation: vec![1, 2, 3],
        client_nonce: nonce_hex(),
        destination_envelope: None,
    };
    let result = post_prepare(&reqwest::Client::new(), &url, &request).await;
    server.abort();
    result.map(|_| ()).map_err(|error| error.to_string())
}

#[tokio::test]
async fn an_old_key_service_is_named_when_it_refuses_a_v2_prepare() {
    // axum answers a body it cannot parse (an unknown version, an unknown field) with these.
    for status in [
        StatusCode::BAD_REQUEST,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        StatusCode::UNPROCESSABLE_ENTITY,
    ] {
        let error = prepare_against(status, Version::V2).await.unwrap_err();
        assert!(error.contains(OLD_KEY_SERVICE), "{status}: {error}");
    }
    assert_eq!(
        OLD_KEY_SERVICE,
        "the key service does not support X-Wing release yet; this application's receiver requires it"
    );
}

#[tokio::test]
async fn other_prepare_failures_keep_their_own_message() {
    // A current key service refuses with 403 or 503; that is not "old key service".
    for status in [
        StatusCode::FORBIDDEN,
        StatusCode::NOT_FOUND,
        StatusCode::PAYLOAD_TOO_LARGE,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        let error = prepare_against(status, Version::V2).await.unwrap_err();
        assert!(!error.contains(OLD_KEY_SERVICE), "{status}: {error}");
        assert!(
            error.contains("release request rejected"),
            "{status}: {error}"
        );
    }
    // A V1 prepare keeps its old behaviour whatever the status.
    let error = prepare_against(StatusCode::UNPROCESSABLE_ENTITY, Version::V1)
        .await
        .unwrap_err();
    assert!(!error.contains(OLD_KEY_SERVICE), "{error}");
    assert!(error.contains("release request rejected"), "{error}");
    // The response body is never repeated.
    assert!(!error.contains("body the CLI must not echo"), "{error}");
}
