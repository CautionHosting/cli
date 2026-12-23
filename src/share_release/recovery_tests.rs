use super::*;
use crate::tests::{hybrid::hybrid_cert, passkey_bundle as fixture};
use keymaker_models::generate_quorum::v1;

fn v1_bundle(keyring: Vec<Key>) -> GenerateQuorumResponse {
    GenerateQuorumResponse {
        data: GenerateQuorumBundle::V1(v1::GenerateQuorumResponse {
            bundle_id: [1; 16],
            label: Default::default(),
            threshold: 1,
            max: keyring.len() as u8,
            keyring,
            shardfile: "shares".into(),
            public_key: "key".into(),
        }),
        necroproof: vec![],
    }
}

fn v1_passkey(cert: &Cert) -> Key {
    Key::WebAuthn {
        cert: fixture::armor(cert),
        credential: vec!["synthetic credential".into()],
    }
}

#[test]
fn only_the_requested_passkey_holder_at_that_position_is_released() {
    let [first, second, pgp] = [hybrid_cert(1), hybrid_cert(1), hybrid_cert(1)];
    let name = |cert: &Cert| cert.fingerprint().to_string();
    let v1 = v1_bundle(vec![
        v1_passkey(&first),
        v1_passkey(&second),
        Key::OpenPGP {
            cert: fixture::armor(&pgp),
        },
    ]);
    let v2 = fixture::proofed(fixture::bundle(
        vec![
            fixture::passkey(&first, 2),
            fixture::passkey(&second, 2),
            fixture::pgp(&pgp),
        ],
        2,
    ));
    for bundle in [&v1.data, &v2.data] {
        for (position, cert) in [(0, &first), (1, &second)] {
            assert_eq!(
                passkey_certificate(bundle, position, &name(cert)).unwrap(),
                fixture::armor(cert)
            );
        }
        for (position, holder) in [
            // Another passkey holder's position, a PGP holder, and no holder.
            (1, name(&first)),
            (0, name(&second)),
            (2, name(&pgp)),
            (3, name(&first)),
            (0, String::new()),
        ] {
            let error = passkey_certificate(bundle, position, &holder).unwrap_err();
            assert!(error.to_string().contains("unexpected release holder"));
        }
    }
}

/// The whole release against a mock key service, destination and Platform relay. The synthetic
/// evidence needs an environment variable, so the driver runs in its own process.
#[cfg(feature = "e2e-testing-unsafe")]
mod synthetic {
    use super::{destination::X_WING_REQUIRED, *};
    use axum::{
        Json, Router,
        extract::State,
        http::StatusCode,
        response::{IntoResponse, Response},
        routing::post,
    };
    use locksmith::{
        models::{
            GeneratePublicKeyResponse, SendSignedEncryptedShardRequest,
            SendSignedEncryptedShardResponse,
        },
        transport::{SUITE, Transport, USER_DATA_TAG, v2::DestinationKey, wire::encode_hex},
    };
    use sequoia_openpgp::{
        armor,
        policy::StandardPolicy,
        serialize::stream::{Armorer, Message, Signer},
    };
    use sha2::{Digest, Sha256};
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    const BUNDLE_HASH: [u8; 32] = [0x22; 32];
    const PAYLOAD: &str = "sealed share";

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Receiver {
        XWing,
        /// Attests an X-Wing commitment, but its envelope is missing.
        Stripped,
        X25519,
    }

    struct Mock {
        /// The holder position that the key service names.
        position: u8,
        holder: Cert,
        refuse_prepare: bool,
        url: String,
        /// Requests in order: path and body.
        calls: Mutex<Vec<(&'static str, Value)>>,
        context: Mutex<Option<Context>>,
        /// What the destination attested: an X25519 key or an X-Wing description.
        attested: Mutex<(Option<[u8; 32]>, Option<PreparedXWing>)>,
        connections: Mutex<usize>,
        shares: Mutex<Vec<SendSignedEncryptedShardRequest>>,
    }

    fn evidence(nonce: &str, data: &[u8]) -> Vec<u8> {
        let mut proof = b"caution-release-test-v1:".to_vec();
        proof.extend(serde_json::to_vec(&(nonce, data)).unwrap());
        proof
    }

    fn attested<T: Serialize>(data: T, nonce: &Value) -> Response {
        let hash = release::hash(&data).unwrap();
        let attestation = evidence(nonce.as_str().unwrap(), hash.as_bytes());
        Json(Attested { data, attestation }).into_response()
    }

    async fn begin(State(mock): State<Arc<Mock>>, Json(body): Json<Value>) -> Response {
        mock.calls.lock().unwrap().push(("begin", body.clone()));
        let request: BeginRequest = serde_json::from_value(body.clone()).unwrap();
        let context = Context {
            version: Version::V1,
            bundle_hash: encode_hex(&BUNDLE_HASH),
            bundle_id: [1; 16],
            organization_id: fixture::ORGANIZATION,
            holder: request.holder.clone(),
            holder_position: mock.position,
            certificate_index: 0,
            destination_policy: request.destination_policy.clone(),
            transport_nonce: release::random_nonce(),
            expires_at_unix_seconds: 4_000_000_000,
        };
        *mock.context.lock().unwrap() = Some(context.clone());
        let begun = Begun {
            request_hash: release::hash(&request).unwrap(),
            session_id: "session".into(),
            context,
        };
        attested(begun, &body["client_nonce"])
    }

    async fn prepare(State(mock): State<Arc<Mock>>, Json(body): Json<Value>) -> Response {
        mock.calls.lock().unwrap().push(("prepare", body.clone()));
        if mock.refuse_prepare {
            return StatusCode::FORBIDDEN.into_response();
        }
        let request: PrepareRequest = serde_json::from_value(body.clone()).unwrap();
        let (destination_key, destination) = mock.attested.lock().unwrap().clone();
        let prepared = Prepared {
            request_hash: release::hash(&request).unwrap(),
            session_id: request.session_id.clone(),
            context: mock.context.lock().unwrap().clone().unwrap(),
            destination_attestation_hash: release::hash(&request.destination_attestation).unwrap(),
            destination_key,
            destination,
            options: serde_json::from_value(json!({"publicKey": {
                "challenge": "Y3VzdG9keS1jaGFsbGVuZ2U", "rpId": "example.com",
                "allowCredentials": [], "userVerification": "required", "timeout": 120000}}))
            .unwrap(),
        };
        attested(prepared, &body["client_nonce"])
    }

    async fn complete(State(mock): State<Arc<Mock>>, Json(body): Json<Value>) -> Response {
        mock.calls.lock().unwrap().push(("complete", body));
        let signer = mock
            .holder
            .keys()
            .with_policy(&StandardPolicy::new(), None)
            .for_signing()
            .secret()
            .next()
            .unwrap()
            .key()
            .clone()
            .into_keypair()
            .unwrap();
        let mut signature = Vec::new();
        let message = Armorer::new(Message::new(&mut signature))
            .kind(armor::Kind::Signature)
            .build()
            .unwrap();
        let mut message = Signer::new(message, signer)
            .unwrap()
            .detached()
            .build()
            .unwrap();
        message.write_all(PAYLOAD.as_bytes()).unwrap();
        message.finalize().unwrap();
        Json(SendSignedEncryptedShardRequest {
            signed_payload: PAYLOAD.into(),
            signature: String::from_utf8(signature).unwrap(),
        })
        .into_response()
    }

    async fn relay_begin(State(mock): State<Arc<Mock>>, Json(body): Json<Value>) -> Response {
        mock.calls.lock().unwrap().push(("relay", body));
        Json(json!({"token": "relay-token", "url": format!("{}/qr-release#code", mock.url)}))
            .into_response()
    }

    async fn relay_status() -> Response {
        Json(json!({"status": "complete", "assertion": {
            "id": "AQ", "rawId": "AQ", "type": "public-key", "extensions": {},
            "response": {"authenticatorData": "AQ", "clientDataJSON": "AQ", "signature": "AQ",
                "userHandle": null}}}))
        .into_response()
    }

    /// One Keyfork frame: length, SHA-256 and JSON.
    async fn read_frame(socket: &mut TcpStream) -> Option<Value> {
        let length = socket.read_u32().await.ok()?;
        let mut frame = vec![0; length as usize];
        socket.read_exact(&mut frame).await.ok()?;
        Some(serde_json::from_slice(&frame[32..]).unwrap())
    }

    async fn write_frame(socket: &mut TcpStream, value: &impl Serialize) {
        let body = serde_json::to_vec(value).unwrap();
        socket.write_u32(body.len() as u32 + 32).await.unwrap();
        socket.write_all(&Sha256::digest(&body)).await.unwrap();
        socket.write_all(&body).await.unwrap();
    }

    async fn receive(mock: Arc<Mock>, receiver: Receiver, listener: TcpListener) {
        while let Ok((mut socket, _)) = listener.accept().await {
            *mock.connections.lock().unwrap() += 1;
            let request = read_frame(&mut socket).await.unwrap();
            let nonce = request["nonce"].as_str().unwrap();
            let (user_data, envelope) = if receiver == Receiver::X25519 {
                *mock.attested.lock().unwrap() = (Some([7; 32]), None);
                (vec![7; 32], None)
            } else {
                let nonce = hex::decode(nonce).unwrap().try_into().unwrap();
                let key = DestinationKey::generate(nonce, BUNDLE_HASH);
                let envelope = key.envelope().clone();
                let described = PreparedXWing {
                    suite: SUITE.to_owned(),
                    destination_commitment: encode_hex(&key.commitment()),
                    connection_id: envelope.connection_id.clone(),
                };
                *mock.attested.lock().unwrap() = (None, Some(described));
                let user_data = [USER_DATA_TAG, &key.commitment()[..]].concat();
                (user_data, (receiver == Receiver::XWing).then_some(envelope))
            };
            let answer = GeneratePublicKeyResponse {
                attestation: evidence(nonce, &user_data),
                envelope,
            };
            write_frame(&mut socket, &answer).await;
            if let Some(share) = read_frame(&mut socket).await {
                let share = serde_json::from_value(share).unwrap();
                mock.shares.lock().unwrap().push(share);
                let accepted = SendSignedEncryptedShardResponse::Accepted { remaining: 1 };
                write_frame(&mut socket, &accepted).await;
            }
        }
    }

    struct Case {
        bundle: GenerateQuorumResponse,
        holder: Cert,
        position: u8,
        receiver: Receiver,
        qr: bool,
        refuse_prepare: bool,
    }

    async fn run(case: Case) -> (Result<Transport, String>, Arc<Mock>) {
        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", api.local_addr().unwrap());
        let mock = Arc::new(Mock {
            position: case.position,
            holder: case.holder.clone(),
            refuse_prepare: case.refuse_prepare,
            url: url.clone(),
            calls: Mutex::default(),
            context: Mutex::default(),
            attested: Mutex::default(),
            connections: Mutex::default(),
            shares: Mutex::default(),
        });
        let app = Router::new()
            .route("/v1/releases/begin", post(begin))
            .route("/v1/releases/prepare", post(prepare))
            .route("/v1/releases/complete", post(complete))
            .route("/auth/qr-release/begin", post(relay_begin))
            .route("/auth/qr-release/status", post(relay_status))
            .with_state(mock.clone());
        let service = tokio::spawn(async move { axum::serve(api, app).await.unwrap() });
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let destination = tokio::spawn(receive(mock.clone(), case.receiver, socket));

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("session.json");
        std::fs::write(
            &config_path,
            json!({"session_id": "test", "expires_at": "2099-01-01T00:00:00Z", "server_url": url})
                .to_string(),
        )
        .unwrap();
        let pcrs: Measurements = (0..3).map(|slot| (slot, "ab".repeat(48))).collect();
        let policy = dir.path().join("policy.json");
        std::fs::write(&policy, json!({"sets": [{"pcrs": pcrs}]}).to_string()).unwrap();
        let client = ApiClient {
            base_url: url.clone(),
            client: reqwest::Client::new(),
            config_path,
            deployment_path: None,
            verbose: true,
            qr: case.qr,
            access_token: None,
            workdir: None,
            waiting: None,
        };
        let options = Options {
            recryptor_url: Some(url),
            recryptor_pcr_policy: Some(policy),
            ..Options::default()
        };
        let summary = ReleaseSummary {
            application_id: "app".into(),
            application_name: None,
            holder: "holder".into(),
            address,
            threshold: 2,
            holders: 3,
            method: "Browser passkey",
            deployment: None,
        };
        let holder = case.holder.fingerprint().to_string();
        let result = recover(&client, &options, case.bundle, holder, summary, pcrs, None).await;
        service.abort();
        destination.abort();
        let result = result.map(|sent| {
            assert!(matches!(
                sent.response,
                SendSignedEncryptedShardResponse::Accepted { remaining: 1 }
            ));
            sent.transport
        });
        (result.map_err(|error| error.to_string()), mock)
    }

    fn steps(mock: &Mock) -> Vec<&'static str> {
        mock.calls.lock().unwrap().iter().map(|c| c.0).collect()
    }

    fn assert_nothing_released(mock: &Mock, name: &str) {
        assert_eq!(steps(mock), ["begin"], "{name}");
        assert!(mock.shares.lock().unwrap().is_empty(), "{name}");
    }

    #[test]
    fn passkey_releases_over_synthetic_evidence() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .env("CAUTION_UNSAFE_KEY_SERVICE_E2E", "1")
            .env_remove("FRONTEND_URL")
            .args([
                "share_release::recovery_tests::synthetic::driver",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&text);
        assert!(output.status.success(), "{text}");
        assert!(text.contains("1 passed"), "{text}");
    }

    #[tokio::test]
    #[ignore = "run by passkey_releases_over_synthetic_evidence"]
    async fn driver() {
        let [first, second, pgp] = [hybrid_cert(1), hybrid_cert(1), hybrid_cert(1)];
        let v2 = fixture::proofed(fixture::bundle(
            vec![
                fixture::pgp(&pgp),
                fixture::passkey(&first, 2),
                fixture::passkey(&second, 2),
            ],
            2,
        ));
        let v1 = v1_bundle(vec![
            Key::OpenPGP {
                cert: fixture::armor(&pgp),
            },
            v1_passkey(&first),
        ]);
        let case = |bundle: &GenerateQuorumResponse, receiver, qr| Case {
            bundle: bundle.clone(),
            holder: first.clone(),
            position: 1,
            receiver,
            qr,
            refuse_prepare: false,
        };

        // Complete releases. The destination decides the version, and `begin` is always V1.
        for (name, bundle, receiver, version, transport) in [
            ("V2", &v2, Receiver::XWing, "V2", Transport::XWing),
            ("V1", &v1, Receiver::XWing, "V2", Transport::XWing),
            ("V1", &v1, Receiver::X25519, "V1", Transport::LegacyX25519),
        ] {
            let (result, mock) = run(case(bundle, receiver, true)).await;
            assert_eq!(result.unwrap(), transport, "{name} {receiver:?}");
            assert_eq!(steps(&mock), ["begin", "prepare", "relay", "complete"]);
            let calls = mock.calls.lock().unwrap();
            assert_eq!(calls[0].1["version"], "V1");
            assert_eq!(calls[0].1["bundle"], serde_json::to_value(bundle).unwrap());
            assert_eq!(calls[1].1["version"], version);
            assert_eq!(
                calls[1].1.get("destination_envelope").is_some(),
                receiver == Receiver::XWing
            );
            assert_eq!(calls[3].1["version"], version);
            let shares = mock.shares.lock().unwrap();
            assert_eq!(shares.len(), 1);
            assert_eq!(shares[0].signed_payload, PAYLOAD);
        }

        for qr in [false, true] {
            // Without X-Wing nothing follows `begin`, and no share is sent.
            let (result, mock) = run(case(&v2, Receiver::X25519, qr)).await;
            let error = result.unwrap_err();
            assert!(error.contains(X_WING_REQUIRED), "{error}");
            assert_nothing_released(&mock, "X25519");
            let (result, mock) = run(case(&v2, Receiver::Stripped, qr)).await;
            let error = result.unwrap_err();
            assert!(error.contains("refusing to fall back to X25519"), "{error}");
            assert_nothing_released(&mock, "stripped envelope");

            // A failed X-Wing `prepare` ends the attempt.
            let (result, mock) = run(Case {
                refuse_prepare: true,
                ..case(&v2, Receiver::XWing, qr)
            })
            .await;
            assert!(result.unwrap_err().contains("release request rejected"));
            assert_eq!(steps(&mock), ["begin", "prepare"]);
            assert_eq!(mock.calls.lock().unwrap()[1].1["version"], "V2");
            assert!(mock.shares.lock().unwrap().is_empty());

            // The key service names a PGP holder, or another passkey holder, for this release.
            for position in [0, 2] {
                let (result, mock) = run(Case {
                    position,
                    ..case(&v2, Receiver::XWing, qr)
                })
                .await;
                let error = result.unwrap_err();
                assert!(error.contains("unexpected release holder"), "{error}");
                assert_nothing_released(&mock, "holder");
                assert_eq!(*mock.connections.lock().unwrap(), 0);
            }
        }
    }
}
