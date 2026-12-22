// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Caution-Commercial
//! What the passkey release expects of the receiver, decided once from its attested `user_data`.
//!
//! The classification picks the transport version (V1 for a receiver built before X-Wing, V2 for
//! an X-Wing receiver). It is never revisited: a failure never retries the other version.
use super::decode_response;
use crate::quorum_init::{InitError, InitErrorCtx as Ctx};
use dterror::ResultExt;
use keymaker_models::generate_quorum::GenerateQuorumBundle;
use locksmith::{
    models::DestinationEnvelope,
    release::{Attested, PrepareRequest, Prepared, PreparedXWing, Version},
    transport::{
        SUITE, Transport,
        v2::{AttestedDestination, classify_user_data, verify_envelope},
        wire::{decode_exact, encode_hex},
    },
};

/// What a key service that predates release V2 makes of a V2 `prepare`.
pub(super) const OLD_KEY_SERVICE: &str =
    "the key service does not support X-Wing release yet; this application's receiver requires it";

/// Why a V2 bundle is not released to a receiver without X-Wing.
pub(super) const X_WING_REQUIRED: &str = "This post-quantum bundle needs an application runtime with X-Wing support. Rebuild and redeploy the application.";

pub(super) enum ReleaseDestination {
    /// A bare X25519 key, attested by a receiver built before M1.
    Legacy { key: [u8; 32] },
    /// An X-Wing receiver: its verified envelope, and what the key service must echo about it.
    XWing {
        envelope: DestinationEnvelope,
        expected: PreparedXWing,
    },
}

impl ReleaseDestination {
    /// `user_data` is the attested value from live-verified evidence. `envelope` is whatever the
    /// receiver sent beside it. `transport_nonce` and `bundle_hash` come from the attested `begin`
    /// response, so a swapped or replayed envelope cannot match.
    #[track_caller]
    pub(super) fn classify(
        user_data: &[u8],
        envelope: Option<&DestinationEnvelope>,
        transport_nonce: &str,
        bundle_hash: &str,
    ) -> Result<Self, InitError> {
        let attested = classify_user_data(user_data).with_context(Ctx::new(
            "destination attestation carries unrecognized user data",
        ))?;
        match (attested, envelope) {
            (AttestedDestination::LegacyX25519(key), None) => Ok(Self::Legacy { key }),
            (AttestedDestination::LegacyX25519(_), Some(_)) => Err(InitError::invalid(
                "destination sent an X-Wing envelope with an X25519 key; refusing to continue",
            )),
            (AttestedDestination::XWing { .. }, None) => Err(InitError::invalid(
                "destination did not send its X-Wing envelope; refusing to fall back to X25519",
            )),
            (AttestedDestination::XWing { commitment }, Some(envelope)) => {
                let nonce = decode_exact::<32>("transport_nonce", transport_nonce)
                    .with_context(Ctx::new("release transport nonce"))?;
                let bundle = decode_exact::<32>("bundle_hash", bundle_hash)
                    .with_context(Ctx::new("release bundle hash"))?;
                let verified = verify_envelope(envelope, &commitment, &nonce, &bundle)
                    .with_context(Ctx::new("verify destination envelope"))?;
                Ok(Self::XWing {
                    envelope: envelope.clone(),
                    expected: PreparedXWing {
                        suite: SUITE.to_owned(),
                        destination_commitment: encode_hex(&verified.commitment()),
                        connection_id: encode_hex(&verified.connection_id()),
                    },
                })
            }
        }
    }

    /// Shares of a V2 bundle travel over X-Wing only. Call this before `prepare`.
    #[track_caller]
    pub(super) fn check_bundle(&self, bundle: &GenerateQuorumBundle) -> Result<(), InitError> {
        match (bundle, self) {
            (GenerateQuorumBundle::V2(_), Self::Legacy { .. }) => {
                Err(InitError::invalid(X_WING_REQUIRED))
            }
            (GenerateQuorumBundle::V2(_), Self::XWing { .. })
            | (GenerateQuorumBundle::V1(_), _) => Ok(()),
        }
    }

    /// The version of `PrepareRequest` and `CompleteRequest`. `BeginRequest` is always V1.
    pub(super) fn version(&self) -> Version {
        match self {
            Self::Legacy { .. } => Version::V1,
            Self::XWing { .. } => Version::V2,
        }
    }

    pub(super) fn transport(&self) -> Transport {
        match self {
            Self::Legacy { .. } => Transport::LegacyX25519,
            Self::XWing { .. } => Transport::XWing,
        }
    }

    pub(super) fn envelope(&self) -> Option<DestinationEnvelope> {
        match self {
            Self::Legacy { .. } => None,
            Self::XWing { envelope, .. } => Some(envelope.clone()),
        }
    }

    /// The attested `prepare` response must describe exactly the destination this CLI verified:
    /// the same X25519 key for V1; for V2 the suite, commitment and connection id computed
    /// locally, and no key at all.
    #[track_caller]
    pub(super) fn check_prepared(
        &self,
        destination_key: Option<[u8; 32]>,
        destination: Option<&PreparedXWing>,
    ) -> Result<(), InitError> {
        let matches = match self {
            Self::Legacy { key } => destination_key == Some(*key) && destination.is_none(),
            Self::XWing { expected, .. } => {
                destination_key.is_none() && destination == Some(expected)
            }
        };
        if matches {
            Ok(())
        } else {
            Err(InitError::invalid("release context was substituted"))
        }
    }
}

/// `POST {url}/v1/releases/prepare`. A key service built before release V2 cannot parse a V2
/// request; axum answers 400, 415 or 422, and the CLI says why instead of a bare rejection. Any
/// other status keeps its generic message: a current key service refuses with 403 or 503.
pub(super) async fn post_prepare(
    client: &reqwest::Client,
    url: &str,
    request: &PrepareRequest,
) -> Result<Attested<Prepared>, InitError> {
    let response = client
        .post(format!("{}/v1/releases/prepare", url.trim_end_matches('/')))
        .json(request)
        .send()
        .await
        .with_context(Ctx::new("release request failed"))?;
    if request.version == Version::V2 && matches!(response.status().as_u16(), 400 | 415 | 422) {
        return Err(InitError::invalid(OLD_KEY_SERVICE));
    }
    decode_response(response).await
}
