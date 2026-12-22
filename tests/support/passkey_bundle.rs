// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

// Synthetic V2 bundles with passkey holders. The certificates have no key-service
// certification and the credentials are placeholders: the CLI reads neither.
use keyfork_shard::{Format, SelectedRecipient, openpgp::OpenPGP};
use keymaker_models::generate_quorum::{
    GenerateQuorumBundle, GenerateQuorumResponse, deterministic_bundle_hash_v2,
    deterministic_necroproof_nonce_v2,
    v2::{ApplicationScope, GenerateQuorumResponse as Bundle, Holder, KeyIdentity},
};
use sequoia_openpgp::{Cert, Fingerprint, parse::Parse, serialize::SerializeInto};
use std::{num::NonZeroU32, time::SystemTime};

pub(crate) const ORGANIZATION: [u8; 16] = [3; 16];

pub(crate) fn armor(cert: &Cert) -> String {
    String::from_utf8(cert.armored().to_vec().unwrap()).unwrap()
}

/// The certificate's first storage subkey of that kind.
fn identity(cert: &Cert, hybrid: bool) -> Option<KeyIdentity> {
    cert.keys()
        .subkeys()
        .filter_map(|key| {
            KeyIdentity::from_subkey(cert, &key.key().fingerprint(), SystemTime::now()).ok()
        })
        .find(|id| {
            if hybrid {
                id.algorithm() == 35
            } else {
                id.is_classical()
            }
        })
}

pub(crate) fn passkey(cert: &Cert, generation: u32) -> Holder {
    Holder::webauthn(
        vec![
            "synthetic credential 1".into(),
            "synthetic credential 2".into(),
        ],
        armor(cert),
        identity(cert, true).unwrap(),
        NonZeroU32::new(generation).unwrap(),
    )
    .unwrap()
}

/// A hybrid holder, or a classical one if the certificate has no hybrid subkey.
pub(crate) fn pgp(cert: &Cert) -> Holder {
    match identity(cert, true) {
        Some(key) => Holder::hybrid(armor(cert), key).unwrap(),
        None => Holder::classical(armor(cert), identity(cert, false).unwrap()).unwrap(),
    }
}

/// Shares of a fixed test secret for these holders, with the application key of `v2-bundle.json`.
pub(crate) fn bundle(keyring: Vec<Holder>, threshold: u8) -> Bundle {
    let base: GenerateQuorumResponse =
        serde_json::from_str(include_str!("../fixtures/v2-bundle.json")).unwrap();
    let GenerateQuorumBundle::V2(mut data) = base.data else {
        panic!("V2 fixture")
    };
    let recipients: Vec<_> = keyring
        .iter()
        .map(|holder| SelectedRecipient {
            cert: Cert::from_bytes(holder.cert()).unwrap(),
            encryption_key: Fingerprint::V4(*holder.encryption_key().fingerprint()),
        })
        .collect();
    let mut shardfile = Vec::new();
    OpenPGP
        .shard_and_encrypt_selected_at(
            threshold,
            keyring.len() as u8,
            &[7; 32],
            &recipients,
            SystemTime::now(),
            &mut shardfile,
        )
        .unwrap();
    data.threshold = threshold;
    data.max = keyring.len() as u8;
    data.keyring = keyring;
    data.shardfile = String::from_utf8(shardfile).unwrap();
    data.application_scope = ApplicationScope::Organization {
        organization_id: ORGANIZATION,
    };
    data
}

/// The synthetic proof that only the unsafe test configuration accepts.
pub(crate) fn proofed(data: Bundle) -> GenerateQuorumResponse {
    let necroproof =
        deterministic_necroproof_nonce_v2(&deterministic_bundle_hash_v2(&data)).to_vec();
    GenerateQuorumResponse {
        data: GenerateQuorumBundle::V2(data),
        necroproof,
    }
}
