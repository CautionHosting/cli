// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use sequoia_openpgp::{Cert, policy::StandardPolicy};

// Keep an older Cv25519 storage subkey alongside the algorithm-35 subkeys.
pub(crate) fn hybrid_cert(n: usize) -> Cert {
    use sequoia_openpgp::{
        cert::{CertBuilder, prelude::SubkeyBuilder},
        packet::{Key, key::Key4},
        types::KeyFlags,
    };
    let (mut cert, _) = CertBuilder::new()
        .set_profile(sequoia_openpgp::Profile::RFC4880)
        .unwrap()
        .add_userid("hybrid test holder")
        .add_signing_subkey()
        .add_authentication_subkey()
        .add_storage_encryption_subkey()
        .generate()
        .unwrap();
    for _ in 0..n {
        let signer = cert
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()
            .unwrap()
            .into_keypair()
            .unwrap();
        let key = Key::from(Key4::generate_mlkem768_x25519().unwrap());
        let created = key.creation_time();
        cert = SubkeyBuilder::new(
            cert.with_policy(&StandardPolicy::new(), None).unwrap(),
            key,
            KeyFlags::empty().set_storage_encryption(),
        )
        .unwrap()
        .set_signature_creation_time(created)
        .unwrap()
        .set_primary_key_signer(signer)
        .attach_cert()
        .unwrap();
    }
    cert
}
