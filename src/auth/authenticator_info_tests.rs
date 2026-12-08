// SPDX-FileCopyrightText: 2025 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Regression tests for how the `authenticator` crate parses a security key's
//! `authenticatorGetInfo` response.
//!
//! When that parse fails, the device layer silently downgrades the key to U2F
//! (CTAP1). In U2F mode the CLI never asks for the PIN and the key cannot find
//! its FIDO2 credentials, so `caution login` reports "no passkey found".
//! `authenticator` 0.4.1 failed the parse whenever `versions` held a string it
//! did not know, such as `FIDO_2_3` from YubiKey firmware 5.8.

use authenticator::AuthenticatorInfo;
use authenticator::ctap2::commands::get_info::AuthenticatorVersion;
use serde_cbor::Value;

/// `authenticatorGetInfo` response (status byte stripped) captured from a
/// YubiKey 5 Series on firmware 5.7.4, which reports CTAP up to `FIDO_2_1`.
const YUBIKEY_5_7_4_GET_INFO: &str = concat!(
    "b10184665532465f5632684649444f5f325f306c4649444f5f325f315f505245684649444f5f325f3102856b",
    "6372656450726f746563746b686d61632d7365637265746c6c61726765426c6f624b65796863726564426c6f",
    "626c6d696e50696e4c656e6774680350ff4dac45ede84ec2acedcf66103f433504ac62726bf5627570f56470",
    "6c6174f468616c776179735576f468637265644d676d74f569617574686e72436667f569636c69656e745069",
    "6ef56a6c61726765426c6f6273f56e70696e557641757468546f6b656ef56f7365744d696e50494e4c656e67",
    "7468f5706d616b654372656455764e6f74527164f57563726564656e7469616c4d676d7450726576696577f5",
    "051906000682020107080818800981637573620a83a263616c672664747970656a7075626c69632d6b6579a2",
    "63616c672764747970656a7075626c69632d6b6579a263616c67382264747970656a7075626c69632d6b6579",
    "0b1910000cf40d040e1a000507040f18201001141861",
);

fn parse(bytes: &[u8]) -> AuthenticatorInfo {
    serde_cbor::from_slice(bytes).expect("GetInfo must parse, or the key is downgraded to U2F")
}

/// The captured response reshaped like a YubiKey on firmware 5.8: its
/// `versions` list (reported by a YubiKey 5C NFC, firmware 5.8.0) plus the
/// fields CTAP 2.2 added to GetInfo.
fn yubikey_5_8_get_info() -> Vec<u8> {
    let captured = hex::decode(YUBIKEY_5_7_4_GET_INFO).unwrap();
    let Value::Map(mut info) = serde_cbor::from_slice::<Value>(&captured).unwrap() else {
        panic!("GetInfo is a CBOR map");
    };
    let text = |s: &str| Value::Text(s.to_owned());
    let versions = ["U2F_V2", "FIDO_2_0", "FIDO_2_1_PRE", "FIDO_2_1", "FIDO_2_3"];
    info.insert(
        Value::Integer(0x01),
        Value::Array(versions.into_iter().map(text).collect()),
    );
    // firmwareVersion 5.8.0.
    info.insert(Value::Integer(0x0e), Value::Integer(0x05_08_00));
    // attestationFormats, uvCountSinceLastPinEntry, longTouchForReset,
    // encIdentifier, transportsForReset, pinComplexityPolicy, maxPINLength.
    info.insert(
        Value::Integer(0x16),
        Value::Array(vec![text("packed"), text("none")]),
    );
    info.insert(Value::Integer(0x17), Value::Integer(0));
    info.insert(Value::Integer(0x18), Value::Bool(false));
    info.insert(Value::Integer(0x19), Value::Bytes(vec![0; 16]));
    info.insert(Value::Integer(0x1a), Value::Array(vec![text("usb")]));
    info.insert(Value::Integer(0x1b), Value::Bool(false));
    info.insert(Value::Integer(0x1d), Value::Integer(63));
    serde_cbor::to_vec(&Value::Map(info)).unwrap()
}

#[test]
fn ctap_2_1_key_parses_as_fido2_with_pin() {
    let info = parse(&hex::decode(YUBIKEY_5_7_4_GET_INFO).unwrap());
    assert_eq!(info.max_supported_version(), AuthenticatorVersion::FIDO_2_1);
    assert_eq!(info.options.client_pin, Some(true));
}

#[test]
fn yubikey_5_8_key_stays_fido2_with_pin() {
    let info = parse(&yubikey_5_8_get_info());
    // The device layer downgrades to U2F only when this is `U2F_V2`.
    assert_eq!(info.max_supported_version(), AuthenticatorVersion::FIDO_2_1);
    // The key must still look PIN-protected, so login asks for the PIN.
    assert_eq!(info.options.client_pin, Some(true));
}
