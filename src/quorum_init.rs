// SPDX-FileCopyrightText: 2025 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

// The `CtxError` derive generates a `{Error}Ctx` mirror type per error enum;
// the generated struct initializations trip `redundant_field_names`, and the
// lint cannot be placed on the generated items themselves.
#![allow(
    clippy::redundant_field_names,
    reason = "generated {Error}Ctx mirrors trip redundant_field_names"
)]

use crate::{ApiClient, output, prompt};
use clap::Args;
use dterror::{BoxError, CtxError, Location, ResultExt};
use keymaker_models::generate_quorum::{
    GenerateQuorumRequest, GenerateQuorumResponse,
    v1::{self, Key},
};
use locksmith::bundle::KeymakerPcrPolicy;
use sequoia_openpgp::{
    Cert,
    cert::CertParser,
    parse::Parse,
    policy::{NullPolicy, StandardPolicy},
    serialize::Serialize as _,
    types::PublicKeyAlgorithm,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

pub(crate) const DIRECT_WEBAUTHN_ERROR: &str = "WebAuthn holders require Platform-mediated Keymaker creation because Platform resolves their credential bindings internally. Remove the Keymaker URL override or select only PGP holders.";

#[derive(Debug, thiserror::Error, CtxError)]
#[error("{message} [{location}]")]
pub(crate) struct InitError {
    #[context(borrow = str)]
    message: String,
    #[location]
    location: Location,
    #[source]
    source: Option<BoxError>,
}
impl InitError {
    #[track_caller]
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            location: std::panic::Location::caller(),
            source: None,
        }
    }
}
use InitErrorCtx as Ctx;

#[derive(Args, Debug)]
pub(crate) struct Options {
    /// Optional local public OpenPGP keyring; may accompany organization holders.
    pub keyring: Option<PathBuf>,
    #[arg(long)]
    pub threshold: Option<u8>,
    #[arg(long)]
    pub max: Option<u8>,
    #[arg(long)]
    pub no_upload: bool,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long = "label", value_name = "KEY=VALUE")]
    pub labels: Vec<String>,
    /// Explicit approval method for an organization holder: USER=external-pgp or USER=webauthn.
    #[arg(long = "holder", value_name = "USER=METHOD", conflicts_with_all = ["from_org_users", "caution_backed"])]
    pub holders: Vec<HolderSelection>,
    /// Deprecated: organization holders, selected by UUID or username.
    #[arg(long, value_delimiter = ',', value_name = "USER")]
    pub from_org_users: Vec<UserSelector>,
    /// Use WebAuthn for listed users without a --pgp-key override.
    #[arg(long, requires = "from_org_users")]
    pub caution_backed: bool,
    /// Select an active registered PGP key by registration UUID or full fingerprint.
    /// Fingerprints accept 40 or 64 hex characters, ignoring case and whitespace.
    #[arg(long = "pgp-key", value_name = "USER=KEY")]
    pub pgp_keys: Vec<PgpSelection>,
    /// Call this Keymaker directly (PGP-only); overrides KEYMAKER_URL.
    #[arg(long)]
    pub keymaker_url: Option<String>,
    /// Expected Keymaker PCRs: sets policy or verified trusted_hashes.json.
    /// Hosted mode defaults to the project policy or shared Platform trust, offering setup if absent.
    #[arg(long, value_name = "FILE")]
    pub keymaker_pcr_policy: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub(crate) struct HolderSelection {
    user: UserSelector,
    webauthn: bool,
}
impl std::str::FromStr for HolderSelection {
    type Err = InitError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (user, custody) = text
            .split_once('=')
            .ok_or_else(|| InitError::invalid("expected USER=external-pgp or USER=webauthn"))?;
        let webauthn = match custody {
            "external-pgp" => false,
            "webauthn" => true,
            _ => {
                return Err(InitError::invalid(
                    "approval method must be external-pgp or webauthn",
                ));
            }
        };
        Ok(Self {
            user: user.parse()?,
            webauthn,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum UserSelector {
    Id(Uuid),
    Username(String),
}

impl std::str::FromStr for UserSelector {
    type Err = InitError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        if text.is_empty() {
            return Err(InitError::invalid("holder requires a UUID or username"));
        }
        Ok(match Uuid::parse_str(text) {
            Ok(id) => Self::Id(id),
            Err(_) => Self::Username(text.to_lowercase()),
        })
    }
}

impl UserSelector {
    fn resolve<'a>(&self, members: &'a [Member]) -> Result<&'a Member, InitError> {
        let mut matches = members.iter().filter(|member| match self {
            Self::Id(id) => member.user_id == *id,
            Self::Username(name) => member.username.to_lowercase() == *name,
        });
        let label = match self {
            Self::Id(id) => id.to_string(),
            Self::Username(name) => name.clone(),
        };
        match (matches.next(), matches.next()) {
            (Some(member), None) => Ok(member),
            (None, _) => Err(InitError::invalid(format!(
                "unknown active organization holder '{label}'"
            ))),
            _ => Err(InitError::invalid(format!(
                "ambiguous organization holder '{label}'; use a UUID"
            ))),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PgpSelection {
    user: UserSelector,
    key: PgpKeySelector,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PgpKeySelector {
    Id(Uuid),
    Fingerprint(String),
}

fn normalized_fingerprint(text: &str) -> Option<String> {
    let normalized: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    (matches!(normalized.len(), 40 | 64) && normalized.bytes().all(|c| c.is_ascii_hexdigit()))
        .then(|| normalized.to_ascii_uppercase())
}

impl PgpKeySelector {
    fn resolve(&self, member: &Member) -> Result<Uuid, InitError> {
        let mut matches = member.pgp_keys.iter().filter(|key| match self {
            Self::Id(id) => key.id == *id,
            Self::Fingerprint(fingerprint) => {
                normalized_fingerprint(&key.fingerprint).as_ref() == Some(fingerprint)
            }
        });
        match (matches.next(), matches.next()) {
            (Some(key), None) => Ok(key.id),
            (None, _) => Err(InitError::invalid(
                "PGP key does not belong to the selected user’s active registered keys",
            )),
            _ => Err(InitError::invalid(
                "ambiguous registered PGP key; select a unique registration UUID",
            )),
        }
    }
}

impl std::str::FromStr for PgpSelection {
    type Err = InitError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (user, key) = text.split_once('=').ok_or_else(|| {
            InitError::invalid(
                "--pgp-key requires USER=KEY (registration UUID or full PGP fingerprint)",
            )
        })?;
        Ok(Self {
            user: user.parse()?,
            key: match Uuid::parse_str(key.trim()) {
                Ok(id) => PgpKeySelector::Id(id),
                Err(_) => PgpKeySelector::Fingerprint(normalized_fingerprint(key).ok_or_else(||
                    InitError::invalid("PGP key must be a registration UUID or a full 40- or 64-character hexadecimal fingerprint"))?),
            },
        })
    }
}

#[derive(Clone, Deserialize)]
struct RegisteredKey {
    id: Uuid,
    fingerprint: String,
    public_key: String,
}
#[derive(Clone, Deserialize)]
struct Member {
    user_id: Uuid,
    username: String,
    pgp_keys: Vec<RegisteredKey>,
    webauthn_credentials: i64,
    #[serde(default)]
    webauthn_uv_credentials: i64,
}
impl Member {
    fn custody_error(&self) -> Option<&'static str> {
        if self.webauthn_credentials < 1 {
            Some(
                "selected WebAuthn holder has no registered credentials; use external PGP or register a passkey",
            )
        } else if self.webauthn_credentials > 64 {
            Some(
                "selected WebAuthn holder has more than 64 credentials; reduce the credential count or use external PGP",
            )
        } else if self.webauthn_uv_credentials < 1 {
            Some(
                "selected WebAuthn holder must verify a passkey for quorum approval with PIN/biometrics in Dashboard Authentication, or use external PGP",
            )
        } else {
            None
        }
    }
}
#[derive(Clone, Debug, Serialize)]
struct Participant {
    user_id: Uuid,
    key_source: &'static str,
    pgp_key_id: Option<Uuid>,
}
#[derive(Serialize)]
struct HostedRequest<'a> {
    name: &'a Option<String>,
    threshold: u8,
    participants: &'a [Participant],
    pgp_certificates: &'a [String],
    allow_caution_backed_keys: bool,
    labels: &'a HashMap<String, String>,
    // Lets Platform refuse to store a bundle this CLI would reject.
    keymaker_pcr_policy: serde_json::Value,
}

fn endpoint(
    explicit: Option<&str>,
    environment: Option<&str>,
) -> Result<Option<String>, InitError> {
    let environment = environment.filter(|value| !value.trim().is_empty());
    explicit.or(environment).map(|value| {
        let url = reqwest::Url::parse(value).with_context(Ctx::new("invalid Keymaker URL"))?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() || !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() {
            return Err(InitError::invalid("Keymaker URL must be an HTTP(S) base URL without credentials, query or fragment"));
        }
        Ok(value.trim_end_matches('/').to_owned())
    }).transpose()
}

fn validate_direct(direct: bool, participants: &[Participant]) -> Result<(), InitError> {
    if direct
        && participants
            .iter()
            .any(|p| p.key_source == "caution_backed_pgp")
    {
        return Err(InitError::invalid(DIRECT_WEBAUTHN_ERROR));
    }
    Ok(())
}

fn public_certificates(text: &str) -> Result<Vec<String>, InitError> {
    let parser =
        CertParser::from_bytes(text.as_bytes()).with_context(Ctx::new("invalid PGP keyring"))?;
    let mut result = Vec::new();
    for cert in parser {
        let cert = cert.with_context(Ctx::new("invalid PGP certificate"))?;
        if cert.is_tsk() {
            return Err(InitError::invalid(
                "use public PGP certificates, not a private keyring",
            ));
        }
        let mut policy = StandardPolicy::new();
        policy.good_critical_notations(&["organization-id@caution.co", "bundle-id@caution.co"]);
        let keys = || {
            cert.keys()
                .with_policy(&policy, None)
                .supported()
                .alive()
                .revoked(false)
        };
        if keys().for_signing().next().is_none()
            || keys().for_authentication().next().is_none()
            || keys().for_storage_encryption().next().is_none()
        {
            return Err(InitError::invalid(
                "each PGP holder needs signing, authentication and storage-encryption keys",
            ));
        }
        let mut bytes = Vec::new();
        cert.armored()
            .serialize(&mut bytes)
            .with_context(Ctx::new("unable to encode PGP certificate"))?;
        result.push(
            String::from_utf8(bytes)
                .with_context(Ctx::new("invalid armored certificate encoding"))?,
        );
    }
    if result.is_empty() {
        return Err(InitError::invalid("keyring contains no PGP holders"));
    }
    Ok(result)
}

/// Label of a 256-bit elliptic-curve encryption key, which a quantum computer could break.
///
/// Sequoia 1.x has no enum variant for secp256k1 or v6 X25519, so those are matched by curve
/// OID and public-key algorithm number.
fn ecc_256_label(
    algo: PublicKeyAlgorithm,
    mpis: &sequoia_openpgp::crypto::mpi::PublicKey,
) -> Option<&'static str> {
    use sequoia_openpgp::types::Curve;
    const SECP256K1_OID: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x0A];
    const X25519_ALGORITHM: u8 = 25;
    if algo == PublicKeyAlgorithm::Unknown(X25519_ALGORITHM) {
        return Some("X25519");
    }
    let sequoia_openpgp::crypto::mpi::PublicKey::ECDH { curve, .. } = mpis else {
        return None;
    };
    match curve {
        Curve::Cv25519 => Some("Cv25519"),
        Curve::NistP256 => Some("NIST P-256"),
        Curve::BrainpoolP256 => Some("brainpoolP256r1"),
        curve if curve.oid() == SECP256K1_OID => Some("secp256k1"),
        _ => None,
    }
}

/// One warning for a holder whose storage-encryption subkey is a 256-bit elliptic-curve key,
/// naming the first matching curve. Never an error: the holder still works.
///
/// This walk runs under `NullPolicy`: `StandardPolicy` rejects secp256k1 and algorithm-25
/// (X25519) subkeys outright, so they would never reach the classifier and the CLI would warn
/// on a smaller set than the dashboard. The uniqueness check keeps `StandardPolicy`.
fn ecc_encryption_warning(cert: &Cert) -> Option<String> {
    let curve = cert
        .keys()
        .with_policy(&NullPolicy::new(), None)
        .revoked(false)
        .for_storage_encryption()
        .find_map(|key| ecc_256_label(key.key().pk_algo(), key.key().mpis()))?;
    Some(format!(
        "Holder {} encrypts with a 256-bit elliptic-curve key ({curve}), which a quantum computer could break. Prefer RSA-3072 or larger, or P-384. This holder still works.",
        cert.fingerprint()
    ))
}

/// Checks the external PGP holders and returns the non-fatal warnings to show the user.
/// Derived WebAuthn holders never go through here: they are not PGP certificates.
fn unique_certificates(certificates: &[String]) -> Result<Vec<String>, InitError> {
    let mut warnings = Vec::new();
    let mut seen = HashSet::new();
    let mut encryption_keys = HashSet::new();
    for text in certificates {
        let certs = public_certificates(text)?;
        if certs.len() != 1 {
            return Err(InitError::invalid(
                "each PGP holder must contain one certificate",
            ));
        }
        let cert =
            Cert::from_bytes(text.as_bytes()).with_context(Ctx::new("invalid PGP certificate"))?;
        if !seen.insert(cert.fingerprint()) {
            return Err(InitError::invalid("duplicate effective PGP holder"));
        }
        let mut policy = StandardPolicy::new();
        policy.good_critical_notations(&["organization-id@caution.co", "bundle-id@caution.co"]);
        warnings.extend(ecc_encryption_warning(&cert));
        let mut holder_encryption_keys = HashSet::new();
        for key in cert
            .keys()
            .with_policy(&policy, None)
            .supported()
            .revoked(false)
            .for_storage_encryption()
        {
            // Fingerprints include creation time, so compare the key material itself.
            // KDF parameters do not change the private scalar that can decrypt.
            let mut identity = key.key().mpis().clone();
            if let sequoia_openpgp::crypto::mpi::PublicKey::ECDH { hash, sym, .. } = &mut identity {
                *hash = sequoia_openpgp::types::HashAlgorithm::SHA256;
                *sym = sequoia_openpgp::types::SymmetricAlgorithm::AES256;
            }
            holder_encryption_keys.insert(identity);
        }
        for identity in holder_encryption_keys {
            if !encryption_keys.insert(identity) {
                return Err(InitError::invalid(
                    "holders must not share an encryption key",
                ));
            }
        }
    }
    Ok(warnings)
}

pub(crate) fn policy_path(explicit: Option<&Path>) -> PathBuf {
    explicit
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("KEYMAKER_PCR_POLICY_PATH").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(".caution/keymaker-pcr-policy.json"))
}

pub(crate) fn load_policy(path: &Path) -> Result<KeymakerPcrPolicy, InitError> {
    let text = fs::read_to_string(path).with_context(Ctx::new("missing Keymaker PCR policy: supply --keymaker-pcr-policy, KEYMAKER_PCR_POLICY_PATH or .caution/keymaker-pcr-policy.json"))?;
    parse_policy(&text)
}

pub(crate) fn parse_policy(text: &str) -> Result<KeymakerPcrPolicy, InitError> {
    let policy =
        KeymakerPcrPolicy::from_json(text).with_context(Ctx::new("invalid Keymaker PCR policy"))?;
    if policy.sets.is_empty()
        || policy.sets.iter().any(|set| {
            (0..=2).any(|index| {
                set.pcrs
                    .get(&index)
                    .is_none_or(|p| p.len() != 48 || p.iter().all(|b| *b == 0))
            })
        })
    {
        return Err(InitError::invalid(
            "Keymaker policy must pin non-debug PCR0, PCR1 and PCR2",
        ));
    }
    Ok(policy)
}

// Normalize only at the CLI boundary; deployed consumers still receive `sets`.
pub(crate) fn normalize_policy(text: &str) -> Result<String, InitError> {
    let value: serde_json::Value =
        serde_json::from_str(text).with_context(Ctx::new("invalid Keymaker PCR policy JSON"))?;
    if value.get("sets").is_some() {
        parse_policy(text)?;
        return Ok(text.to_owned());
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct VerifiedHashes {
        pcr0: String,
        pcr1: String,
        pcr2: String,
        #[serde(default, rename = "verified_at")]
        _verified_at: Option<String>,
        #[serde(default, rename = "tls")]
        _tls: Option<serde::de::IgnoredAny>,
    }
    let hashes: VerifiedHashes = serde_json::from_str(text)
        .with_context(Ctx::new("expected a sets policy or verified PCR0/1/2 file"))?;
    let normalized = serde_json::to_string_pretty(&serde_json::json!({
        "sets": [{"pcrs": {"0": hashes.pcr0, "1": hashes.pcr1, "2": hashes.pcr2}}]
    }))
    .with_context(Ctx::new("unable to encode Keymaker PCR policy"))?;
    parse_policy(&normalized)?;
    Ok(normalized)
}

fn check_quorum_parameters(
    bundle: &v1::GenerateQuorumResponse,
    threshold: u8,
    count: usize,
) -> Result<(), InitError> {
    if bundle.threshold != threshold || usize::from(bundle.max) != count {
        return Err(InitError::invalid(
            "Keymaker response does not match the requested quorum",
        ));
    }
    Ok(())
}

fn pgp_selection_menu(member: &Member, explicit: Option<bool>) -> String {
    let choice = if explicit == Some(false) {
        "PGP key"
    } else {
        "approval method"
    };
    let mut menu = format!(
        "Select {choice} for {}:",
        crate::share_release::terminal_label(&member.username)
    );
    for (index, key) in member.pgp_keys.iter().enumerate() {
        menu.push_str(&format!(
            "\n  {}: PGP {} ({})",
            index + 1,
            crate::share_release::terminal_label(&key.fingerprint),
            key.id
        ));
    }
    if member.custody_error().is_none() && explicit.is_none() {
        menu.push_str(&format!(
            "\n  0: Passkey · Caution Enclave-held key ({} registered passkeys, one share)",
            member.webauthn_credentials
        ));
    }
    menu
}

fn participant_summary(member: &Member, participant: &Participant) -> String {
    let name = crate::share_release::terminal_label(&member.username);
    match participant.pgp_key_id {
        Some(id) => {
            let key = member
                .pgp_keys
                .iter()
                .find(|key| key.id == id)
                .expect("resolved registered key");
            format!(
                "{name} · External PGP · {}",
                crate::share_release::terminal_label(&key.fingerprint)
            )
        }
        None => format!("{name} · Passkey · Caution Enclave-held key"),
    }
}

fn select_participants(
    options: &Options,
    members: &[Member],
    interactive: bool,
    direct: bool,
) -> Result<(Vec<Participant>, Vec<String>), InitError> {
    select_participants_with_choice(options, members, interactive, direct, |question| {
        prompt::select(question).with_context(Ctx::new("unable to read approval method selection"))
    })
}

fn select_participants_with_choice(
    options: &Options,
    members: &[Member],
    interactive: bool,
    direct: bool,
    mut choose: impl FnMut(&str) -> Result<usize, InitError>,
) -> Result<(Vec<Participant>, Vec<String>), InitError> {
    let selectors: Vec<_> = if options.holders.is_empty() {
        options.from_org_users.iter().collect()
    } else {
        options.holders.iter().map(|h| &h.user).collect()
    };
    let explicit: HashMap<_, _> = options
        .holders
        .iter()
        .map(|h| Ok((h.user.resolve(members)?.user_id, h.webauthn)))
        .collect::<Result<_, InitError>>()?;
    let selected = selectors
        .into_iter()
        .map(|user| user.resolve(members))
        .collect::<Result<Vec<_>, _>>()?;
    let mut seen = HashSet::new();
    for member in &selected {
        if !seen.insert(member.user_id) {
            return Err(InitError::invalid("duplicate organization holder"));
        }
    }
    let mut overrides = HashMap::new();
    for selection in &options.pgp_keys {
        let member = selection.user.resolve(members)?;
        let user_id = member.user_id;
        if !seen.contains(&user_id) || overrides.contains_key(&user_id) {
            return Err(InitError::invalid(
                "PGP overrides must name distinct selected users",
            ));
        }
        if explicit.get(&user_id) == Some(&true) {
            return Err(InitError::invalid(
                "--pgp-key conflicts with explicit WebAuthn approval",
            ));
        }
        overrides.insert(user_id, selection.key.resolve(member)?);
    }
    if direct
        && selected.iter().any(|member| {
            explicit
                .get(&member.user_id)
                .copied()
                .unwrap_or(options.caution_backed && !overrides.contains_key(&member.user_id))
        })
    {
        return Err(InitError::invalid(DIRECT_WEBAUTHN_ERROR));
    }
    let mut participants = Vec::new();
    let mut certs = Vec::new();
    for member in selected {
        let user_id = &member.user_id;
        let mut key_id = overrides.get(user_id).copied();
        let mut webauthn = explicit
            .get(user_id)
            .copied()
            .unwrap_or(options.caution_backed && key_id.is_none());
        if explicit.get(user_id) == Some(&false) && member.pgp_keys.is_empty() {
            return Err(InitError::invalid(
                "external-pgp holder has no registered PGP key",
            ));
        }
        if key_id.is_none() && !webauthn {
            if member.pgp_keys.is_empty() && member.custody_error().is_some() {
                return Err(InitError::invalid(member.custody_error().unwrap()));
            }
            if member.pgp_keys.len() == 1 {
                key_id = Some(member.pgp_keys[0].id);
            } else if interactive {
                eprintln!(
                    "{}",
                    pgp_selection_menu(member, explicit.get(user_id).copied())
                );
                let index = choose("Selection: ")?;
                if index == 0 && member.custody_error().is_none() && !explicit.contains_key(user_id)
                {
                    webauthn = true;
                } else {
                    key_id = Some(
                        member
                            .pgp_keys
                            .get(index.wrapping_sub(1))
                            .ok_or_else(|| InitError::invalid("invalid approval method selection"))?
                            .id,
                    );
                }
            } else {
                return Err(InitError::invalid(
                    "multiple keys or approval methods: specify --pgp-key USER=KEY (registration UUID or full fingerprint), or explicitly select WebAuthn approval",
                ));
            }
        }
        if webauthn {
            if let Some(reason) = member.custody_error() {
                return Err(InitError::invalid(reason));
            }
            participants.push(Participant {
                user_id: *user_id,
                key_source: "caution_backed_pgp",
                pgp_key_id: None,
            });
        } else {
            let key = member
                .pgp_keys
                .iter()
                .find(|key| Some(key.id) == key_id)
                .ok_or_else(|| {
                    InitError::invalid("PGP key does not belong to the selected user")
                })?;
            certs.push(key.public_key.clone());
            participants.push(Participant {
                user_id: *user_id,
                key_source: "existing_pgp",
                pgp_key_id: key_id,
            });
        }
    }
    Ok((participants, certs))
}

async fn checked_response(
    client: &ApiClient,
    response: reqwest::Response,
) -> Result<serde_json::Value, InitError> {
    if !response.status().is_success() {
        let status = response.status();
        let message = client.api_error_message(response).await;
        return Err(InitError::invalid(
            [
                "Quorum service returned HTTP ",
                status.as_str(),
                ": ",
                &message,
                "; generation was not retried",
            ]
            .concat(),
        ));
    }
    response
        .json()
        .await
        .with_context(Ctx::new("invalid quorum response"))
}

fn check_name_label(name: Option<&str>, labels: &HashMap<String, String>) -> Result<(), InitError> {
    if let (Some(name), Some(label)) = (name, labels.get("name"))
        && name != label
    {
        return Err(InitError::invalid("--name and label 'name' must match"));
    }
    Ok(())
}

fn check_saved_policy(path: &Path, selected: &KeymakerPcrPolicy) -> Result<(), InitError> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        result => result.with_context(Ctx::new("unable to read saved local PCR policy"))?,
    };
    let saved = normalize_policy(&text)
        .and_then(|normalized| parse_policy(&normalized))
        .with_context(Ctx::new(
            "saved local PCR policy is invalid; explicitly repair it before generating a quorum",
        ))?;
    if saved != *selected {
        return Err(InitError::invalid(
            "selected PCR policy differs from the saved local policy; explicitly replace the saved policy before generating a quorum",
        ));
    }
    Ok(())
}

fn save_policy_if_absent(
    path: &Path,
    text: &str,
    policy: &KeymakerPcrPolicy,
) -> Result<(), InitError> {
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(mut file) => file
            .write_all(text.as_bytes())
            .with_context(Ctx::new("unable to save accepted PCR policy")),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            check_saved_policy(path, policy)?;
            let saved = fs::read_to_string(path)
                .with_context(Ctx::new("unable to read saved local PCR policy"))?;
            let normalized = normalize_policy(&saved)?;
            if normalized != saved {
                fs::write(path, normalized)
                    .with_context(Ctx::new("unable to normalize saved local PCR policy"))?;
            }
            Ok(())
        }
        Err(error) => Err(error).with_context(Ctx::new("unable to create accepted PCR policy")),
    }
}

pub(crate) async fn run(client: &ApiClient, options: Options) -> Result<(), InitError> {
    if !options.holders.is_empty() && (!options.from_org_users.is_empty() || options.caution_backed)
    {
        return Err(InitError::invalid(
            "cannot combine old and new holder selectors",
        ));
    }
    if !options.from_org_users.is_empty() {
        output::warning(
            "--from-org-users/--caution-backed are deprecated; use --holder USER=external-pgp or USER=webauthn",
        );
    }
    let environment = std::env::var("KEYMAKER_URL").ok();
    let endpoint = endpoint(options.keymaker_url.as_deref(), environment.as_deref())?;
    if endpoint.is_none() && options.no_upload {
        return Err(InitError::invalid(
            "--no-upload is only supported with a direct PGP-only Keymaker",
        ));
    }
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let config = if endpoint.is_none()
        || !options.from_org_users.is_empty()
        || !options.holders.is_empty()
        || !options.no_upload
    {
        Some(
            client
                .ensure_authenticated()
                .await
                .with_context(Ctx::new("quorum initialization requires authentication"))?,
        )
    } else {
        None
    };
    let members: Vec<Member> = if options.from_org_users.is_empty() && options.holders.is_empty() {
        Vec::new()
    } else {
        client
            .get_protected_json(
                &config.as_ref().expect("authenticated").session_id,
                "/api/quorum-bundles/participants",
                "unable to list quorum participants",
            )
            .await
            .with_context(Ctx::new("unable to discover organization holders"))?
    };
    let (participants, registered) =
        select_participants(&options, &members, interactive, endpoint.is_some())?;
    validate_direct(endpoint.is_some(), &participants)?;
    let local = if let Some(path) = &options.keyring {
        public_certificates(
            &fs::read_to_string(path).with_context(Ctx::new("unable to read local PGP keyring"))?,
        )?
    } else {
        Vec::new()
    };
    let certificates: Vec<_> = local.iter().chain(&registered).cloned().collect();
    let holder_warnings = unique_certificates(&certificates)?;
    let count = local.len() + participants.len();
    let (threshold, _) =
        crate::secrets::resolve_quorum_parameters(options.threshold, options.max, count)
            .with_context(Ctx::new("invalid quorum threshold or holder count"))?;
    let mut labels = HashMap::new();
    for label in &options.labels {
        let (key, value) = label
            .split_once('=')
            .filter(|(key, _)| !key.is_empty())
            .ok_or_else(|| InitError::invalid("labels require KEY=VALUE"))?;
        labels.insert(key.to_owned(), value.to_owned());
    }
    check_name_label(options.name.as_deref(), &labels)?;
    let policy_text = if endpoint.is_some() {
        // Direct generation remains explicitly configured and PGP-only.
        fs::read_to_string(policy_path(options.keymaker_pcr_policy.as_deref()))
            .with_context(Ctx::new("unable to read direct Keymaker PCR policy"))?
    } else {
        crate::service_trust::ensure_keymaker(client, options.keymaker_pcr_policy.as_deref())
            .await
            .with_context(Ctx::new("resolve hosted Keymaker trust"))?
    };
    let policy_text = normalize_policy(&policy_text)?;
    let policy = parse_policy(&policy_text)?;
    let saved_policy_path = Path::new(".caution/keymaker-pcr-policy.json");
    check_saved_policy(saved_policy_path, &policy)?;
    eprintln!(
        "Initialize quorum: {threshold} of {count}; {}",
        endpoint.as_deref().unwrap_or("Platform-hosted Keymaker")
    );
    for cert in &local {
        let cert = Cert::from_bytes(cert.as_bytes())
            .with_context(Ctx::new("invalid local certificate"))?;
        eprintln!("  Local PGP {}", cert.fingerprint());
    }
    for p in &participants {
        let member = members
            .iter()
            .find(|m| m.user_id == p.user_id)
            .expect("resolved participant");
        eprintln!("  {}", participant_summary(member, p));
    }
    if participants
        .iter()
        .any(|p| p.key_source == "caution_backed_pgp")
    {
        eprintln!(
            "Your passkey authorizes release of one share. The private key stays inside the key-service enclave. The share is re-encrypted to the verified application enclave."
        );
    }
    for warning in &holder_warnings {
        eprintln!("{warning}");
    }
    if interactive
        && !prompt::confirm("Create this quorum? [y/N] ")
            .with_context(Ctx::new("unable to confirm quorum"))?
    {
        return Ok(());
    }
    let (response, uploaded, stored_id) = if let Some(url) = endpoint {
        let mut label = labels.clone();
        if let Some(name) = &options.name {
            label.entry("name".into()).or_insert_with(|| name.clone());
        }
        let request = GenerateQuorumRequest::V1(v1::GenerateQuorumRequest {
            bundle_id: *Uuid::new_v4().as_bytes(),
            label,
            threshold,
            max: count as u8,
            keyring: certificates
                .iter()
                .cloned()
                .map(|cert| Key::OpenPGP { cert })
                .collect(),
        });
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .with_context(Ctx::new("unable to create Keymaker client"))?;
        let response = http
            .post([url.as_str(), "/generate_quorum"].concat())
            .json(&request)
            .send()
            .await
            .with_context(Ctx::new(
                "Keymaker request failed or timed out; generation was not retried",
            ))?;
        let response: GenerateQuorumResponse =
            serde_json::from_value(checked_response(client, response).await?)
                .with_context(Ctx::new("invalid proofed Keymaker response"))?;
        let expected = request.to_latest();
        let returned = response.data.clone().to_latest();
        if returned.bundle_id != expected.bundle_id
            || returned.keyring != expected.keyring
            || returned.label != expected.label
        {
            return Err(InitError::invalid(
                "Keymaker response does not match the requested quorum",
            ));
        }
        (response, false, None)
    } else {
        let request = HostedRequest {
            name: &options.name,
            threshold,
            participants: &participants,
            pgp_certificates: &local,
            allow_caution_backed_keys: participants
                .iter()
                .any(|p| p.key_source == "caution_backed_pgp"),
            labels: &labels,
            keymaker_pcr_policy: serde_json::from_str(&policy_text)
                .with_context(Ctx::new("invalid Keymaker PCR policy JSON"))?,
        };
        let response = client
            .signed_post(
                &config.as_ref().expect("authenticated").session_id,
                "/api/quorum-bundles/from-org-users",
                &request,
            )
            .await
            .with_context(Ctx::new(
                "unable to initialize hosted quorum; generation was not retried",
            ))?;
        let stored = checked_response(client, response).await?;
        let response = serde_json::from_value(stored.get("data").cloned().ok_or_else(|| {
            InitError::invalid("Platform response is missing the proofed bundle")
        })?)
        .with_context(Ctx::new("invalid proofed Platform quorum response"))?;
        let stored_id = stored
            .get("id")
            .and_then(|id| id.as_str())
            .map(str::to_owned);
        (response, true, stored_id)
    };
    let verified = (|| -> Result<_, InitError> {
        let bundle = locksmith::bundle::load_response(response.clone(), &policy)
            .with_context(Ctx::new("Keymaker proof verification failed"))?
            .to_latest();
        check_quorum_parameters(&bundle, threshold, count)?;
        if bundle.keyring.len() != count {
            return Err(InitError::invalid(
                "returned quorum holder count differs from selection",
            ));
        }
        let expected_pgp: Vec<_> = local.iter().chain(&registered).collect();
        let actual_pgp: Vec<_> = bundle
            .keyring
            .iter()
            .filter_map(|key| match key {
                Key::OpenPGP { cert } => Some(cert),
                _ => None,
            })
            .collect();
        let expected_kinds: Vec<_> = std::iter::repeat_n(false, local.len())
            .chain(
                participants
                    .iter()
                    .map(|p| p.key_source == "caution_backed_pgp"),
            )
            .collect();
        let actual_kinds: Vec<_> = bundle
            .keyring
            .iter()
            .map(|key| matches!(key, Key::WebAuthn { .. }))
            .collect();
        let mut expected_labels = labels.clone();
        if let Some(name) = &options.name {
            expected_labels
                .entry("name".into())
                .or_insert_with(|| name.clone());
        }
        if expected_pgp != actual_pgp
            || expected_kinds != actual_kinds
            || bundle.label != expected_labels
        {
            return Err(InitError::invalid(
                "returned quorum approval methods, certificates or labels differ from selection",
            ));
        }
        Cert::from_bytes(bundle.public_key.as_bytes())
            .with_context(Ctx::new("invalid quorum public key"))?;
        if bundle.shardfile.is_empty() {
            return Err(InitError::invalid("empty quorum shardfile"));
        }
        Ok(bundle)
    })();
    let bundle = verified.inspect_err(|_| {
        if let Some(id) = &stored_id {
            output::status(format!(
                "Platform stored bundle {id}, but this CLI rejected it; delete it in the dashboard before retrying."
            ));
        }
    })?;
    let json = serde_json::to_string_pretty(&response)
        .with_context(Ctx::new("unable to encode proofed bundle"))?;
    fs::create_dir_all(".caution").with_context(Ctx::new("unable to create .caution directory"))?;
    // Save the accepted policy before the bundle; readers never trust policy from a response.
    save_policy_if_absent(saved_policy_path, &policy_text, &policy)?;
    fs::write(".caution/quorum-bundle.json", &json)
        .with_context(Ctx::new("unable to save proofed bundle"))?;
    output::status("Saved .caution/quorum-bundle.json and .caution/keymaker-pcr-policy.json");
    if !output::is_tty_stdout() {
        output::data(&json).with_context(Ctx::new("unable to output bundle"))?;
    }
    if !uploaded && !options.no_upload {
        let body = serde_json::json!({"data": response, "name": options.name, "labels": labels});
        let body_json = serde_json::to_vec(&body)
            .with_context(Ctx::new("unable to serialize bundle upload"))?;
        output::status(format!(
            "\nAuthorize Platform upload: bundle {}; {} of {} holders",
            Uuid::from_bytes(bundle.bundle_id),
            bundle.threshold,
            bundle.max,
        ));
        for key in &bundle.keyring {
            let Key::OpenPGP { cert } = key else {
                continue;
            };
            let cert = Cert::from_bytes(cert.as_bytes())
                .with_context(Ctx::new("invalid holder certificate"))?;
            output::status(format!("  PGP {}", cert.fingerprint()));
        }
        output::status(format!(
            "Payload SHA-256: {}\nThe signature covers the complete bundle upload, including certificates, encrypted shares and attestation proof.",
            hex::encode(Sha256::digest(&body_json)),
        ));
        let response = client
            .signed_request(
                &config.as_ref().expect("authenticated").session_id,
                "/api/quorum-bundles",
                reqwest::Method::POST,
                body_json,
            )
            .await
            .with_context(Ctx::new(
                "bundle created; upload failed, do not regenerate it; retry with caution secret upload --bundle .caution/quorum-bundle.json",
            ))?;
        checked_response(client, response).await.with_context(Ctx::new(
            "bundle saved locally; check Platform before retrying caution secret upload --bundle .caution/quorum-bundle.json",
        ))?;
        output::status("Bundle uploaded to Platform.");
        output::status(
            "Local files: .caution/quorum-bundle.json and .caution/keymaker-pcr-policy.json",
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "quorum_init_tests.rs"]
mod tests;
