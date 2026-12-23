// SPDX-FileCopyrightText: 2025 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

// The `CtxError` derive generates a `{Error}Ctx` mirror type per error enum;
// the generated struct initializations trip `redundant_field_names`, and the
// lint cannot be placed on the generated items themselves.
#![allow(
    clippy::redundant_field_names,
    reason = "generated {Error}Ctx mirrors trip redundant_field_names"
)]

use crate::{
    ApiClient,
    output::{self, Spinner, SpinnerStyle},
    prompt,
};
use clap::Args;
use dterror::{BoxError, CtxError, Location, ResultExt};
use keymaker_models::generate_quorum::{
    GenerateQuorumRequest, GenerateQuorumResponse,
    v1::{self, Key},
    v2::{self, ApplicationScope, Holder, KeyIdentity, MAX_HOLDERS},
};
use locksmith::bundle::{KeymakerPcrPolicy, LoadedBundle, RecoverySource};
use sequoia_openpgp::{
    Cert,
    cert::{CertBuilder, CertParser, prelude::SubkeyBuilder, raw::RawCertParser},
    packet::key::Key4,
    parse::Parse,
    policy::{NullPolicy, StandardPolicy},
    serialize::{Serialize as _, SerializeInto as _},
    types::{KeyFlags, PublicKeyAlgorithm},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use uuid::Uuid;

pub(crate) const DIRECT_WEBAUTHN_ERROR: &str = "WebAuthn holders require hosted Keymaker. Remove --keymaker-url and unset KEYMAKER_URL, or specify only external-pgp holders.";

const HOLDER_EXAMPLES: &str = "Examples:
  2 of 3 organization holders with registered passkeys:
    caution quorum init --threshold 2 --holder alice=webauthn --holder bob=webauthn --holder carol=webauthn
  2 of 3 OpenPGP holders (holders.asc contains three eligible public certificates):
    caution quorum init --threshold 2 --keyring holders.asc
  2 of 3 hybrid holders (hybrid-holders.asc contains three eligible hybrid certificates):
    caution quorum init --profile hybrid-required --threshold 2 --keyring hybrid-holders.asc";

const HOLDER_SYNTAX: &str = "Repeat --holder USER=METHOD for each organization holder, for example --holder alice=external-pgp --holder bob=webauthn.";
const PGP_KEY_EXAMPLE: &str = "Use --pgp-key USER=KEY with the holder's registration UUID or full fingerprint, for example --pgp-key alice=0123456789ABCDEF0123456789ABCDEF01234567.";

/// Add an upgrade hint without accepting the removed flags or changing Clap's exit status.
pub(crate) fn hint_removed_flags(error: &mut clap::Error) {
    use clap::builder::StyledStr;
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    if error.kind() == ErrorKind::UnknownArgument
        && let Some(ContextValue::String(arg)) = error.get(ContextKind::InvalidArg)
        && matches!(
            arg.as_str(),
            "--from-org-users" | "--from-members" | "--caution-backed"
        )
    {
        let mut hint = StyledStr::new();
        hint.push_str(HOLDER_SYNTAX);
        error.insert(ContextKind::Suggested, ContextValue::StyledStrs(vec![hint]));
    }
}

pub(crate) fn init_help() -> String {
    format!(
        "{HOLDER_EXAMPLES}\n\nAlways saves .caution/quorum-bundle.json and \
         .caution/keymaker-pcr-policy.json in the current directory. Redirected stdout also receives the bundle JSON."
    )
}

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

/// Shown between the approval and the answer.
const GENERATING: &str = "Generating the quorum in Keymaker's enclave, usually under 30 seconds…";

/// What this CLI cannot tell about the passkey holders of a V2 bundle.
pub(crate) const V2_PASSKEY_UNCHECKED: &str = "This CLI does not check the key-service generation, that the key service issued the passkey holders' certificates, or whose passkey credentials the bundle lists.";

/// How a passkey holder of a V2 bundle is shown. It never counts as classical.
pub(crate) const V2_PASSKEY_LABEL: &str = "Passkey (post-quantum share)";

#[derive(clap::ValueEnum, Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Profile {
    Classical,
    HybridRequired,
}

#[derive(Args, Debug)]
pub(crate) struct Options {
    /// Optional local public OpenPGP keyring; may accompany organization holders.
    pub keyring: Option<PathBuf>,
    /// Local public OpenPGP keyring (alternative to the positional argument).
    #[arg(long = "keyring", value_name = "FILE", conflicts_with = "keyring")]
    keyring_file: Option<PathBuf>,
    // Keep the same keyring from preflight through generation, even for a pipe.
    #[arg(skip)]
    hybrid_local: Option<Vec<String>>,
    /// Require hybrid storage for a new V2 quorum, or keep classical V1.
    #[arg(long, value_enum, default_value = "classical")]
    profile: Profile,
    /// Declare a classical or card holder by primary fingerprint. Repeat per holder.
    #[arg(long = "classical-holder", value_name = "FINGERPRINT", value_parser = primary_fingerprint)]
    classical_holders: Vec<String>,
    /// Number of selected holders required to approve (defaults to 1).
    #[arg(long)]
    pub threshold: Option<u8>,
    /// Total holder count. Omit to infer it from the selected holders.
    #[arg(long)]
    pub max: Option<u8>,
    /// Save locally without uploading to Platform (direct Keymaker only).
    #[arg(long)]
    pub no_upload: bool,
    /// Display name for the quorum bundle.
    #[arg(long)]
    pub name: Option<String>,
    /// Bundle metadata, as KEY=VALUE. Repeat to set multiple labels.
    #[arg(long = "label", value_name = "KEY=VALUE")]
    pub labels: Vec<String>,
    /// Organization username or UUID and approval method (external-pgp or webauthn). Repeat per holder.
    #[arg(long = "holder", value_name = "USER=METHOD")]
    pub holders: Vec<HolderSelection>,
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

fn primary_fingerprint(text: &str) -> Result<String, InitError> {
    normalized_fingerprint(text)
        .filter(|fp| fp.len() == 40)
        .map(|fp| fp.to_ascii_lowercase())
        .ok_or_else(|| InitError::invalid("expected a 40-digit hexadecimal primary fingerprint"))
}

fn check_v2_holder_count(count: usize) -> Result<(), InitError> {
    if count > usize::from(MAX_HOLDERS) {
        return Err(InitError::invalid(format!(
            "hybrid-required bundles support at most {MAX_HOLDERS} holders (got {count})"
        )));
    }
    Ok(())
}

impl Options {
    fn validate_profile(&self) -> Result<(), InitError> {
        if self.profile == Profile::Classical {
            if !self.classical_holders.is_empty() {
                return Err(InitError::invalid(
                    "--classical-holder requires --profile hybrid-required",
                ));
            }
            return Ok(());
        }
        if let Some(max) = self.max {
            check_v2_holder_count(usize::from(max))?;
        }
        if self.classical_holders.iter().collect::<HashSet<_>>().len()
            != self.classical_holders.len()
        {
            return Err(InitError::invalid(
                "duplicate --classical-holder fingerprint",
            ));
        }
        pq_shares_needed(self.threshold.unwrap_or(1), self.classical_holders.len())?;
        Ok(())
    }

    pub(crate) fn prepare(&mut self) -> Result<(), InitError> {
        if self.keyring.is_none() && self.keyring_file.is_none() && self.holders.is_empty() {
            return Err(InitError::invalid(format!(
                "no quorum holders specified. Select organization users with --holder or provide a public OpenPGP keyring with --keyring. --threshold sets how many holders must approve, not who they are.\n\n{HOLDER_EXAMPLES}"
            )));
        }
        self.validate_profile()?;
        if self.profile == Profile::HybridRequired && self.hybrid_local.is_none() {
            self.hybrid_local = Some(self.local_certificates()?);
        }
        Ok(())
    }

    fn local_certificates(&self) -> Result<Vec<String>, InitError> {
        // Each selector resolves to exactly one participant or fails discovery.
        let selected = self.holders.len();
        if self.profile == Profile::HybridRequired {
            check_v2_holder_count(selected)?;
        }
        let Some(path) = self.keyring.as_ref().or(self.keyring_file.as_ref()) else {
            return Ok(Vec::new());
        };
        let text =
            fs::read_to_string(path).with_context(Ctx::new("unable to read local PGP keyring"))?;
        if self.profile == Profile::HybridRequired {
            // Count certificate boundaries before parsing or serializing any full certificates.
            let local = RawCertParser::from_bytes(&text)
                .with_context(Ctx::new("invalid PGP keyring"))?
                .try_fold(0, |count, cert| cert.map(|_| count + 1))
                .with_context(Ctx::new("invalid PGP certificate"))?;
            check_v2_holder_count(local + selected)?;
        }
        parse_certificates(&text, self.profile)
    }
}

/// How many post-quantum shares a threshold needs beside all classical ones. At least one.
fn pq_shares_needed(threshold: u8, classical: usize) -> Result<usize, InitError> {
    if classical >= usize::from(threshold) {
        return Err(InitError::invalid(format!(
            "classical holder count {classical} must be less than threshold {threshold}"
        )));
    }
    Ok(usize::from(threshold) - classical)
}

fn remaining_pq_shares(
    threshold: u8,
    classical: usize,
    passkeys: bool,
) -> Result<String, InitError> {
    let remaining = pq_shares_needed(threshold, classical)?;
    Ok(if passkeys {
        format!(
            "For stored shares, an attacker who breaks every classical key still needs {remaining} of the post-quantum shares. Passkey approvals use P-256, which is not post-quantum: an attacker who breaks it could forge an approval."
        )
    } else {
        format!(
            "An attacker who breaks every classical key still needs {remaining} of the post-quantum shares."
        )
    })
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
            .ok_or_else(|| InitError::invalid(HOLDER_SYNTAX))?;
        let webauthn = match custody {
            "external-pgp" => false,
            "webauthn" => true,
            _ => {
                return Err(InitError::invalid(HOLDER_SYNTAX));
            }
        };
        Ok(Self {
            user: user.parse().with_context(Ctx::new(HOLDER_SYNTAX))?,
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
            Self::Username(name) => crate::share_release::terminal_label(name),
        };
        match (matches.next(), matches.next()) {
            (Some(member), None) => Ok(member),
            (None, _) => Err(InitError::invalid(format!(
                "unknown active organization holder '{label}'. Check the username in your current organization or use that member's UUID. {HOLDER_SYNTAX}"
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
            (None, _) => Err(InitError::invalid(format!(
                "PGP key does not belong to the selected user's active registered keys. {PGP_KEY_EXAMPLE}"
            ))),
            _ => Err(InitError::invalid(
                "ambiguous registered PGP key; select a unique registration UUID",
            )),
        }
    }
}

impl std::str::FromStr for PgpSelection {
    type Err = InitError;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (user, key) = text
            .split_once('=')
            .ok_or_else(|| InitError::invalid(PGP_KEY_EXAMPLE))?;
        Ok(Self {
            user: user.parse().with_context(Ctx::new(PGP_KEY_EXAMPLE))?,
            key: match Uuid::parse_str(key.trim()) {
                Ok(id) => PgpKeySelector::Id(id),
                Err(_) => PgpKeySelector::Fingerprint(
                    normalized_fingerprint(key)
                        .ok_or_else(|| InitError::invalid(PGP_KEY_EXAMPLE))?,
                ),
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
    #[serde(skip)]
    primary_fingerprint: Option<String>,
}
#[derive(Serialize)]
struct HostedRequest<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<Profile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    classical_holders: Option<&'a [String]>,
    name: &'a Option<String>,
    threshold: u8,
    participants: &'a [Participant],
    pgp_certificates: &'a [String],
    allow_caution_backed_keys: bool,
    labels: &'a HashMap<String, String>,
    // Lets Platform refuse to store a bundle this CLI would reject.
    keymaker_pcr_policy: serde_json::Value,
}

#[derive(Deserialize)]
struct HostedResponse {
    data: GenerateQuorumResponse,
    id: Option<String>,
}

async fn organization_scope(
    client: &ApiClient,
    session: &str,
) -> Result<ApplicationScope, InitError> {
    #[derive(Deserialize)]
    struct Identity {
        organization_id: Uuid,
    }
    let path = if client.access_token().is_some() {
        "/api/access-tokens/me"
    } else {
        "/api/users/me"
    };
    let identity: Identity = client
        .get_protected_json(session, path, "get authenticated organization")
        .await
        .with_context(Ctx::new("unable to establish hosted quorum scope"))?;
    Ok(ApplicationScope::Organization {
        organization_id: *identity.organization_id.as_bytes(),
    })
}

/// A new hybrid holder that shares no key with any other. Its secret keys are dropped.
fn stand_in_holder() -> Result<Holder, InitError> {
    let failed = || Ctx::new("unable to generate a certificate");
    let (cert, _) = CertBuilder::new()
        .set_profile(sequoia_openpgp::Profile::RFC4880)
        .with_context(failed())?
        .add_signing_subkey()
        .add_authentication_subkey()
        .generate()
        .with_context(failed())?;
    let signer = cert
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .and_then(|key| key.into_keypair())
        .with_context(failed())?;
    let key = Key4::generate_mlkem768_x25519().with_context(failed())?;
    let created = key.creation_time();
    let fingerprint = key.fingerprint();
    let policy = StandardPolicy::new();
    let valid = cert.with_policy(&policy, None).with_context(failed())?;
    let flags = KeyFlags::empty().set_storage_encryption();
    let cert = SubkeyBuilder::new(valid, key.into(), flags)
        .and_then(|builder| builder.set_signature_creation_time(created))
        .and_then(|builder| builder.set_primary_key_signer(signer).attach_cert())
        .with_context(failed())?;
    let key =
        KeyIdentity::from_subkey(&cert, &fingerprint, SystemTime::now()).with_context(failed())?;
    // Only the public certificate is serialized.
    let armored = cert.armored().to_vec().with_context(failed())?;
    let armored = String::from_utf8(armored).with_context(failed())?;
    Holder::hybrid(armored, key).with_context(failed())
}

/// Select the PGP holders' storage subkeys. `passkeys` other holders complete the quorum; their
/// certificates do not exist yet.
fn select_hybrid_holders(
    certificates: &[String],
    classical_holders: &[String],
    threshold: u8,
    passkeys: usize,
) -> Result<Vec<Holder>, InitError> {
    let at = SystemTime::now();
    let mut declared: HashSet<_> = classical_holders.iter().map(String::as_str).collect();
    let mut holders = Vec::with_capacity(certificates.len());
    for text in certificates {
        let cert =
            Cert::from_bytes(text).with_context(Ctx::new("invalid PGP holder certificate"))?;
        let primary = cert.fingerprint();
        let classical = declared.remove(hex::encode(primary.as_bytes()).as_str());
        let mut candidates = cert
            .keys()
            .subkeys()
            .filter_map(|subkey| {
                KeyIdentity::from_subkey(&cert, &subkey.key().fingerprint(), at).ok()
            })
            .filter(|id| {
                if classical {
                    id.is_classical()
                } else {
                    id.algorithm() == 35
                }
            });
        let (Some(encryption_key), None) = (candidates.next(), candidates.next()) else {
            let kind = if classical {
                "classical"
            } else {
                "algorithm-35 (ML-KEM-768+X25519)"
            };
            return Err(InitError::invalid(format!(
                "Holder {primary} needs exactly one live {kind} storage-encryption subkey on a v4 certificate. For algorithm 35 use sq (Sequoia ≥ 2.4), rPGP 0.21 with pqc, OpenPGP.js or GopenPGP. GnuPG cannot make these keys."
            )));
        };
        let cert = text.clone();
        holders.push(if classical {
            Holder::Classical {
                cert,
                encryption_key,
            }
        } else {
            Holder::Hybrid {
                cert,
                encryption_key,
            }
        });
    }
    if let Some(fp) = declared.into_iter().next() {
        return Err(InitError::invalid(format!(
            "--classical-holder {fp} does not name a selected holder"
        )));
    }
    if passkeys == 0 {
        v2::openpgp::validate_holders(threshold, holders.len() as u8, &holders, at)
            .with_context(Ctx::new("invalid hybrid quorum holders"))?;
        return Ok(holders);
    }
    // The shared check needs a complete quorum. Apply its threshold rule to the real one here, then
    // check the PGP holders beside a stand-in for the passkey holders. The stand-in is hybrid, so
    // one more than the classical count is always a valid threshold, and it is never returned.
    let classical = classical_holders.len();
    pq_shares_needed(threshold, classical)?;
    if usize::from(threshold) > holders.len() + passkeys {
        return Err(InitError::invalid("invalid hybrid quorum holders"));
    }
    if !holders.is_empty() {
        let mut checked = holders.clone();
        checked.push(stand_in_holder().with_context(Ctx::new("unable to check PGP holders"))?);
        v2::openpgp::validate_holders(
            classical as u8 + 1,
            checked.len() as u8,
            &checked,
            SystemTime::now(),
        )
        .with_context(Ctx::new("invalid hybrid quorum holders"))?;
    }
    Ok(holders)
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
    parse_certificates(text, Profile::Classical)
}

fn parse_certificates(text: &str, profile: Profile) -> Result<Vec<String>, InitError> {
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
        // V2 validates the selected subkey and all holder roles in the shared model.
        if profile == Profile::Classical
            && (keys().for_signing().next().is_none()
                || keys().for_authentication().next().is_none()
                || keys().for_storage_encryption().next().is_none())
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

/// Label of a 256-bit elliptic-curve encryption key.
fn ecc_256_label(
    algo: PublicKeyAlgorithm,
    mpis: &sequoia_openpgp::crypto::mpi::PublicKey,
) -> Option<&'static str> {
    use sequoia_openpgp::types::Curve;
    const SECP256K1_OID: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x0A];
    if algo == PublicKeyAlgorithm::X25519 {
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
/// Include unsupported curves in the warning, even if policy would reject them.
fn ecc_encryption_warning(cert: &Cert) -> Option<String> {
    let curve = cert
        .keys()
        // SAFETY: advisory only. No key is accepted or selected under this policy.
        .with_policy(&unsafe { NullPolicy::new() }, None)
        .revoked(false)
        .for_storage_encryption()
        .find_map(|key| ecc_256_label(key.key().pk_algo(), key.key().mpis()))?;
    Some(format!(
        "Holder {} uses a 256-bit curve key ({curve}). Prefer RSA-3072 or larger, or P-384. This holder still works.",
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
    bundle: &impl RecoverySource,
    threshold: u8,
    count: usize,
) -> Result<(), InitError> {
    let bundle = bundle.recovery();
    if bundle.threshold != threshold || usize::from(bundle.max) != count {
        return Err(InitError::invalid(
            "Keymaker response does not match the requested quorum",
        ));
    }
    Ok(())
}

fn pgp_selection_menu(member: &Member) -> String {
    let mut menu = format!(
        "Select PGP key for {}:",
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
    menu
}

fn participant_summary(member: &Member, participant: &Participant) -> String {
    let name = crate::share_release::terminal_label(&member.username);
    match &participant.primary_fingerprint {
        Some(fingerprint) => format!("{name} · External PGP · {fingerprint}"),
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
        prompt::select(question).with_context(Ctx::new("unable to read PGP key selection"))
    })
}

fn select_participants_with_choice(
    options: &Options,
    members: &[Member],
    interactive: bool,
    direct: bool,
    mut choose: impl FnMut(&str) -> Result<usize, InitError>,
) -> Result<(Vec<Participant>, Vec<String>), InitError> {
    let selected = options
        .holders
        .iter()
        .map(|holder| Ok((holder.user.resolve(members)?, holder.webauthn)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut methods = HashMap::new();
    for (member, webauthn) in &selected {
        if methods.insert(member.user_id, *webauthn).is_some() {
            return Err(InitError::invalid(
                "duplicate organization holder; specify each person only once with --holder",
            ));
        }
    }
    let mut overrides = HashMap::new();
    for selection in &options.pgp_keys {
        let member = selection.user.resolve(members)?;
        let user_id = member.user_id;
        if !methods.contains_key(&user_id) || overrides.contains_key(&user_id) {
            return Err(InitError::invalid(format!(
                "PGP overrides must name distinct selected users. {HOLDER_SYNTAX} {PGP_KEY_EXAMPLE}"
            )));
        }
        if methods.get(&user_id) == Some(&true) {
            return Err(InitError::invalid(
                "--pgp-key conflicts with explicit WebAuthn approval. Remove --pgp-key or select --holder alice=external-pgp for that holder.",
            ));
        }
        overrides.insert(user_id, selection.key.resolve(member)?);
    }
    if direct && selected.iter().any(|(_, webauthn)| *webauthn) {
        return Err(InitError::invalid(DIRECT_WEBAUTHN_ERROR));
    }
    let mut participants = Vec::new();
    let mut certs = Vec::new();
    for (member, webauthn) in selected {
        let user_id = &member.user_id;
        if webauthn {
            if let Some(reason) = member.custody_error() {
                return Err(InitError::invalid(reason));
            }
            participants.push(Participant {
                user_id: *user_id,
                key_source: "caution_backed_pgp",
                pgp_key_id: None,
                primary_fingerprint: None,
            });
        } else {
            let key_id = match (overrides.get(user_id), member.pgp_keys.as_slice()) {
                (Some(key_id), _) => *key_id,
                (None, []) => {
                    return Err(InitError::invalid(
                        "external-pgp holder has no registered PGP key. Ask them to register one with `caution pgp-keys add public-key.asc` before retrying.",
                    ));
                }
                (None, [key]) => key.id,
                (None, keys) if interactive => {
                    eprintln!("{}", pgp_selection_menu(member));
                    let index = choose("Selection: ")?;
                    let key = index
                        .checked_sub(1)
                        .and_then(|index| keys.get(index))
                        .ok_or_else(|| InitError::invalid(format!(
                            "Select a PGP key numbered 1 through {}, or retry with --pgp-key. {PGP_KEY_EXAMPLE}",
                            keys.len()
                        )))?;
                    key.id
                }
                (None, _) => {
                    return Err(InitError::invalid(format!(
                        "holder has multiple registered PGP keys. {PGP_KEY_EXAMPLE}"
                    )));
                }
            };
            let mut registrations = member.pgp_keys.iter().filter(|key| key.id == key_id);
            let (Some(key), None) = (registrations.next(), registrations.next()) else {
                return Err(InitError::invalid(
                    "expected one registered PGP key for the selected user",
                ));
            };
            let cert = Cert::from_bytes(&key.public_key)
                .with_context(Ctx::new("invalid registered PGP certificate"))?;
            let fingerprint = cert.fingerprint().to_hex();
            if normalized_fingerprint(&key.fingerprint).as_ref() != Some(&fingerprint) {
                return Err(InitError::invalid(
                    "registered PGP fingerprint does not match the certificate's primary fingerprint",
                ));
            }
            certs.push(key.public_key.clone());
            participants.push(Participant {
                user_id: *user_id,
                key_source: "existing_pgp",
                pgp_key_id: Some(key_id),
                primary_fingerprint: Some(fingerprint),
            });
        }
    }
    Ok((participants, certs))
}

async fn checked_response<T: serde::de::DeserializeOwned>(
    client: &ApiClient,
    response: reqwest::Response,
) -> Result<T, InitError> {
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
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let environment = std::env::var("KEYMAKER_URL").ok();
    run_inner(client, options, interactive, environment.as_deref()).await
}

/// What the bundle must hold at one position of its keyring.
enum ExpectedHolder {
    /// Exactly this certificate and storage subkey.
    Pgp(Holder),
    /// A passkey holder. The key service issues its certificate during generation.
    Passkey,
}

struct HybridSelection {
    holders: Vec<ExpectedHolder>,
    scope: ApplicationScope,
}

impl HybridSelection {
    /// Local certificates come first, then the participants in their selected order.
    fn new(
        pgp: Vec<Holder>,
        local: usize,
        participants: &[Participant],
        scope: ApplicationScope,
    ) -> Result<Self, InitError> {
        let mut pgp = pgp.into_iter().map(ExpectedHolder::Pgp);
        let mut holders: Vec<_> = pgp.by_ref().take(local).collect();
        for participant in participants {
            holders.push(if participant.key_source == "caution_backed_pgp" {
                ExpectedHolder::Passkey
            } else {
                pgp.next()
                    .ok_or_else(|| InitError::invalid("missing PGP holder certificate"))?
            });
        }
        Ok(Self { holders, scope })
    }

    /// The PGP holders of a direct request, which has no passkey holders.
    fn direct_keyring(&self) -> Result<Vec<Holder>, InitError> {
        self.holders
            .iter()
            .map(|holder| match holder {
                ExpectedHolder::Pgp(holder) => Ok(holder.clone()),
                ExpectedHolder::Passkey => Err(InitError::invalid(DIRECT_WEBAUTHN_ERROR)),
            })
            .collect()
    }

    fn holders_match(&self, returned: &[Holder]) -> bool {
        let mut generations = returned.iter().filter_map(Holder::service_generation);
        let first = generations.next();
        returned.len() == self.holders.len()
            && self
                .holders
                .iter()
                .zip(returned)
                .all(|(expected, holder)| match expected {
                    ExpectedHolder::Pgp(expected) => expected == holder,
                    ExpectedHolder::Passkey => matches!(holder, Holder::WebAuthn { .. }),
                })
            && generations.all(|generation| Some(generation) == first)
    }

    fn check(&self, returned: &v2::GenerateQuorumResponse) -> Result<(), InitError> {
        if returned.application_scope != self.scope
            || !self.holders_match(&returned.keyring)
            || returned.crypto_profile != v2::CRYPTO_PROFILE
            || returned.derivation_profile != v2::DERIVATION_PROFILE
            || returned.minimum_share_transport != v2::MINIMUM_SHARE_TRANSPORT
        {
            return Err(InitError::invalid(
                "returned hybrid profile, scope or selected holder keys differ from selection",
            ));
        }
        Ok(())
    }
}

/// The passkey holders of a created bundle. [`HybridSelection::check`] saw one generation.
fn passkey_holder_lines(keyring: &[Holder]) -> Vec<String> {
    let mut lines = Vec::new();
    let mut generation = None;
    for (index, holder) in keyring.iter().enumerate() {
        if let Some(named) = holder.service_generation() {
            generation = Some(named);
            lines.push(format!("  Holder {} · {V2_PASSKEY_LABEL}", index + 1));
        }
    }
    if let Some(generation) = generation {
        lines.push(format!(
            "Key-service generation {generation}, as stated in the bundle. {V2_PASSKEY_UNCHECKED}"
        ));
    }
    lines
}

async fn run_inner(
    client: &ApiClient,
    mut options: Options,
    interactive: bool,
    environment: Option<&str>,
) -> Result<(), InitError> {
    options.prepare()?;
    let endpoint = endpoint(options.keymaker_url.as_deref(), environment)?;
    if endpoint.is_none() && options.no_upload {
        return Err(InitError::invalid(
            "--no-upload is only supported with a direct PGP-only Keymaker. Omit --no-upload for hosted creation, or provide --keymaker-url for your direct Keymaker.",
        ));
    }
    let config = if endpoint.is_none() || !options.holders.is_empty() || !options.no_upload {
        Some(client.ensure_authenticated().await.with_context(Ctx::new(
            "quorum initialization requires authentication; run `caution login` and retry",
        ))?)
    } else {
        None
    };
    let members: Vec<Member> = if options.holders.is_empty() {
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
    let local = match options.hybrid_local.take() {
        Some(local) => local,
        None => options.local_certificates()?,
    };
    let count = local.len() + participants.len();
    if options.profile == Profile::HybridRequired {
        check_v2_holder_count(count)?;
    }
    let certificates: Vec<_> = local.iter().chain(&registered).cloned().collect();
    let (threshold, max) = match crate::secrets::resolve_quorum_parameters(
        options.threshold,
        options.max,
        count,
    ) {
        Ok(parameters) => parameters,
        Err(error) => {
            use crate::secrets::ResolveQuorumParametersError;
            let hint = match error {
                ResolveQuorumParametersError::InvalidThreshold { .. } => format!(
                    "selected {count} holder(s). Set --threshold between 1 and {count}, or add more holders to keep your intended threshold"
                ),
                ResolveQuorumParametersError::MaxMismatch { .. } => format!(
                    "selected {count} holder(s). Omit --max to use the selected count, or set --max {count}"
                ),
                _ => "invalid quorum holder count".to_string(),
            };
            return Err(error).with_context(Ctx::new(&hint));
        }
    };
    let (hybrid, holder_warnings) = match options.profile {
        Profile::Classical => (None, unique_certificates(&certificates)?),
        Profile::HybridRequired => {
            let pgp = select_hybrid_holders(
                &certificates,
                &options.classical_holders,
                threshold,
                count - certificates.len(),
            )?;
            let scope = if endpoint.is_some() {
                ApplicationScope::Standalone
            } else {
                organization_scope(client, &config.as_ref().expect("authenticated").session_id)
                    .await?
            };
            let selection = HybridSelection::new(pgp, local.len(), &participants, scope)?;
            (Some(selection), vec![])
        }
    };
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
    if let Some(selection) = &hybrid {
        let scope = match selection.scope {
            ApplicationScope::Standalone => "standalone".to_owned(),
            ApplicationScope::Organization { organization_id } => {
                format!("organization {}", Uuid::from_bytes(organization_id))
            }
        };
        eprintln!("Profile {} · {scope}", v2::CRYPTO_PROFILE);
        for holder in &selection.holders {
            let ExpectedHolder::Pgp(holder) = holder else {
                eprintln!("  {V2_PASSKEY_LABEL}");
                continue;
            };
            let kind = if matches!(holder, Holder::Hybrid { .. }) {
                "Hybrid"
            } else {
                "Classical"
            };
            eprintln!(
                "  {kind} storage subkey {}",
                hex::encode(holder.encryption_key().fingerprint())
            );
        }
        eprintln!(
            "{}",
            remaining_pq_shares(
                threshold,
                options.classical_holders.len(),
                count > certificates.len()
            )?
        );
    }
    if interactive
        && !prompt::confirm("Create this quorum? [y/N] ")
            .with_context(Ctx::new("unable to confirm quorum"))?
    {
        return Ok(());
    }
    let mut expected_labels = labels.clone();
    if let Some(name) = &options.name {
        expected_labels
            .entry("name".into())
            .or_insert_with(|| name.clone());
    }
    let (response, direct_id, stored_id) = if let Some(url) = endpoint {
        let bundle_id = *Uuid::new_v4().as_bytes();
        let request = match &hybrid {
            Some(selection) => GenerateQuorumRequest::V2(v2::GenerateQuorumRequest {
                bundle_id,
                label: expected_labels.clone().into_iter().collect(),
                threshold,
                max,
                keyring: selection.direct_keyring()?,
                application_scope: selection.scope.clone(),
                crypto_profile: v2::CRYPTO_PROFILE.into(),
                derivation_profile: v2::DERIVATION_PROFILE.into(),
                minimum_share_transport: v2::MINIMUM_SHARE_TRANSPORT.into(),
            }),
            None => GenerateQuorumRequest::V1(v1::GenerateQuorumRequest {
                bundle_id,
                label: expected_labels.clone(),
                threshold,
                max,
                keyring: certificates
                    .iter()
                    .cloned()
                    .map(|cert| Key::OpenPGP { cert })
                    .collect(),
            }),
        };
        let http = reqwest::Client::builder()
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .with_context(Ctx::new("unable to create Keymaker client"))?;
        let _waiting = Spinner::new(GENERATING, SpinnerStyle::Processing);
        let response = http
            .post([url.as_str(), "/generate_quorum"].concat())
            .json(&request)
            .send()
            .await
            .with_context(Ctx::new(
                "Keymaker request failed or timed out; generation was not retried",
            ))?;
        let response: GenerateQuorumResponse = checked_response(client, response).await?;
        (response, Some(bundle_id), None)
    } else {
        let request = HostedRequest {
            profile: hybrid.as_ref().map(|_| Profile::HybridRequired),
            classical_holders: (!options.classical_holders.is_empty())
                .then_some(&options.classical_holders),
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
        // Keep the normal token, passkey and QR signing paths, but never replay a
        // generation POST (even on a 307/308 redirect or a protocol-level retry).
        let http = ApiClient::http_builder(client.access_token())
            .with_context(Ctx::new("configure hosted generation"))?
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .with_context(Ctx::new("create hosted generation client"))?;
        let generation = ApiClient {
            client: http,
            waiting: Some(GENERATING),
            ..client.clone()
        };
        let response = generation
            .signed_post(
                &config.as_ref().expect("authenticated").session_id,
                "/api/quorum-bundles/from-org-users",
                &request,
            )
            .await
            .with_context(Ctx::new(
                "unable to initialize hosted quorum; generation was not retried",
            ))?;
        let stored: HostedResponse = checked_response(client, response).await?;
        (stored.data, None, stored.id)
    };
    let verified = (|| -> Result<_, InitError> {
        let (loaded, _) = locksmith::bundle::load_verified_response(response.clone(), &policy)
            .with_context(Ctx::new("Keymaker proof verification failed"))?;
        match (&hybrid, &loaded) {
            (None, LoadedBundle::V1(_)) => {}
            (Some(selection), LoadedBundle::V2(data)) => selection.check(data.data())?,
            _ => {
                return Err(InitError::invalid(
                    "returned quorum profile differs from request",
                ));
            }
        }
        check_quorum_parameters(&loaded, threshold, count)?;
        let bundle = loaded.recovery();
        if (direct_id.is_some() && loaded.bundle_id() != direct_id) || bundle.keyring.len() != count
        {
            return Err(InitError::invalid(
                "Keymaker response does not match the requested quorum",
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
        if expected_pgp != actual_pgp
            || expected_kinds != actual_kinds
            || bundle.label != &expected_labels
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
        crate::quorum_trust::pin_verified(&client.base_url, &loaded)?;
        Ok(loaded)
    })();
    let loaded = verified.inspect_err(|_| {
        if let Some(id) = &stored_id {
            output::status(format!(
                "Platform stored bundle {}, but this CLI rejected it; delete it in the dashboard before retrying.",
                crate::share_release::terminal_label(id)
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
    if let LoadedBundle::V2(bundle) = &loaded {
        for line in passkey_holder_lines(&bundle.data().keyring) {
            output::status(line);
        }
    }
    if !output::is_tty_stdout() {
        output::data(&json).with_context(Ctx::new("unable to output bundle"))?;
    }
    if let Some(bundle_id) = direct_id
        && !options.no_upload
    {
        let bundle = loaded.recovery();
        let body = serde_json::json!({"data": response, "name": options.name, "labels": labels});
        let body_json = serde_json::to_vec(&body)
            .with_context(Ctx::new("unable to serialize bundle upload"))?;
        output::status(format!(
            "\nAuthorize Platform upload: bundle {}; {} of {} holders",
            Uuid::from_bytes(bundle_id),
            bundle.threshold,
            bundle.max,
        ));
        for key in bundle.keyring {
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
        checked_response::<serde_json::Value>(client, response).await.with_context(Ctx::new(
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
