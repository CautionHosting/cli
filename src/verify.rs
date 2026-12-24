// SPDX-FileCopyrightText: 2025 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

// The `CtxError` derive generates a `{Error}Ctx` mirror type per error enum;
// the generated struct initializations trip `redundant_field_names`, and the
// lint cannot be placed on the generated items themselves.
#![allow(
    clippy::redundant_field_names,
    reason = "generated {Error}Ctx mirrors trip redundant_field_names"
)]

//! The `caution verify` build and attestation domain: local-source staging,
//! archive preflight reachability checks, build reproducibility, and attested
//! TLS verification. Extracted from the monolith; see also `secrets`, `cache`,
//! `ssh_keys`, and `pgp_keys`.

use std::fs;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose};
use bootproof_sdk::VerifiableSignedAttestationFormat;
use bootproof_sdk::format::nitro::{Nitro, NitroPcrs};
use dterror::{BoxError, CtxError, FromContext, Location, ResultExt};
use enclave_builder::{BuildConfig, build_user_image};
use reqwest::tls::TlsInfo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ApiClient;
use crate::attestation;
use crate::output;
use crate::output::{Spinner, SpinnerStyle};

const ARCHIVE_PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const ARCHIVE_PREFLIGHT_ATTEMPTS: usize = 2;
pub(crate) const MAX_ATTESTATION_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ArchivePreflightStatus {
    Passed,
    Missing,
    Retry,
    Failed,
}

pub(crate) fn classify_archive_preflight(
    status: reqwest::StatusCode,
    attempt: usize,
    attempts: usize,
) -> ArchivePreflightStatus {
    if status.is_success() {
        ArchivePreflightStatus::Passed
    } else if matches!(
        status,
        reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::GONE
    ) {
        ArchivePreflightStatus::Missing
    } else if attempt < attempts
        && (matches!(
            status,
            reqwest::StatusCode::REQUEST_TIMEOUT | reqwest::StatusCode::TOO_MANY_REQUESTS
        ) || status.is_server_error())
    {
        ArchivePreflightStatus::Retry
    } else {
        ArchivePreflightStatus::Failed
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum AppendAttestationResponseChunkError {
    #[error("Attestation response exceeds 1 MiB limit [{location}]")]
    ExceedsLimit {
        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },
}

pub(crate) fn append_attestation_response_chunk(
    body: &mut Vec<u8>,
    chunk: &[u8],
) -> Result<(), AppendAttestationResponseChunkError> {
    if body.len() > MAX_ATTESTATION_RESPONSE_BYTES
        || chunk.len() > MAX_ATTESTATION_RESPONSE_BYTES - body.len()
    {
        return Err(AppendAttestationResponseChunkError::ExceedsLimit {
            location: std::panic::Location::caller(),
            source: None,
        });
    }
    body.extend_from_slice(chunk);
    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum BoundedAttestationResponseJsonError {
    #[error("failed to read attestation response [{location}]")]
    ReadChunk {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("attestation response exceeds the allowed size [{location}]")]
    AppendChunk {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to parse attestation response as JSON [{location}]")]
    ParseJson {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

async fn bounded_attestation_response_json(
    mut response: reqwest::Response,
) -> Result<serde_json::Value, BoundedAttestationResponseJsonError> {
    use BoundedAttestationResponseJsonErrorCtx as Ctx;

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.with_context(Ctx::read_chunk())? {
        append_attestation_response_chunk(&mut body, &chunk).with_context(Ctx::append_chunk())?;
    }
    serde_json::from_slice(&body).with_context(Ctx::parse_json())
}

pub(crate) fn resolve_reproduction_e2e_mode(
    config: Option<&caution_config::E2eEncryption>,
    manifest_has_steve: bool,
) -> Option<caution_config::E2eMode> {
    match config {
        Some(config) if config.mode.is_some() || config.enabled.is_some() => {
            config.effective_mode()
        }
        _ => manifest_has_steve.then_some(caution_config::E2eMode::Steve),
    }
}

pub(crate) fn reproduction_uses_steve(
    config: Option<&caution_config::E2eEncryption>,
    manifest_has_steve: bool,
) -> bool {
    resolve_reproduction_e2e_mode(config, manifest_has_steve)
        == Some(caution_config::E2eMode::Steve)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TlsExpectation {
    pub(crate) domain: String,
}

#[derive(Debug)]
struct ReproductionResult {
    pcrs: enclave_builder::PcrValues,
    tls: Option<TlsExpectation>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct TrustedTls {
    pub(crate) domain: String,
    pub(crate) certfp: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct TrustedHashes<'a> {
    pub(crate) pcr0: &'a str,
    pub(crate) pcr1: &'a str,
    pub(crate) pcr2: &'a str,
    pub(crate) verified_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tls: Option<TrustedTls>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestedUserData {
    tls: AttestedTls,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestedTls {
    mode: String,
    domain: String,
    certfp: String,
}

#[derive(Debug, PartialEq, Eq)]
enum TlsVerification {
    NotApplicable,
    PcrOnly,
    SkippedNoDns,
    /// The binding cannot be checked yet; the policy allows reporting it pending.
    Pending,
    Verified(TrustedTls),
}

/// Trust from `caution verify`: one file per deployment, so verifying B never
/// replaces A's trust. `deployment` is the canonical ID `fetch_deployment`
/// checked, so it cannot shape the path. Bare verification keeps the
/// checkout-level file.
pub(crate) fn trusted_hashes_path(deployment: Option<&str>) -> PathBuf {
    match deployment {
        Some(id) => PathBuf::from(format!(".caution/deployments/{id}/trusted_hashes.json")),
        None => PathBuf::from(".caution/trusted_hashes.json"),
    }
}

/// When an unverifiable TLS binding is reported pending instead of failing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TlsPending {
    /// Builds without the manifest flag (Legacy, host mode, older builds): unchanged failures.
    Never,
    /// A live await-address build: the domain must resolve to it, but its
    /// certificate may not be issued yet. Becoming live does not mean ready.
    Issuance,
    /// A candidate await-address build: the domain points at the live one, so a
    /// domain that does not resolve to it is pending only while the attested user
    /// data carries no certificate. With a certificate it fails like `Issuance`.
    Cutover,
}

/// `await_app_address` comes from the reproduced manifest (bound by PCR0), never
/// from an API field, so a platform cannot downgrade a failure to "pending".
/// `candidate` (an API role) only widens the allowance to a domain that does not
/// resolve to the deployment, and then only while the attested data holds no
/// certificate (see [`TlsPending::Cutover`]).
pub(crate) fn tls_pending_policy(await_app_address: bool, candidate: bool) -> TlsPending {
    match (await_app_address, candidate) {
        (false, _) => TlsPending::Never,
        (true, false) => TlsPending::Issuance,
        (true, true) => TlsPending::Cutover,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TlsConnection {
    AttestationResponse,
    PinnedIp(IpAddr),
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum TlsConnectionError {
    #[error("TLS verification requires an attestation URL host [{location}]")]
    NoHost {
        #[location]
        location: Location,
    },

    #[error(
        "TLS verification requires either the configured HTTPS domain or a raw deployment IP [{location}]"
    )]
    InvalidHost {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

pub(crate) fn tls_connection(
    attestation_url: &reqwest::Url,
    configured_domain: &str,
) -> Result<TlsConnection, TlsConnectionError> {
    use TlsConnectionErrorCtx as Ctx;

    if attestation_url.scheme() == "https"
        && attestation_url
            .host_str()
            .is_some_and(|host| host.eq_ignore_ascii_case(configured_domain))
    {
        return Ok(TlsConnection::AttestationResponse);
    }

    let deployment_ip = attestation_url
        .host_str()
        .ok_or(TlsConnectionError::NoHost {
            location: std::panic::Location::caller(),
        })?
        .parse()
        .with_context(Ctx::invalid_host())?;
    Ok(TlsConnection::PinnedIp(deployment_ip))
}

pub(crate) fn dns_answer_is_absent(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::NotFound {
        return true;
    }

    // std does not expose getaddrinfo's EAI_NONAME portably. Match only the
    // platform messages for a definitive no-name/no-data response; all other
    // resolver failures remain fatal.
    let message = error.to_string().to_ascii_lowercase();
    [
        "name or service not known",
        "nodename nor servname provided, or not known",
        "no address associated with hostname",
    ]
    .iter()
    .any(|needle| message.contains(needle))
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum DnsContainsDeploymentIpError {
    #[error(
        "configured TLS domain {domain} does not resolve to deployment IP {deployment_ip} [{location}]"
    )]
    NotResolved {
        domain: String,
        deployment_ip: IpAddr,

        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },
}

pub(crate) fn dns_contains_deployment_ip(
    domain: &str,
    deployment_ip: IpAddr,
    addresses: &[SocketAddr],
) -> Result<bool, DnsContainsDeploymentIpError> {
    if addresses.is_empty() {
        return Ok(false);
    }
    if !addresses
        .iter()
        .any(|address| address.ip() == deployment_ip)
    {
        return Err(DnsContainsDeploymentIpError::NotResolved {
            domain: domain.to_string(),
            deployment_ip,
            location: std::panic::Location::caller(),
            source: None,
        });
    }
    Ok(true)
}

pub(crate) fn verify_deprecation_warnings(from_local: bool, save_pcrs: bool) -> Vec<&'static str> {
    let mut warnings = Vec::new();
    if from_local {
        warnings.push("--from-local is deprecated; local source is now the default");
    }
    if save_pcrs {
        warnings.push("--save-pcrs is deprecated; trusted state is now saved automatically");
    }
    warnings
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum TlsExpectationFromConfigError {
    #[error("tls mode requires a configured domain [{location}]")]
    NoDomain {
        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },
}

pub(crate) fn tls_expectation_from_config(
    config: &caution_config::ConfigurationFile,
) -> Result<Option<TlsExpectation>, TlsExpectationFromConfigError> {
    let http = config
        .enclave
        .as_ref()
        .and_then(|enclaves| enclaves.values().next())
        .and_then(|enclave| enclave.network.as_ref())
        .and_then(|network| network.http.as_ref());
    let is_tls = http
        .and_then(|http| http.e2e_encryption.as_ref())
        .and_then(caution_config::E2eEncryption::effective_mode)
        == Some(caution_config::E2eMode::Tls);

    if !is_tls {
        return Ok(None);
    }

    let domain = http.and_then(|http| http.domain.clone()).ok_or(
        TlsExpectationFromConfigError::NoDomain {
            location: std::panic::Location::caller(),
            source: None,
        },
    )?;
    Ok(Some(TlsExpectation { domain }))
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum AttestationUserDataError {
    #[error("Nitro payload is not a CBOR map [{location}]")]
    NotMap {
        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },

    #[error("Nitro user_data is neither bytes nor null [{location}]")]
    NotBytes {
        #[location]
        location: Location,

        #[source]
        #[context(option)]
        source: Option<BoxError>,
    },
}

pub(crate) fn attestation_user_data(
    payload: &serde_cbor::Value,
) -> Result<Option<&[u8]>, AttestationUserDataError> {
    let serde_cbor::Value::Map(payload) = payload else {
        return Err(AttestationUserDataError::NotMap {
            location: std::panic::Location::caller(),
            source: None,
        });
    };
    let Some(value) = payload.get(&serde_cbor::Value::Text("user_data".to_string())) else {
        return Ok(None);
    };
    if value == &serde_cbor::Value::Null {
        return Ok(None);
    }
    let serde_cbor::Value::Bytes(value) = value else {
        return Err(AttestationUserDataError::NotBytes {
            location: std::panic::Location::caller(),
            source: None,
        });
    };
    Ok(Some(value))
}

pub(crate) fn display_user_data(user_data: &[u8]) -> (bool, String) {
    match std::str::from_utf8(user_data) {
        Ok(user_data) => (false, user_data.escape_debug().to_string()),
        Err(_) => (true, hex::encode(user_data)),
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum AttestationInspectionJsonError {
    #[error("failed to serialize parsed attestation payload [{location}]")]
    Payload {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to serialize parsed attestation [{location}]")]
    SerializeJson {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

pub(crate) fn attestation_inspection_json(
    nonce: &[u8],
    payload: &serde_cbor::Value,
    manifest: Option<&serde_json::Value>,
) -> Result<String, AttestationInspectionJsonError> {
    use AttestationInspectionJsonErrorCtx as Ctx;

    let value = serde_json::json!({
        "verification": "not_performed",
        "challenge_nonce": general_purpose::STANDARD.encode(nonce),
        "attestation_payload": attestation::payload_json(payload).with_context(Ctx::payload())?,
        "response_metadata": {
            "manifest": manifest.cloned().unwrap_or(serde_json::Value::Null),
        },
    });
    serde_json::to_string_pretty(&value).with_context(Ctx::serialize_json())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum ValidateAttestedTlsError {
    #[error("verified Nitro user_data is not valid TLS metadata [{location}]")]
    ParseUserData {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("attested TLS mode is not tls [{location}]")]
    ModeNotTls {
        #[location]
        location: Location,
    },

    #[error("attested TLS domain does not match configured domain {expected_domain} [{location}]")]
    DomainMismatch {
        expected_domain: String,

        #[location]
        location: Location,
    },

    #[error("attested TLS certfp is not lowercase SHA-256 hex [{location}]")]
    InvalidCertfp {
        #[location]
        location: Location,
    },

    #[error("attested TLS certfp does not match the live leaf certificate [{location}]")]
    CertfpMismatch {
        #[location]
        location: Location,
    },
}

pub(crate) fn validate_attested_tls(
    expected: &TlsExpectation,
    user_data: &[u8],
    observed_certfp: &str,
) -> Result<TrustedTls, ValidateAttestedTlsError> {
    use ValidateAttestedTlsErrorCtx as Ctx;

    let user_data: AttestedUserData =
        serde_json::from_slice(user_data).with_context(Ctx::parse_user_data())?;
    if user_data.tls.mode != "tls" {
        return Err(ValidateAttestedTlsError::ModeNotTls {
            location: std::panic::Location::caller(),
        });
    }
    if user_data.tls.domain != expected.domain {
        return Err(ValidateAttestedTlsError::DomainMismatch {
            expected_domain: expected.domain.clone(),
            location: std::panic::Location::caller(),
        });
    }
    if user_data.tls.certfp.len() != 64
        || !user_data
            .tls
            .certfp
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ValidateAttestedTlsError::InvalidCertfp {
            location: std::panic::Location::caller(),
        });
    }
    if user_data.tls.certfp != observed_certfp {
        return Err(ValidateAttestedTlsError::CertfpMismatch {
            location: std::panic::Location::caller(),
        });
    }

    Ok(TrustedTls {
        domain: user_data.tls.domain,
        certfp: user_data.tls.certfp,
    })
}

fn peer_certificate_der(response: &reqwest::Response) -> Option<Vec<u8>> {
    response
        .extensions()
        .get::<TlsInfo>()
        .and_then(TlsInfo::peer_certificate)
        .map(ToOwned::to_owned)
}

#[derive(Debug, thiserror::Error)]
enum TrustedStateBackupPathError {
    #[error("Trusted-state path has no parent: {path} [{location}]")]
    NoParent { path: String, location: Location },
}

fn trusted_state_backup_path(path: &Path) -> Result<PathBuf, TrustedStateBackupPathError> {
    let parent = path
        .parent()
        .ok_or_else(|| TrustedStateBackupPathError::NoParent {
            path: path.display().to_string(),
            location: std::panic::Location::caller(),
        })?;
    let timestamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%.fZ");
    for suffix in 0u32.. {
        let suffix = if suffix == 0 {
            String::new()
        } else {
            format!("-{suffix}")
        };
        let candidate = parent.join(format!("trusted_hashes.{timestamp}{suffix}.json"));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    unreachable!("u32 backup suffix space exhausted")
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum PersistTrustedHashesError {
    #[error("failed to persist trusted hashes [{location}]")]
    Failure {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

pub(crate) fn persist_trusted_hashes(
    path: &Path,
    trusted: &TrustedHashes<'_>,
) -> Result<Option<PathBuf>, PersistTrustedHashesError> {
    use PersistTrustedHashesErrorCtx as Ctx;

    persist_trusted_hashes_with_backup(path, trusted, |from, to| fs::copy(from, to).map(|_| ()))
        .with_context(Ctx::failure())
}

/// Failure modes for [`ensure_state_dirs`].
#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum EnsureStateDirsError {
    #[error("Trusted-state directory {path} is not a plain directory [{location}]")]
    NotADirectory { path: String, location: Location },

    #[error("failed to inspect the trusted-state directory {path} [{location}]")]
    Inspect {
        #[context(borrow = str)]
        path: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to create the trusted-state directory {path} [{location}]")]
    Create {
        #[context(borrow = str)]
        path: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

/// Creates the directories above the directory of the relative state file
/// `path`, as `root`-relative plain directories that are never reached through
/// a symlink, like [`persist_trusted_hashes`] treats the directory of the file
/// itself. A per-deployment state file (`.caution/deployments/<id>/`) lies
/// two levels deeper than the bare one, which needs nothing created here.
pub(crate) fn ensure_state_dirs(root: &Path, path: &Path) -> Result<(), EnsureStateDirsError> {
    use EnsureStateDirsErrorCtx as Ctx;

    let mut missing: Vec<_> = path
        .ancestors()
        .skip(2)
        .filter(|ancestor| !ancestor.as_os_str().is_empty())
        .collect();
    missing.reverse();
    for ancestor in missing {
        let dir = root.join(ancestor);
        let shown = dir.display().to_string();
        let metadata = match fs::symlink_metadata(&dir) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error).with_context(Ctx::inspect(&shown)),
        };
        match metadata {
            None => fs::create_dir(&dir).with_context(Ctx::create(&shown))?,
            Some(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Some(_) => {
                return Err(EnsureStateDirsError::NotADirectory {
                    path: shown,
                    location: std::panic::Location::caller(),
                });
            }
        }
    }
    Ok(())
}

#[derive(Debug, FromContext)]
pub(crate) enum PersistTrustedHashesWithBackupErrorKind {
    NoParent,

    InvalidParentDir,

    CreateParentDir,

    InspectParentDir,

    InvalidStateFile,

    InspectStateFile,

    Serialize,

    CreateTemp,

    WriteTemp,

    SyncTemp,

    #[allow(dead_code, reason = "used in Display of error")]
    BackupPath {
        backup: Option<PathBuf>,
    },

    #[allow(dead_code, reason = "used in Display of error")]
    BackupFile {
        #[context(borrow = Path)]
        backup: PathBuf,
    },

    ReplaceState,
}

#[derive(Debug, thiserror::Error, CtxError)]
#[error("failed to persist trusted hashes at {path:?} ({kind:?}) [{location}]")]
pub(crate) struct PersistTrustedHashesWithBackupError {
    #[context(borrow = Path)]
    path: PathBuf,

    #[context(from = PersistTrustedHashesWithBackupErrorKindCtx<'a>)]
    kind: PersistTrustedHashesWithBackupErrorKind,

    #[location]
    location: Location,

    #[source]
    source: Option<BoxError>,
}

pub(crate) fn persist_trusted_hashes_with_backup<F>(
    path: &Path,
    trusted: &TrustedHashes<'_>,
    mut backup_file: F,
) -> Result<Option<PathBuf>, PersistTrustedHashesWithBackupError>
where
    F: FnMut(&Path, &Path) -> io::Result<()>,
{
    use PersistTrustedHashesWithBackupErrorCtx as Ctx;
    use PersistTrustedHashesWithBackupErrorKindCtx as KindCtx;

    let parent = path
        .parent()
        .ok_or_else(|| PersistTrustedHashesWithBackupError {
            kind: PersistTrustedHashesWithBackupErrorKind::NoParent,
            path: path.to_path_buf(),
            location: std::panic::Location::caller(),
            source: None,
        })?;

    match fs::symlink_metadata(parent) {
        Ok(metadata) => {
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(PersistTrustedHashesWithBackupError {
                    kind: PersistTrustedHashesWithBackupErrorKind::InvalidParentDir,
                    path: path.to_path_buf(),
                    location: std::panic::Location::caller(),
                    source: None,
                });
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(parent).with_context(Ctx::new(path, KindCtx::create_parent_dir()))?;
        }
        Err(source) => {
            return Err(PersistTrustedHashesWithBackupError::from_context(
                Ctx::new(path, KindCtx::inspect_parent_dir()),
                std::panic::Location::caller(),
                source.into(),
            ));
        }
    }

    let existing = match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err(PersistTrustedHashesWithBackupError {
                    kind: PersistTrustedHashesWithBackupErrorKind::InvalidStateFile,
                    path: path.to_path_buf(),
                    location: std::panic::Location::caller(),
                    source: None,
                });
            }
            true
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(source) => {
            return Err(PersistTrustedHashesWithBackupError::from_context(
                Ctx::new(path, KindCtx::inspect_state_file()),
                std::panic::Location::caller(),
                source.into(),
            ));
        }
    };

    let mut serialized =
        serde_json::to_string_pretty(trusted).with_context(Ctx::new(path, KindCtx::serialize()))?;
    serialized.push('\n');
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .with_context(Ctx::new(path, KindCtx::create_temp()))?;
    temporary
        .write_all(serialized.as_bytes())
        .with_context(Ctx::new(path, KindCtx::write_temp()))?;
    temporary
        .as_file()
        .sync_all()
        .with_context(Ctx::new(path, KindCtx::sync_temp()))?;

    let backup = if existing {
        loop {
            let backup = trusted_state_backup_path(path)
                .with_context(Ctx::new(path, KindCtx::backup_path(None)))?;
            match backup_file(path, &backup) {
                Ok(()) => break Some(backup),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(PersistTrustedHashesWithBackupError::from_context(
                        Ctx::new(path, KindCtx::backup_file(&backup)),
                        std::panic::Location::caller(),
                        source.into(),
                    ));
                }
            }
        }
    } else {
        None
    };

    temporary
        .persist(path)
        .with_context(Ctx::new(path, KindCtx::replace_state()))?;

    Ok(backup)
}
/// Egress is enabled iff the (single) enclave's network block declares >=1 egress rule.
/// Derived solely from the parsed HCL config — never from a manifest.
pub(crate) fn configured_enclave(
    cfg: &caution_config::ConfigurationFile,
) -> Option<&caution_config::EnclaveConfig> {
    cfg.enclave
        .as_ref()
        .and_then(|enclaves| enclaves.values().next())
}

#[derive(Debug, thiserror::Error, CtxError)]
enum ReadReproductionConfigError {
    #[error("could not read reproduction configuration '{path}' [{location}]")]
    Read {
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error("could not parse reproduction configuration '{path}' [{location}]")]
    Parse {
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

#[tracing::instrument(skip_all, err)]
fn read_reproduction_config_from_dir(
    dir: &Path,
) -> Result<Option<caution_config::ConfigurationFile>, ReadReproductionConfigError> {
    read_build_config_from_dir(dir, true)
}

#[tracing::instrument(skip_all, err)]
fn read_build_config_from_dir(
    dir: &Path,
    historical: bool,
) -> Result<Option<caution_config::ConfigurationFile>, ReadReproductionConfigError> {
    use ReadReproductionConfigErrorCtx as Ctx;
    let hcl = dir.join("caution.hcl");
    if hcl.exists() {
        let content = fs::read_to_string(&hcl).with_context(Ctx::read(hcl.clone()))?;
        return (if historical {
            caution_config::ConfigurationFile::from_historical_hcl(&content)
                .with_context(Ctx::parse(hcl))
        } else {
            caution_config::ConfigurationFile::from_str(&content).with_context(Ctx::parse(hcl))
        })
        .map(Some);
    }
    let procfile = dir.join("Procfile");
    if historical && !procfile.exists() {
        // Preserve absence separately from a readable empty configuration: old
        // manifest-selected inputs (notably Locksmith) depend on that distinction.
        fs::read_dir(dir).with_context(Ctx::read(dir.to_path_buf()))?;
        return Ok(None);
    }
    let content = fs::read_to_string(&procfile).with_context(Ctx::read(procfile.clone()))?;
    (if historical {
        caution_config::ConfigurationFile::from_historical_procfile(&content)
            .with_context(Ctx::parse(procfile))
    } else {
        caution_config::ConfigurationFile::from_procfile(&content)
            .with_context(Ctx::parse(procfile))
    })
    .map(Some)
}

#[tracing::instrument(skip_all)]
fn resolve_reproduction_locksmith(
    source_config: Option<&caution_config::ConfigurationFile>,
    recorded_locksmith: bool,
) -> bool {
    source_config
        .map(|config| config.has_vault_env())
        .unwrap_or(recorded_locksmith)
}

#[tracing::instrument(skip_all)]
fn historical_ingress_ports(network: Option<&caution_config::NetworkConfig>) -> Vec<u16> {
    let mut ports: Vec<_> = network
        .into_iter()
        .flat_map(|network| &network.ingress)
        .flat_map(|rule| match rule.port_spec {
            Some(caution_config::PortSpec::Exact { port }) => Some(port..=port),
            Some(caution_config::PortSpec::FromTo {
                start_port,
                end_port,
            }) => Some(start_port..=end_port),
            None => None,
        })
        .flatten()
        .collect();
    ports.sort();
    ports.dedup();
    ports
}

#[tracing::instrument(skip_all, err)]
fn configured_ingress_ports(
    network: Option<&caution_config::NetworkConfig>,
) -> Result<Vec<u16>, caution_config::NetworkPolicyError> {
    network
        .map(|network| network.policy().map(|policy| policy.ports()))
        .transpose()
        .map(Option::unwrap_or_default)
}

fn config_egress_enabled(cfg: &caution_config::ConfigurationFile) -> bool {
    configured_enclave(cfg)
        .and_then(|enc| enc.network.as_ref())
        .map(|n| n.egress_enabled())
        .unwrap_or(false)
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum MeasuredBuildCacheKeyError {
    #[error("failed to serialize deployment config for cache key [{location}]")]
    SerializeConfig {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

/// Add the normalized deployment configuration to a local EIF cache key.
///
/// Git identity alone is insufficient because local builds may consume an
/// uncommitted `caution.hcl`. The generated, measured `run.sh` depends on this
/// configuration and, for E2E builds, the effective STEVE commit. Vault builds
/// also depend on the Locksmith runtime included in the image.
pub(crate) fn measured_build_cache_key(
    source_key: &str,
    cfg: &caution_config::ConfigurationFile,
    steve_commit: Option<&str>,
    manifest_locksmith_commit: Option<&str>,
) -> Result<String, MeasuredBuildCacheKeyError> {
    use MeasuredBuildCacheKeyErrorCtx as Ctx;

    let config_json = serde_json::to_vec(cfg).with_context(Ctx::serialize_config())?;
    let mut hasher = Sha256::new();
    hasher.update(&config_json);
    if let Some(steve_commit) = steve_commit {
        hasher.update(b"|steve|");
        hasher.update(steve_commit.as_bytes());
    }
    // A manifest pin is already hashed into source_key. Only the builder's
    // fallback resolution can change independently of that key.
    if cfg.has_vault_env() && manifest_locksmith_commit.is_none() {
        hasher.update(b"|locksmith|");
        hasher.update(enclave_builder::build::resolve_locksmith_commit().as_bytes());
    }
    let config_hash = hex::encode(hasher.finalize());
    Ok(format!("{}-config-{}", source_key, config_hash))
}
fn framework_cache_key(source_key: &str, framework_commit: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source_key.as_bytes());
    hasher.update(b"|framework|");
    hasher.update(framework_commit.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Interpret the result of a `git rev-parse` invocation.
///
/// Returns `Some(value)` only when the command exited successfully AND produced
/// non-empty stdout after trimming. A successful run that emits no output (or
/// only whitespace) is treated as a failure so callers fall back to their UUID
/// fallback instead of building an invalid Docker tag (an empty tag suffix such
/// as `caution-local-build:`) or an empty cache key.
fn parse_git_rev_parse_output(success: bool, stdout: &[u8]) -> Option<String> {
    if !success {
        return None;
    }
    let value = String::from_utf8_lossy(stdout).trim().to_string();
    (!value.is_empty()).then_some(value)
}

#[path = "verify_hosted_source.rs"]
pub(crate) mod hosted_source;

struct StagedSource {
    path: PathBuf,
    cache_key: String,
    app_commit: Option<String>,
    _temp_dir: tempfile::TempDir,
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum BuildLocalError {
    #[error("failed to normalize configured ingress ports [{location}]")]
    NetworkPolicy {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error("failed to read deployment config")]
    ReadConfig {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to resolve the Platform framework build input")]
    BuildInput {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to build Docker image")]
    BuildDockerImage {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to resolve cache directory")]
    CacheDir {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to derive measured build cache key")]
    CacheKey {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to initialize enclave builder")]
    InitBuilder {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to parse run command")]
    ParseRunCommand {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to build enclave")]
    BuildEnclave {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}
pub(crate) async fn build_local(client: &ApiClient, no_cache: bool) -> Result<(), BuildLocalError> {
    use BuildLocalErrorCtx as Ctx;

    output::status("Building EIF locally for inspection...");

    let (framework_commit, framework_source) = client
        .current_builder_framework_source()
        .await
        .with_context(Ctx::build_input())?;

    let app_commit = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .and_then(|o| parse_git_rev_parse_output(o.status.success(), &o.stdout));
    let app_branch = Command::new("git")
        .args(["rev-parse", "--abbrev-ref", "HEAD"])
        .output()
        .ok()
        .and_then(|o| parse_git_rev_parse_output(o.status.success(), &o.stdout));
    let source_cache_key = app_commit
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    let cfg = client.read_config().with_context(Ctx::read_config())?;
    let enclave = configured_enclave(&cfg);
    let e2e_config = enclave
        .and_then(|e| e.network.as_ref())
        .and_then(|n| n.http.as_ref())
        .and_then(|h| h.e2e_encryption.as_ref());
    let e2e_mode = e2e_config.and_then(|config| config.effective_mode());
    let e2e = e2e_mode == Some(caution_config::E2eMode::Steve);
    let e2e_mode_value = e2e_mode.map(|mode| mode.as_str()).unwrap_or("disabled");
    let steve_commit = e2e.then(enclave_builder::build::resolve_steve_commit);
    let measured_cache_key =
        measured_build_cache_key(&source_cache_key, &cfg, steve_commit.as_deref(), None)
            .with_context(Ctx::cache_key())?;
    let cache_key = framework_cache_key(&measured_cache_key, &framework_commit);

    let config_no_cache = enclave
        .and_then(|e| e.build.as_ref())
        .and_then(|b| b.cache)
        .map(|c| !c)
        .unwrap_or(false);
    let no_cache = no_cache || config_no_cache;

    let loader = Spinner::new("Building application image", SpinnerStyle::Processing);
    let image_ref = build_local_docker_image(client, no_cache)
        .await
        .with_context(Ctx::build_docker_image())?;
    loader.finish();
    output::success(format!("✓ Application image built: {}", image_ref));

    let cache_dir = client.get_cache_dir().with_context(Ctx::cache_dir())?;
    let builder = enclave_builder::EnclaveBuilder::new_with_cache(
        enclave_builder::enclave_source_url(&enclave_builder::build::resolve_enclaveos_commit()),
        "unused",
        &framework_source,
        "local",
        &cache_key,
        enclave_builder::CacheType::Build,
        no_cache,
        &cache_dir,
    )
    .with_context(Ctx::init_builder())?;

    let work_dir = builder.work_dir.clone();

    let user_image = enclave_builder::UserImage {
        reference: image_ref.clone(),
    };

    let run_command = enclave
        .and_then(|e| e.unit.as_ref())
        .and_then(|u| u.values().next())
        .map(|u| u.run_command_string())
        .transpose()
        .with_context(Ctx::parse_run_command())?;

    let app_source_urls_opt = enclave
        .and_then(|e| e.build.as_ref())
        .map(|b| b.app_sources.clone())
        .filter(|s| !s.is_empty());

    let ports = configured_ingress_ports(enclave.and_then(|e| e.network.as_ref()))
        .with_context(Ctx::network_policy())?;

    let http_port = enclave
        .and_then(|config| config.network.as_ref())
        .and_then(|network| network.http.as_ref())
        .map(|http| http.port);
    output::verbose(client.verbose, format!("HTTP port: {:?}", http_port));

    let domain = enclave
        .and_then(|config| config.network.as_ref())
        .and_then(|network| network.http.as_ref())
        .and_then(|http| http.domain.clone());

    let e2e_key_exchange = e2e_config
        .map(|ee| ee.key_exchange().steve_env_value())
        .unwrap_or(caution_config::KeyExchange::X25519.steve_env_value());
    let allow_plaintext_fallback = e2e_config
        .map(|ee| ee.allow_plaintext_fallback())
        .unwrap_or(false);
    output::verbose(client.verbose, format!("E2E encryption: {}", e2e));

    let locksmith = cfg.has_vault_env();
    output::verbose(client.verbose, format!("Locksmith secrets: {}", locksmith));

    let egress = config_egress_enabled(&cfg);
    output::verbose(client.verbose, format!("Egress: {}", egress));

    let e2e_cors_origins = e2e_config
        .and_then(|e2e| e2e.cors_origins.as_ref())
        .map(|origins| origins.join(","));

    let http_upstream_protocol = enclave
        .and_then(|config| config.network.as_ref())
        .and_then(|network| network.http.as_ref())
        .and_then(|http| http.upstream_protocol)
        .map(|protocol| protocol.as_str())
        .unwrap_or("http");
    output::verbose(
        client.verbose,
        format!("HTTP upstream protocol: {}", http_upstream_protocol),
    );

    let loader = Spinner::new("Building enclave image", SpinnerStyle::Processing);
    output::verbose(client.verbose, "Using build_enclave");
    let deployment = builder
        .build_enclave(
            &user_image,
            None,
            run_command,
            app_source_urls_opt,
            app_branch.clone(),
            app_commit.clone(),
            None,
            None,
            &ports,
            http_port,
            e2e,
            e2e_mode_value,
            e2e_key_exchange,
            allow_plaintext_fallback,
            domain.as_deref(),
            http_upstream_protocol,
            locksmith,
            e2e_cors_origins,
            egress,
        )
        .await
        .with_context(Ctx::build_enclave())?;
    loader.finish();

    output::success("✓ Enclave built successfully!");

    let stage_dir = work_dir.join("eif-stage");
    output::status("=== Build Artifacts ===");
    output::status(format!("EIF file: {}", deployment.eif.path.display()));
    output::status(format!("Size: {} bytes", deployment.eif.size));
    output::status(format!("SHA256: {}", deployment.eif.sha256));

    output::status("=== PCR Values ===");
    output::status(format!("PCR0 (Enclave image): {}", deployment.pcrs.pcr0));
    output::status(format!("PCR1 (Kernel/boot): {}", deployment.pcrs.pcr1));
    output::status(format!("PCR2 (Application): {}", deployment.pcrs.pcr2));

    output::status("=== Build Directory ===");
    output::status(format!("Location: {}", stage_dir.display()));
    output::status("You can inspect the exact build process:");
    output::status("  Containerfile.eif - Shows exactly how the EIF is built");
    output::status("  app/ - Your application files");
    output::status("  enclave/ - Enclave source code");
    output::status("  kernel/ - Kernel files");
    output::status("  output/ - Final EIF and PCRs files");

    output::status("To verify your deployed enclave matches this build:");
    output::status("  caution verify");

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum BuildAndGetPcrsError {
    #[error("failed to normalize configured ingress ports [{location}]")]
    NetworkPolicy {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error("failed to resolve platform framework source [{location}]")]
    FrameworkSource {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to serialize manifest for cache key [{location}]")]
    SerializeManifest {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "manifest does not contain app_source - cannot reproduce without source URL [{location}]"
    )]
    MissingAppSource {
        #[location]
        location: Location,
    },

    #[error(
        "refusing unsafe app source {field} from the attestation manifest: {value:?} [{location}]"
    )]
    UnsafeAppSourceRef {
        field: &'static str,
        value: String,

        #[location]
        location: Location,
    },

    #[error("the attestation manifest names no enclave source URL [{location}]")]
    MissingEnclaveSourceUrl {
        #[location]
        location: Location,
    },

    #[error(
        "the attestation manifest names a local enclave source ({path:?}); verify cannot reproduce another machine's local path [{location}]"
    )]
    LocalEnclaveSource {
        path: String,

        #[location]
        location: Location,
    },

    #[error("app source preflight failed [{location}]")]
    PreflightAppSourceRef {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to download app source [{location}]")]
    DownloadAppSource {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to read caution configuration from directory [{location}]")]
    ReadConfigDir {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to read caution configuration [{location}]")]
    ReadConfig {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to derive TLS expectation from configuration [{location}]")]
    TlsExpectation {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to compute measured build cache key [{location}]")]
    MeasuredBuildCacheKey {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to resolve cache directory [{location}]")]
    GetCacheDir {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to construct enclave builder [{location}]")]
    NewBuilder {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("source archive preflight failed [{location}]")]
    PreflightArchive {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to build Docker image from directory [{location}]")]
    BuildDockerImageFromDir {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to build local Docker image [{location}]")]
    BuildLocalDockerImage {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to build run command string [{location}]")]
    RunCommandString {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "failed to reproduce enclave using framework '{framework_source}'. If the failure concerns missing component sources or unexpanded component template markers, upgrade to a CLI supporting standalone component Containerfile rendering and selected-revision source staging, then retry the same verification with --no-cache. Keep the manifest's framework pin; do not bypass PCR verification [{location}]"
    )]
    BuildEnclave {
        #[context(borrow = str)]
        framework_source: String,
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

async fn build_and_get_pcrs(
    client: &ApiClient,
    external_manifest: Option<enclave_builder::EnclaveManifest>,
    no_cache: bool,
    local_source: Option<&StagedSource>,
) -> Result<ReproductionResult, BuildAndGetPcrsError> {
    use BuildAndGetPcrsErrorCtx as Ctx;

    let public_framework = if external_manifest.is_none() {
        Some(
            client
                .current_builder_framework_source()
                .await
                .with_context(Ctx::framework_source())?,
        )
    } else {
        None
    };
    let no_cache = if let Some(source) = local_source {
        no_cache
            || read_build_config_from_dir(&source.path, external_manifest.is_some())
                .ok()
                .flatten()
                .and_then(|cfg| {
                    cfg.enclave
                        .and_then(|e| e.into_iter().next().map(|(_, v)| v))
                })
                .and_then(|e| e.build)
                .and_then(|b| b.cache)
                .map(|c| !c)
                .unwrap_or(false)
    } else {
        no_cache
    };

    let (enclave_source, enclave_version) = if let Some(ref manifest) = external_manifest {
        manifest_enclave_source(&manifest.enclave_source)?
    } else {
        let source = enclave_builder::enclave_source_url(
            &enclave_builder::build::resolve_enclaveos_commit(),
        );
        output::verbose(
            client.verbose,
            format!("Using default enclave source: {}", source),
        );
        (source, "unused".to_string())
    };

    let framework_source = if let Some(ref manifest) = external_manifest {
        match &manifest.framework_source {
            enclave_builder::FrameworkSource::GitArchive { url, commit } => {
                if let Some(commit) = commit {
                    enclave_builder::pin_archive_url_to_commit(url, commit)
                } else {
                    url.clone()
                }
            }
        }
    } else {
        public_framework
            .as_ref()
            .expect("manifestless builds resolve public framework input")
            .1
            .clone()
    };

    let source_cache_key = if let Some(source) = local_source {
        if let Some(ref manifest) = external_manifest {
            let manifest_json =
                serde_json::to_vec(manifest).with_context(Ctx::serialize_manifest())?;
            let manifest_hash = hex::encode(Sha256::digest(&manifest_json));
            format!("{}-{}", source.cache_key, &manifest_hash[..16])
        } else {
            framework_cache_key(
                &source.cache_key,
                &public_framework
                    .as_ref()
                    .expect("manifestless builds resolve public framework input")
                    .0,
            )
        }
    } else if let Some(ref manifest) = external_manifest {
        let manifest_json = serde_json::to_vec(manifest).with_context(Ctx::serialize_manifest())?;
        let manifest_hash = hex::encode(Sha256::digest(&manifest_json));
        if let Some(ref app_src) = manifest.app_source {
            format!("{}-{}", app_src.commit, &manifest_hash[..16])
        } else {
            format!("manifest-{}", &manifest_hash[..16])
        }
    } else {
        let source_key = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .output()
            .ok()
            .and_then(|o| parse_git_rev_parse_output(o.status.success(), &o.stdout))
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        framework_cache_key(
            &source_key,
            &public_framework
                .as_ref()
                .expect("manifestless builds resolve public framework input")
                .0,
        )
    };

    let app_source_dir =
        if let Some(source) = local_source {
            Some(source.path.clone())
        } else if let Some(ref manifest) = external_manifest {
            let app_source = manifest.app_source.as_ref().ok_or_else(|| {
                BuildAndGetPcrsError::MissingAppSource {
                    location: std::panic::Location::caller(),
                }
            })?;
            validate_app_source_ref(
                &app_source.urls,
                &app_source.commit,
                app_source.branch.as_deref(),
            )?;
            let archive_urls: Vec<String> = app_source
                .urls
                .iter()
                .filter_map(|url| client.git_url_to_archive_urls(url, &app_source.commit).ok())
                .flatten()
                .collect();
            let git_fallback = app_source.urls.first().map(|url| {
                (
                    url.clone(),
                    app_source.commit.clone(),
                    app_source.branch.clone(),
                )
            });

            if let Some((ref url, ref commit, ref branch)) = git_fallback {
                preflight_app_source_ref(client, url, commit, branch.as_deref())
                    .with_context(Ctx::preflight_app_source_ref())?;
            }

            Some(
                download_and_extract_app_source_with_git_fallback(
                    client,
                    &archive_urls,
                    git_fallback
                        .as_ref()
                        .map(|(u, c, b)| (u.as_str(), c.as_str(), b.as_deref())),
                )
                .await
                .with_context(Ctx::download_app_source())?,
            )
        } else {
            None
        };

    let measured_config = if let Some(ref app_dir) = app_source_dir {
        if external_manifest.is_some() {
            read_reproduction_config_from_dir(app_dir).with_context(Ctx::read_config_dir())?
        } else {
            Some(
                client
                    .read_config_from_dir(app_dir)
                    .with_context(Ctx::read_config_dir())?,
            )
        }
    } else if external_manifest.is_none() {
        Some(client.read_config().with_context(Ctx::read_config())?)
    } else {
        None
    };
    let tls = measured_config
        .as_ref()
        .map(tls_expectation_from_config)
        .transpose()
        .with_context(Ctx::tls_expectation())?
        .flatten();
    let cache_key = match measured_config.as_ref() {
        Some(cfg) => {
            let e2e_config = cfg
                .enclave
                .as_ref()
                .and_then(|e| e.values().next())
                .and_then(|enc| enc.network.as_ref())
                .and_then(|network| network.http.as_ref())
                .and_then(|http| http.e2e_encryption.as_ref());
            let manifest_steve_commit = external_manifest
                .as_ref()
                .and_then(|manifest| manifest.steve_commit.as_ref());
            let e2e = reproduction_uses_steve(e2e_config, manifest_steve_commit.is_some());
            let steve_commit = e2e.then(|| {
                manifest_steve_commit
                    .cloned()
                    .unwrap_or_else(enclave_builder::build::resolve_steve_commit)
            });
            let manifest_locksmith_commit = external_manifest
                .as_ref()
                .and_then(|manifest| manifest.locksmith_commit.as_deref());
            measured_build_cache_key(
                &source_cache_key,
                cfg,
                steve_commit.as_deref(),
                manifest_locksmith_commit,
            )
            .with_context(Ctx::measured_build_cache_key())?
        }
        // Manifest reproductions already hash the full manifest, including
        // steve_commit, into source_cache_key.
        None => source_cache_key,
    };

    let cache_dir = client.get_cache_dir().with_context(Ctx::get_cache_dir())?;
    let builder = enclave_builder::EnclaveBuilder::new_with_cache(
        &enclave_source,
        &enclave_version,
        &framework_source,
        "local",
        &cache_key,
        enclave_builder::CacheType::Reproduction,
        no_cache,
        &cache_dir,
    )
    .with_context(Ctx::new_builder())?;

    if let Some(cached) = builder.get_cached_eif() {
        output::status("Using cached reproduction build");
        output::status(format!("Cache key: {}", cache_key));
        return Ok(ReproductionResult {
            pcrs: cached.pcrs,
            tls,
        });
    }

    // Preflight the enclave/framework source archives before the expensive
    // build. They are deterministic URLs derived from the manifest; a 404'd
    // commit otherwise only surfaces after the Docker image build and
    // user-filesystem extraction (minutes in). Only meaningful when
    // reproducing from a manifest.
    if external_manifest.is_some() {
        preflight_archive_url(client, "Enclave source", &enclave_source)
            .await
            .with_context(Ctx::preflight_archive())?;
        preflight_archive_url(client, "Framework source", &framework_source)
            .await
            .with_context(Ctx::preflight_archive())?;
    }

    output::verbose(client.verbose, "Building Docker image locally...");

    let loader = Spinner::new("Reproducing enclave image", SpinnerStyle::Processing);
    let image_ref = if let Some(ref app_dir) = app_source_dir {
        build_docker_image_from_dir(client, app_dir, no_cache, external_manifest.is_some())
            .await
            .with_context(Ctx::build_docker_image_from_dir())?
    } else {
        build_local_docker_image(client, no_cache)
            .await
            .with_context(Ctx::build_local_docker_image())?
    };

    output::verbose(
        client.verbose,
        "Building EIF locally to calculate expected PCRs...",
    );

    let user_image = enclave_builder::UserImage {
        reference: image_ref.clone(),
    };

    let (binary_path, run_command, app_source_urls, app_branch, app_commit, metadata) =
        if let Some(ref manifest) = external_manifest {
            let binary = manifest.binary.clone();
            let run_cmd = manifest.run_command.clone();
            let source_urls: Option<Vec<String>> =
                manifest.app_source.as_ref().map(|s| s.urls.clone());
            let branch = manifest.app_source.as_ref().and_then(|s| s.branch.clone());
            let commit = manifest.app_source.as_ref().map(|s| s.commit.clone());

            output::verbose(
                client.verbose,
                format!("Binary from manifest: {:?}", binary),
            );
            output::verbose(
                client.verbose,
                format!("Run command from manifest: {:?}", run_cmd),
            );
            output::verbose(
                client.verbose,
                format!("App source URLs from manifest: {:?}", source_urls),
            );
            output::verbose(
                client.verbose,
                format!("Branch from manifest: {:?}", branch),
            );
            output::verbose(
                client.verbose,
                format!("Commit from manifest: {:?}", commit),
            );

            (
                binary,
                run_cmd,
                source_urls,
                branch,
                commit,
                manifest.metadata.clone(),
            )
        } else {
            let config_dir = app_source_dir.as_deref().unwrap_or(Path::new("."));
            let cfg = client
                .read_config_from_dir(config_dir)
                .with_context(Ctx::read_config_dir())?;
            let enclave = configured_enclave(&cfg);

            let binary = None;
            let run_cmd = enclave
                .and_then(|e| e.unit.as_ref())
                .and_then(|u| u.values().next())
                .map(|u| u.run_command_string())
                .transpose()
                .with_context(Ctx::run_command_string())?;
            let source_urls = enclave
                .and_then(|e| e.build.as_ref())
                .map(|b| b.app_sources.clone())
                .filter(|s| !s.is_empty());
            let commit = local_source
                .and_then(|source| source.app_commit.clone())
                .or_else(|| {
                    Command::new("git")
                        .args(["rev-parse", "HEAD"])
                        .current_dir(config_dir)
                        .output()
                        .ok()
                        .and_then(|o| parse_git_rev_parse_output(o.status.success(), &o.stdout))
                });

            let branch = Command::new("git")
                .args(["rev-parse", "--abbrev-ref", "HEAD"])
                .current_dir(config_dir)
                .output()
                .ok()
                .and_then(|o| parse_git_rev_parse_output(o.status.success(), &o.stdout));

            output::verbose(
                client.verbose,
                format!("Run command from config: {:?}", run_cmd),
            );
            output::verbose(
                client.verbose,
                format!("Source URLs from config: {:?}", source_urls),
            );
            output::verbose(client.verbose, format!("Git branch: {:?}", branch));
            output::verbose(client.verbose, format!("Git commit: {:?}", commit));

            (binary, run_cmd, source_urls, branch, commit, None)
        };

    let has_source_config = measured_config.is_some();
    let reproduction_config = match measured_config {
        Some(cfg) => cfg,
        None => read_build_config_from_dir(
            app_source_dir.as_deref().unwrap_or(Path::new(".")),
            external_manifest.is_some(),
        )
        .with_context(Ctx::read_config_dir())?
        .unwrap_or(caution_config::ConfigurationFile {
            caution: None,
            enclave: None,
        }),
    };
    let reproduction_network =
        configured_enclave(&reproduction_config).and_then(|enclave| enclave.network.as_ref());
    let ports = if external_manifest.is_some() {
        historical_ingress_ports(reproduction_network)
    } else {
        configured_ingress_ports(reproduction_network).with_context(Ctx::network_policy())?
    };
    output::verbose(client.verbose, format!("Ports: {:?}", ports));

    let http_config = reproduction_network.and_then(|network| network.http.as_ref());
    let http_port = http_config.as_ref().map(|http| http.port);
    output::verbose(client.verbose, format!("HTTP port: {:?}", http_port));

    let http_upstream_protocol = http_config
        .as_ref()
        .and_then(|http| http.upstream_protocol)
        .map(|protocol| protocol.as_str())
        .unwrap_or("http");
    output::verbose(
        client.verbose,
        format!("HTTP upstream protocol: {}", http_upstream_protocol),
    );

    let domain = http_config.as_ref().and_then(|http| http.domain.clone());
    let e2e_config = http_config
        .as_ref()
        .and_then(|http| http.e2e_encryption.clone());

    let manifest_has_steve = external_manifest
        .as_ref()
        .and_then(|manifest| manifest.steve_commit.as_ref())
        .is_some();
    let e2e_mode = resolve_reproduction_e2e_mode(e2e_config.as_ref(), manifest_has_steve);
    let e2e = e2e_mode == Some(caution_config::E2eMode::Steve);
    let e2e_mode_value = e2e_mode.map(|mode| mode.as_str()).unwrap_or("disabled");
    let e2e_key_exchange = e2e_config
        .as_ref()
        .map(|e2e| e2e.key_exchange().steve_env_value().to_string())
        .unwrap_or_else(|| {
            // No readable config: fall back to what the deployment recorded,
            // otherwise reproduction would silently rebuild with X25519.
            external_manifest
                .as_ref()
                .and_then(|manifest| manifest.steve_key_exchange.clone())
                .unwrap_or_else(|| {
                    caution_config::KeyExchange::X25519
                        .steve_env_value()
                        .to_string()
                })
        });
    let allow_plaintext_fallback = e2e_config
        .as_ref()
        .map(|e2e| e2e.allow_plaintext_fallback())
        .unwrap_or_else(|| {
            external_manifest
                .as_ref()
                .map(|manifest| manifest.steve_allow_plaintext_fallback)
                .unwrap_or(false)
        });
    output::verbose(client.verbose, format!("E2E encryption: {}", e2e));

    let locksmith = resolve_reproduction_locksmith(
        (has_source_config && (app_source_dir.is_some() || external_manifest.is_none()))
            .then_some(&reproduction_config),
        external_manifest
            .as_ref()
            .is_some_and(|manifest| manifest.locksmith || manifest.locksmith_commit.is_some()),
    );
    output::verbose(client.verbose, format!("Locksmith secrets: {}", locksmith));

    let egress = if app_source_dir.is_some() {
        config_egress_enabled(&reproduction_config)
    } else if external_manifest.is_some() {
        // Egress is intentionally never read from the manifest; default-deny.
        false
    } else {
        config_egress_enabled(&reproduction_config)
    };
    output::verbose(client.verbose, format!("Egress: {}", egress));

    let e2e_cors_origins = if e2e {
        e2e_config
            .as_ref()
            .and_then(|e2e| e2e.cors_origins.as_ref())
            .map(|origins| origins.join(","))
    } else {
        None
    };

    let deployment = if let Some(ref bin_path) = binary_path {
        output::verbose(
            client.verbose,
            format!("Using build_enclave_auto with binary: {}", bin_path),
        );
        builder
            .build_enclave_auto(
                &user_image,
                bin_path,
                run_command,
                app_source_urls,
                app_branch,
                app_commit,
                metadata,
                external_manifest,
                &ports,
                http_port,
                e2e,
                e2e_mode_value,
                &e2e_key_exchange,
                allow_plaintext_fallback,
                domain.as_deref(),
                http_upstream_protocol,
                locksmith,
                e2e_cors_origins,
                egress,
            )
            .await
    } else {
        output::verbose(client.verbose, "Using build_enclave (no binary specified)");
        builder
            .build_enclave(
                &user_image,
                None,
                run_command,
                app_source_urls,
                app_branch,
                app_commit,
                metadata,
                external_manifest,
                &ports,
                http_port,
                e2e,
                e2e_mode_value,
                &e2e_key_exchange,
                allow_plaintext_fallback,
                domain.as_deref(),
                http_upstream_protocol,
                locksmith,
                e2e_cors_origins,
                egress,
            )
            .await
    }
    .with_context(Ctx::build_enclave(&framework_source))?;
    loader.finish();

    if let Some(work_dir) = deployment.eif.path.parent() {
        let stage_dir = work_dir.join("eif-stage");
        if stage_dir.exists() {
            output::status("");
            output::status(format!(
                "Build artifacts available at: {}",
                stage_dir.display()
            ));
            output::status("You can review everything that went into building this enclave:");
            output::status("  • Containerfile.eif - The complete build recipe");
            output::status("  • app/ - Your application files");
            output::status("  • enclave/ - EnclaveOS source (attestation-service, init)");
            output::status("  • run.sh - Generated startup script");
            output::status("  • manifest.json - Build provenance information");
        }
    }

    Ok(ReproductionResult {
        pcrs: deployment.pcrs,
        tls,
    })
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum ReadPcrsFromFileErrorKind {
    Read,
    Incomplete,
}

#[derive(Debug, thiserror::Error, CtxError)]
#[error("failed to read PCRs file at {path} ({kind:?}) [{location}]")]
pub(crate) struct ReadPcrsFromFileError {
    #[context(borrow = str)]
    path: String,

    kind: ReadPcrsFromFileErrorKind,

    #[location]
    location: Location,

    #[source]
    source: Option<BoxError>,
}

fn read_pcrs_from_file(path: &str) -> Result<enclave_builder::PcrValues, ReadPcrsFromFileError> {
    use ReadPcrsFromFileErrorCtx as Ctx;

    let content =
        fs::read_to_string(path).with_context(Ctx::new(path, ReadPcrsFromFileErrorKind::Read))?;

    if let Ok(pcrs) = serde_json::from_str::<enclave_builder::PcrValues>(&content) {
        return Ok(pcrs);
    }

    let mut pcr0 = None;
    let mut pcr1 = None;
    let mut pcr2 = None;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // eif_build is weird... it is <digest> <pcr>
        if let Some((pcr_digest, pcr_name)) = line.split_once(' ') {
            match pcr_name.trim().to_lowercase().as_str() {
                "pcr0" => pcr0 = Some(pcr_digest.trim().to_owned()),
                "pcr1" => pcr1 = Some(pcr_digest.trim().to_owned()),
                "pcr2" => pcr2 = Some(pcr_digest.trim().to_owned()),
                _ => {}
            }
        }
    }

    match (pcr0, pcr1, pcr2) {
        (Some(pcr0), Some(pcr1), Some(pcr2)) => Ok(enclave_builder::PcrValues {
            pcr0,
            pcr1,
            pcr2,
            pcr3: None,
            pcr4: None,
        }),
        _ => Err(ReadPcrsFromFileError {
            path: path.to_string(),
            kind: ReadPcrsFromFileErrorKind::Incomplete,
            location: std::panic::Location::caller(),
            source: None,
        }),
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
enum VerifyTlsBindingError {
    #[error("failed to read TLS user_data from the attestation [{location}]")]
    UserData {
        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("verified Nitro attestation is missing TLS user_data [{location}]")]
    MissingUserData {
        #[location]
        location: Location,
    },

    #[error("failed to determine the TLS connection mode [{location}]")]
    TlsConnection {
        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("HTTPS attestation response did not expose its leaf certificate [{location}]")]
    MissingLeaf {
        #[location]
        location: Location,
    },

    #[error("failed to validate the attested TLS metadata [{location}]")]
    Validate {
        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("failed to resolve configured TLS domain {domain} [{location}]")]
    ResolveDns {
        domain: String,

        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("failed to check the deployment IP against configured TLS domain [{location}]")]
    DnsCheck {
        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("failed to create pinned TLS verification client [{location}]")]
    BuildClient {
        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("TLS health request failed for {domain} [{location}]")]
    HealthRequest {
        domain: String,

        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("TLS health request returned {status} [{location}]")]
    HealthStatus {
        status: reqwest::StatusCode,

        #[location]
        location: Location,
    },

    #[error("TLS health response did not expose its leaf certificate [{location}]")]
    MissingHealthLeaf {
        #[location]
        location: Location,
    },
}

async fn verify_tls_binding(
    expected: &TlsExpectation,
    payload: &serde_cbor::Value,
    attestation_url: &reqwest::Url,
    attestation_leaf: Option<&[u8]>,
    pending: TlsPending,
) -> Result<TlsVerification, VerifyTlsBindingError> {
    use VerifyTlsBindingErrorCtx as Ctx;

    let missing_user_data = || VerifyTlsBindingError::MissingUserData {
        location: std::panic::Location::caller(),
    };
    let user_data = attestation_user_data(payload).with_context(Ctx::user_data())?;
    // Bare and Legacy verification fail first on missing TLS data, as before.
    if user_data.is_none() && pending == TlsPending::Never {
        return Err(missing_user_data());
    }

    let deployment_ip = match tls_connection(attestation_url, &expected.domain)
        .with_context(Ctx::tls_connection())?
    {
        TlsConnection::AttestationResponse => {
            let user_data = user_data.ok_or_else(missing_user_data)?;
            let leaf = attestation_leaf.ok_or(VerifyTlsBindingError::MissingLeaf {
                location: std::panic::Location::caller(),
            })?;
            let observed_certfp = hex::encode(Sha256::digest(leaf));
            let tls = validate_attested_tls(expected, user_data, &observed_certfp)
                .with_context(Ctx::validate())?;
            return Ok(TlsVerification::Verified(tls));
        }
        TlsConnection::PinnedIp(ip) => ip,
    };
    let addresses: Vec<SocketAddr> = match tokio::net::lookup_host((&*expected.domain, 443)).await {
        Ok(addresses) => addresses.collect(),
        Err(error) if dns_answer_is_absent(&error) => {
            return Ok(TlsVerification::SkippedNoDns);
        }
        Err(source) => {
            return Err(VerifyTlsBindingError::ResolveDns {
                domain: expected.domain.clone(),
                location: std::panic::Location::caller(),
                source: source.into(),
            });
        }
    };
    match dns_contains_deployment_ip(&expected.domain, deployment_ip, &addresses) {
        Ok(true) => {}
        Ok(false) => return Ok(TlsVerification::SkippedNoDns),
        // The domain serves the live deployment and this build, which never held
        // the app address, has no certificate yet. The attested data decides, not
        // the API's role: with a certificate, an unresolved domain fails.
        Err(DnsContainsDeploymentIpError::NotResolved { .. })
            if pending == TlsPending::Cutover && user_data.is_none() =>
        {
            return Ok(TlsVerification::Pending);
        }
        Err(error) => return Err(error).with_context(Ctx::dns_check()),
    }
    // An await-address build publishes its certificate only once it holds the app address.
    let Some(user_data) = user_data else {
        return Ok(TlsVerification::Pending);
    };

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .tls_info(true)
        .resolve(&expected.domain, SocketAddr::new(deployment_ip, 443))
        .build()
        .with_context(Ctx::build_client())?;
    let health_url = format!("https://{}/.well-known/caution/health", expected.domain);
    let response = client
        .get(&health_url)
        .send()
        .await
        .with_context(Ctx::health_request(expected.domain.clone()))?;
    if !response.status().is_success() {
        return Err(VerifyTlsBindingError::HealthStatus {
            status: response.status(),
            location: std::panic::Location::caller(),
        });
    }
    let leaf = peer_certificate_der(&response).ok_or(VerifyTlsBindingError::MissingHealthLeaf {
        location: std::panic::Location::caller(),
    })?;
    let observed_certfp = hex::encode(Sha256::digest(&leaf));

    let tls = validate_attested_tls(expected, user_data, &observed_certfp)
        .with_context(Ctx::validate())?;
    Ok(TlsVerification::Verified(tls))
}

/// A hosted service that declares TLS must prove its certificate binding. Without TLS
/// mode there is no binding to check: shares rely on attestation-bound encryption.
fn check_hosted_tls(hosted: bool, tls: &TlsVerification) -> Result<(), VerifyError> {
    if hosted
        && matches!(
            tls,
            TlsVerification::SkippedNoDns | TlsVerification::PcrOnly | TlsVerification::Pending
        )
    {
        return Err(VerifyError::HostedService {
            location: std::panic::Location::caller(),
            source: Box::new(std::io::Error::other(
                "expected service TLS binding was not verified",
            )),
        });
    }
    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum VerifyError {
    #[error("hosted service verification failed [{location}]")]
    HostedService {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error("failed to resolve attestation URL [{location}]")]
    GetAttestationUrl {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("attestation endpoint is not a valid URL [{location}]")]
    ParseAttestationUrl {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to create attestation client [{location}]")]
    BuildAttestationClient {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to fetch attestation document (timed out or unreachable) [{location}]")]
    FetchAttestation {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to fetch attestation: {status} [{location}]")]
    FetchAttestationStatus {
        status: reqwest::StatusCode,

        #[location]
        location: Location,
    },

    #[error("failed to read bounded attestation response [{location}]")]
    BoundedAttestationResponse {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("no attestation document in response. Fields: {fields} [{location}]")]
    MissingAttestationDocument {
        #[context(borrow = str)]
        fields: String,

        #[location]
        location: Location,
    },

    #[error("failed to decode attestation document [{location}]")]
    DecodeAttestation {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to parse attestation document [{location}]")]
    ParseAttestation {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to build attestation inspection JSON [{location}]")]
    InspectionJson {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to write attestation inspection data [{location}]")]
    WriteInspectionData {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to extract PCRs from attestation document [{location}]")]
    ExtractPcrs {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to decode attestation user data [{location}]")]
    AttestationUserData {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("attestation response contains an invalid manifest [{location}]")]
    ParseManifest {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("manifest required when using --app-source-url [{location}]")]
    MissingAppSourceUrlManifest {
        #[location]
        location: Location,
    },

    #[error("refusing manifest app commit {commit:?}: expected a full commit hash [{location}]")]
    UnsafeManifestCommit {
        commit: String,

        #[location]
        location: Location,
    },

    #[error("failed to read PCRs from file [{location}]")]
    ReadPcrsFromFile {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to stage source tarball [{location}]")]
    StageTarballSource {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("{guidance} [{location}]")]
    MissingCheckout {
        guidance: String,
        #[location]
        location: Location,
    },

    #[error("failed to stage Git source [{location}]")]
    StageGitSource {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to build and retrieve reference PCRs [{location}]")]
    BuildAndGetPcrs {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("cannot verify attestation: enclave is in debug mode [{location}]")]
    DebugMode {
        #[location]
        location: Location,
    },

    #[error("failed to decode expected PCR hex [{location}]")]
    BadPcrHex {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("could not build bootproof nitro attestation [{location}]")]
    BuildNitro {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("could not get time since epoch [{location}]")]
    SystemTime {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("TLS certificate binding failed [{location}]")]
    VerifyTlsBinding {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to prepare the trusted state directories [{location}]")]
    EnsureStateDirs {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to persist trusted hashes [{location}]")]
    PersistTrustedHashes {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("{details} [{location}]")]
    VerificationFailed {
        #[context(borrow = str)]
        details: String,

        #[location]
        location: Location,
    },
}

pub(crate) struct VerifiedImage {
    pub(crate) pcrs: attestation::AttestationPcrs,
    pub(crate) verified_at: String,
    pub(crate) tls: Option<TrustedTls>,
    pub(crate) source: serde_json::Value,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify(
    client: &ApiClient,
    attestation_url: Option<String>,
    from_local: bool,
    from_tarball: Option<PathBuf>,
    app_source_url: Option<String>,
    pcrs: Option<String>,
    no_cache: bool,
    save_pcrs: bool,
    inspect_attestation: bool,
    trust_path: PathBuf,
    candidate: bool,
) -> Result<(), VerifyError> {
    use VerifyErrorCtx as Ctx;
    if let Some(image) = verify_result(
        client,
        attestation_url.is_some() && trust_path == trusted_hashes_path(None),
        attestation_url,
        from_local,
        from_tarball,
        app_source_url,
        pcrs,
        no_cache,
        save_pcrs,
        inspect_attestation,
        false,
        candidate,
    )
    .await?
    {
        let trusted = TrustedHashes {
            pcr0: &image.pcrs.pcr0,
            pcr1: &image.pcrs.pcr1,
            pcr2: &image.pcrs.pcr2,
            verified_at: image.verified_at,
            tls: image.tls,
        };
        let path = trust_path;
        ensure_state_dirs(Path::new(""), &path).with_context(Ctx::ensure_state_dirs())?;
        let backup =
            persist_trusted_hashes(&path, &trusted).with_context(Ctx::persist_trusted_hashes())?;
        output::status(format_args!("Trusted state: {}", path.display()));
        if let Some(backup) = backup {
            output::status(format_args!("Previous state: {}", backup.display()));
        }
        crate::env_notice::verify_reminder();
    }
    Ok(())
}

pub(crate) async fn verify_service(
    client: &ApiClient,
    endpoint: &str,
    no_cache: bool,
) -> Result<VerifiedImage, VerifyError> {
    let url = [endpoint.trim_end_matches('/'), "/attestation"].concat();
    let image = verify_result(
        client,
        false,
        Some(url),
        false,
        None,
        None,
        None,
        no_cache,
        false,
        false,
        true,
        false,
    )
    .await?;
    Ok(image.expect("verification without inspection returns verified measurements"))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn verify_result(
    client: &ApiClient,
    explicit_endpoint: bool,
    attestation_url_opt: Option<String>,
    from_local: bool,
    from_tarball: Option<PathBuf>,
    app_source_url: Option<String>,
    pcrs_file: Option<String>,
    no_cache: bool,
    save_pcrs: bool,
    inspect_attestation: bool,
    hosted: bool,
    candidate: bool,
) -> Result<Option<VerifiedImage>, VerifyError> {
    use VerifyErrorCtx as Ctx;

    if inspect_attestation {
        output::status("Inspecting remote attestation...");
    } else {
        output::status("Verifying enclave attestation...");
        output::status("Learn more: https://docs.caution.co/concepts/attestation/");
    }

    for warning in verify_deprecation_warnings(from_local, save_pcrs) {
        output::warning(warning);
    }

    let attestation_url = if let Some(u) = attestation_url_opt {
        u
    } else {
        client
            .get_attestation_url()
            .await
            .with_context(Ctx::get_attestation_url())?
    };
    let attestation_url =
        reqwest::Url::parse(&attestation_url).with_context(Ctx::parse_attestation_url())?;

    let mut nonce = {
        use rand::RngCore;
        let mut nonce = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);
        nonce
    };

    output::status(format!("\nChallenge nonce (sent): {}", hex::encode(&nonce)));

    output::verbose(
        client.verbose,
        format!("Requesting attestation from: {}", attestation_url),
    );
    output::status("Requesting attestation...");

    // Bound the challenge/response: a reachable-but-unresponsive enclave must
    // not hang verify indefinitely. The connect phase is already bounded by
    // the client's connect_timeout; this caps the whole request.
    let attestation_client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .tls_info(true)
        .build()
        .with_context(Ctx::build_attestation_client())?;
    let response = attestation_client
        .post(attestation_url.clone())
        .timeout(Duration::from_secs(60))
        .json(&serde_json::json!({"nonce": general_purpose::STANDARD.encode(&nonce)}))
        .send()
        .await
        .with_context(Ctx::fetch_attestation())?;

    if !response.status().is_success() {
        return Err(VerifyError::FetchAttestationStatus {
            status: response.status(),
            location: std::panic::Location::caller(),
        });
    }
    let mut attestation_leaf = peer_certificate_der(&response);

    let attest_resp = bounded_attestation_response_json(response)
        .await
        .with_context(Ctx::bounded_attestation_response())?;

    let attestation_b64 = attest_resp
        .get("attestation_document")
        .or_else(|| attest_resp.get("document"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            let fields = format!(
                "{:?}",
                attest_resp
                    .as_object()
                    .map(|o| o.keys().collect::<Vec<_>>())
            );
            VerifyError::MissingAttestationDocument {
                fields,
                location: std::panic::Location::caller(),
            }
        })?;
    output::verbose(
        client.verbose,
        format!("Received attestation: {} bytes", attestation_b64.len()),
    );
    let mut attestation_bytes = base64::engine::general_purpose::STANDARD
        .decode(attestation_b64)
        .with_context(Ctx::decode_attestation())?;

    let attestation_payload =
        attestation::parse(&attestation_bytes).with_context(Ctx::parse_attestation())?;

    if inspect_attestation {
        output::warning(
            "UNVERIFIED: parsing succeeded, but Nitro, expected PCRs, and TLS were not verified",
        );
        let inspection_json =
            attestation_inspection_json(&nonce, &attestation_payload, attest_resp.get("manifest"))
                .with_context(Ctx::inspection_json())?;
        output::data_ln(inspection_json).with_context(Ctx::write_inspection_data())?;
        return Ok(None);
    }

    output::status("\nExtracting remote attestation values...");
    let mut remote_pcrs =
        attestation::extract_pcrs(&attestation_payload).with_context(Ctx::extract_pcrs())?;

    output::status("\nRemote PCR values (unverified until verification succeeds):");
    output::status(format!("  PCR0: {}", remote_pcrs.pcr0));
    output::status(format!("  PCR1: {}", remote_pcrs.pcr1));
    output::status(format!("  PCR2: {}", remote_pcrs.pcr2));

    if let Some(user_data) =
        attestation_user_data(&attestation_payload).with_context(Ctx::attestation_user_data())?
    {
        let (is_hex, user_data) = display_user_data(user_data);
        if is_hex {
            output::status(format_args!(
                "Remote user data (unverified, hex): {user_data}"
            ));
        } else {
            output::status(format_args!("Remote user data (unverified): {user_data}"));
        }
    }

    let manifest: Option<enclave_builder::EnclaveManifest> = attest_resp
        .get("manifest")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .with_context(Ctx::parse_manifest())?;

    if let Some(m) = manifest.as_ref().filter(|_| !hosted) {
        output::status("\nResponse manifest information (unsigned):");
        if let Some(ref app_src) = m.app_source {
            if app_src.urls.len() == 1 {
                output::status(format!(
                    "  App source: {} commit: {}",
                    app_src.urls[0], app_src.commit
                ));
            } else {
                output::status(format!(
                    "  App source: ({} URLs) commit: {}",
                    app_src.urls.len(),
                    app_src.commit
                ));
            }
            if let Some(ref b) = app_src.branch {
                output::status(format!("    branch: {}", b));
            }
            if app_src.urls.len() > 1 {
                for (i, url) in app_src.urls.iter().enumerate() {
                    output::status(format!("    [{}] {}", i + 1, url));
                }
            }
        } else {
            output::status("  App source: (none - private code)");
        }

        match &m.enclave_source {
            enclave_builder::EnclaveSource::GitArchive { urls, commit } => {
                if urls.len() == 1 {
                    output::status(format!(
                        "  Enclave source: {}{}",
                        urls[0],
                        commit
                            .as_ref()
                            .map(|c| format!(" commit: {}", c))
                            .unwrap_or_default()
                    ));
                } else {
                    output::status(format!(
                        "  Enclave source: ({} URLs){}",
                        urls.len(),
                        commit
                            .as_ref()
                            .map(|c| format!(" commit: {}", c))
                            .unwrap_or_default()
                    ));
                }
                if urls.len() > 1 {
                    for (i, url) in urls.iter().enumerate() {
                        output::status(format!("    [{}] {}", i + 1, url));
                    }
                }
            }
            enclave_builder::EnclaveSource::GitRepository {
                url,
                branch,
                commit,
            } => {
                output::status(format!(
                    "  Enclave source: {}{} branch: {}",
                    url,
                    commit
                        .as_ref()
                        .map(|c| format!(" commit: {}", c))
                        .unwrap_or_default(),
                    branch
                ));
            }
            enclave_builder::EnclaveSource::Local { path } => {
                output::status(format!("  Enclave source: {} (local)", path));
            }
        }
        match &m.framework_source {
            enclave_builder::FrameworkSource::GitArchive { url, commit } => {
                output::status(format!(
                    "  Framework source: {}{}",
                    url,
                    commit
                        .as_ref()
                        .map(|c| format!(" commit: {}", c))
                        .unwrap_or_default()
                ));
            }
        }
        if let Some(ref metadata) = m.metadata {
            output::status(format!("  Metadata: {}", metadata));
        }
    }

    if hosted {
        crate::service_trust::approve_source(manifest.as_ref())
            .with_context(Ctx::hosted_service())?;
    }

    let pcr_only = pcrs_file.is_some();
    let reproduction = if hosted {
        // Preserve the approved manifest exactly, including branch and archive URLs.
        let app = manifest
            .as_ref()
            .and_then(|m| m.app_source.as_ref())
            .expect("hosted source approval requires an application source");
        let source = hosted_source::stage(app)
            .await
            .with_context(Ctx::hosted_service())?;
        build_and_get_pcrs(client, manifest.clone(), no_cache, Some(&source))
            .await
            .with_context(Ctx::build_and_get_pcrs())?
    } else if let Some(pcrs_path) = pcrs_file {
        output::status(format!("\nReading expected PCRs from file: {}", pcrs_path));
        ReproductionResult {
            pcrs: read_pcrs_from_file(&pcrs_path).with_context(Ctx::read_pcrs_from_file())?,
            tls: None,
        }
    } else if let Some(ref tarball_path) = from_tarball {
        output::status(format!(
            "\nBuilding from source tarball: {}",
            tarball_path.display()
        ));
        let source =
            stage_tarball_source(client, tarball_path).with_context(Ctx::stage_tarball_source())?;
        build_and_get_pcrs(client, manifest.clone(), no_cache, Some(&source))
            .await
            .with_context(Ctx::build_and_get_pcrs())?
    } else if let Some(ref source_url) = app_source_url {
        if let Some(ref m) = manifest {
            // The fetch location is not part of the measured deployment manifest.
            let (published, source) = Box::pin(stage_fetch_override(m, source_url, client.verbose))
                .await
                .with_context(Ctx::stage_git_source())?;
            build_and_get_pcrs(client, Some(published), no_cache, Some(&source))
                .await
                .with_context(Ctx::build_and_get_pcrs())?
        } else {
            output::warning("⚠️  Remote attestation does not include a manifest");
            output::status("Cannot determine commit hash without manifest.");
            output::status("");
            output::status("Options:");
            output::status("  1. Build from local directory: caution verify");
            output::status("  2. Use a PCRs file: caution verify --pcrs pcrs.txt");
            return Err(VerifyError::MissingAppSourceUrlManifest {
                location: std::panic::Location::caller(),
            });
        }
    } else {
        // An empty commit falls back to HEAD, as `stage_git_source` does.
        let manifest_commit = manifest
            .as_ref()
            .and_then(|manifest| manifest.app_source.as_ref())
            .map(|source| source.commit.trim())
            .filter(|commit| !commit.is_empty());
        if let Some(commit) = manifest_commit {
            if !hosted_source::commit_valid(commit) {
                return Err(VerifyError::UnsafeManifestCommit {
                    commit: commit.to_string(),
                    location: std::panic::Location::caller(),
                });
            }
            output::status(format!(
                "\nBuilding local source at manifest commit: {commit}"
            ));
        } else {
            output::status("\nBuilding local source at HEAD (manifest has no app commit)");
        }
        let source = match stage_git_source(client, manifest_commit).await {
            Ok(source) => source,
            Err(StageGitSourceError::NotAGitRepo { stderr, .. })
                if stderr.starts_with("fatal: not a git repository") =>
            {
                output::verbose(client.verbose, &stderr);
                return Err(VerifyError::MissingCheckout {
                    guidance: checkout_guidance(
                        explicit_endpoint.then_some(&attestation_url),
                        manifest.as_ref(),
                    ),
                    location: std::panic::Location::caller(),
                });
            }
            Err(error) => return Err(error).with_context(Ctx::stage_git_source()),
        };
        build_and_get_pcrs(client, manifest.clone(), no_cache, Some(&source))
            .await
            .with_context(Ctx::build_and_get_pcrs())?
    };

    let ReproductionResult {
        pcrs: expected_pcrs,
        tls: expected_tls,
    } = reproduction;

    output::status("\nExpected PCR values:");
    output::status(format!("  PCR0: {}", expected_pcrs.pcr0));
    output::status(format!("  PCR1: {}", expected_pcrs.pcr1));
    output::status(format!("  PCR2: {}", expected_pcrs.pcr2));

    let is_debug = remote_pcrs.pcr0.chars().all(|c| c == '0')
        || remote_pcrs.pcr1.chars().all(|c| c == '0')
        || remote_pcrs.pcr2.chars().all(|c| c == '0');

    if is_debug {
        output::warning("\n⚠ WARNING: The remote enclave is running in DEBUG MODE");
        output::warning("In debug mode, AWS Nitro Enclaves zero out PCR values.");
        output::warning("This means attestation cannot be verified.");
        output::warning("\nDebug mode should ONLY be used for development/testing.");
        output::warning("For production, the enclave must run in production mode.");
        return Err(VerifyError::DebugMode {
            location: std::panic::Location::caller(),
        });
    }

    output::status("\nVerifying attestation with bootproof-sdk...");
    let expected_nitro_pcrs: NitroPcrs = [
        (
            0u8,
            hex::decode(&expected_pcrs.pcr0).with_context(Ctx::bad_pcr_hex())?,
        ),
        (
            1u8,
            hex::decode(&expected_pcrs.pcr1).with_context(Ctx::bad_pcr_hex())?,
        ),
        (
            2u8,
            hex::decode(&expected_pcrs.pcr2).with_context(Ctx::bad_pcr_hex())?,
        ),
    ]
    .into_iter()
    .collect();
    if hosted {
        // Reproduction can be slow: issue a new challenge only after it finishes.
        use rand::RngCore;
        rand::thread_rng().fill_bytes(&mut nonce);
        let response = attestation_client
            .post(attestation_url.clone())
            .timeout(Duration::from_secs(60))
            .json(&serde_json::json!({"nonce": general_purpose::STANDARD.encode(&nonce)}))
            .send()
            .await
            .with_context(Ctx::fetch_attestation())?;
        if !response.status().is_success() {
            return Err(VerifyError::FetchAttestationStatus {
                status: response.status(),
                location: std::panic::Location::caller(),
            });
        }
        attestation_leaf = peer_certificate_der(&response);
        let fresh = bounded_attestation_response_json(response)
            .await
            .with_context(Ctx::bounded_attestation_response())?;
        let encoded = fresh
            .get("attestation_document")
            .or_else(|| fresh.get("document"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| VerifyError::MissingAttestationDocument {
                fields: "fresh service response".to_owned(),
                location: std::panic::Location::caller(),
            })?;
        attestation_bytes = general_purpose::STANDARD
            .decode(encoded)
            .with_context(Ctx::decode_attestation())?;
        let payload =
            attestation::parse(&attestation_bytes).with_context(Ctx::parse_attestation())?;
        remote_pcrs = attestation::extract_pcrs(&payload).with_context(Ctx::extract_pcrs())?;
    }
    let nitro =
        Nitro::new(attestation_bytes, expected_nitro_pcrs).with_context(Ctx::build_nitro())?;
    let duration_since_epoch = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .with_context(Ctx::system_time())?;
    match nitro.verify(duration_since_epoch, &nonce) {
        Ok(payload) => {
            output::success("\n✓ Base Nitro attestation and expected PCR0/1/2 verified");
            let verified_pcrs =
                attestation::extract_pcrs(&payload).with_context(Ctx::extract_pcrs())?;

            let tls = if pcr_only {
                TlsVerification::PcrOnly
            } else if let Some(ref expected) = expected_tls {
                verify_tls_binding(
                    expected,
                    &payload,
                    &attestation_url,
                    attestation_leaf.as_deref(),
                    tls_pending_policy(
                        manifest.as_ref().is_some_and(|m| m.tls_await_app_address),
                        candidate,
                    ),
                )
                .await
                .with_context(Ctx::verify_tls_binding())?
            } else {
                TlsVerification::NotApplicable
            };

            match &tls {
                TlsVerification::NotApplicable => {
                    output::status("TLS certificate binding: not applicable")
                }
                TlsVerification::PcrOnly => {
                    output::status("TLS certificate binding: not performed (--pcrs)")
                }
                TlsVerification::Pending => output::warning(
                    "PCRs verified; application TLS verification pending: this deployment's certificate exists only once it is live and issued. Verify it again after switching.",
                ),
                TlsVerification::SkippedNoDns => output::warning(
                    "TLS certificate binding: skipped because the configured domain has no DNS answer",
                ),
                TlsVerification::Verified(_) => {
                    output::success("✓ TLS certificate binding verified")
                }
            }

            check_hosted_tls(hosted, &tls)?;
            output::success("✓ Attestation verification PASSED");
            Ok(Some(VerifiedImage {
                pcrs: verified_pcrs,
                verified_at: chrono::Utc::now().to_rfc3339(),
                tls: match tls {
                    TlsVerification::Verified(tls) => Some(tls),
                    _ => None,
                },
                source: serde_json::to_value(&manifest).with_context(Ctx::inspection_json())?,
            }))
        }
        Err(e) => {
            output::error("\n✗ Attestation verification FAILED");
            output::error(format!("Error: {e}"));
            output::status("\nPCR comparison:");
            if expected_pcrs.pcr0 != remote_pcrs.pcr0 {
                output::error("  PCR0: MISMATCH");
                output::status(format!("    expected: {}", expected_pcrs.pcr0));
                output::status(format!("    remote:   {}", remote_pcrs.pcr0));
            } else {
                output::status("  PCR0: match");
            }
            if expected_pcrs.pcr1 != remote_pcrs.pcr1 {
                output::error("  PCR1: MISMATCH");
                output::status(format!("    expected: {}", expected_pcrs.pcr1));
                output::status(format!("    remote:   {}", remote_pcrs.pcr1));
            } else {
                output::status("  PCR1: match");
            }
            if expected_pcrs.pcr2 != remote_pcrs.pcr2 {
                output::error("  PCR2: MISMATCH");
                output::status(format!("    expected: {}", expected_pcrs.pcr2));
                output::status(format!("    remote:   {}", remote_pcrs.pcr2));
            } else {
                output::status("  PCR2: match");
            }
            Err(VerifyError::VerificationFailed {
                details: format!("Attestation verification failed - {}", e),
                location: std::panic::Location::caller(),
            })
        }
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
enum BuildLocalDockerImageError {
    #[error("failed to get current directory [{location}]")]
    CurrentDir {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to build the Docker image from the current directory [{location}]")]
    BuildImage {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

async fn build_local_docker_image(
    client: &ApiClient,
    no_cache: bool,
) -> Result<String, BuildLocalDockerImageError> {
    use BuildLocalDockerImageErrorCtx as Ctx;

    let work_dir = std::env::current_dir().with_context(Ctx::current_dir())?;
    build_docker_image_from_dir(client, &work_dir, no_cache, false)
        .await
        .with_context(Ctx::build_image())
}

// Only interpolate simple, credential-free URLs into copyable shell commands.
fn example_url(url: &reqwest::Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.host_str().is_some()
        && url
            .as_str()
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/".contains(&b))
}

fn checkout_guidance(
    endpoint: Option<&reqwest::Url>,
    manifest: Option<&enclave_builder::EnclaveManifest>,
) -> String {
    let mut message = String::from(
        "Application source code required for verification.\n\nCaution independently rebuilds the application to check that the running enclave matches its source code.\nNo Git repository was found in the current directory or its parents.\n\nRun this command from the application's Git repository, or add --from-tarball /path/to/source.tar.gz to use a local source archive.",
    );
    let Some(manifest) = manifest else {
        return message;
    };
    let repo = manifest.app_source.as_ref().and_then(|app| {
        let [raw] = app.urls.as_slice() else {
            return None;
        };
        let url = reqwest::Url::parse(raw).ok()?;
        (hosted_source::commit_valid(&app.commit)
            && url.scheme() == "https"
            && example_url(&url)
            && url.as_str() == raw
            && url.path().ends_with(".git"))
        .then_some(url)
    });
    if let (Some(endpoint), Some(repo)) = (endpoint.filter(|url| example_url(url)), repo) {
        message.push_str(&format!("\n\nThe unsigned manifest suggests an unverified repository. Only run this command if you independently trust the source:\n\n  caution verify --attestation-url {endpoint} --app-source-url {repo}"));
    } else {
        message.push_str(
            "\nYou can also add --app-source-url with the Git URL of a repository you trust.",
        );
    }
    message
}

#[derive(Debug, thiserror::Error, CtxError)]
enum StageGitSourceError {
    #[error(
        "--app-source-url requires a full application commit in the published manifest; use --from-tarball for an unpinned source [{location}]"
    )]
    MissingPin {
        #[location]
        location: Location,
    },

    #[error("invalid Git repository for --app-source-url [{location}]")]
    InvalidOverride {
        #[location]
        location: Location,
    },

    #[error("could not run git {operation} for the source override [{location}]")]
    RunGit {
        operation: &'static str,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error(
        "git {operation} failed for --app-source-url (commit {commit}). {diagnostic} [{location}]"
    )]
    OverrideFailed {
        diagnostic: &'static str,
        operation: &'static str,
        commit: String,
        #[location]
        location: Location,
    },
    #[error("failed to locate Git repository [{location}]")]
    LocateRepo {
        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("Git could not locate the application checkout: {stderr} [{location}]")]
    NotAGitRepo {
        stderr: String,

        #[location]
        location: Location,
    },

    #[error("failed to resolve local Git commit {commit_ish} [{location}]")]
    ResolveCommit {
        commit_ish: String,

        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error(
        "failed to resolve manifest app commit {commit_ish} in local repository. Fetch it locally or use --from-tarball. Git error: {stderr} [{location}]"
    )]
    ResolveManifestCommit {
        commit_ish: String,
        stderr: String,

        #[location]
        location: Location,
    },

    #[error("failed to resolve local Git commit {commit_ish}: {stderr} [{location}]")]
    ResolveLocalCommit {
        commit_ish: String,
        stderr: String,

        #[location]
        location: Location,
    },

    #[error("failed to archive local Git commit {commit} [{location}]")]
    ArchiveCommit {
        commit: String,

        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("git archive failed for {commit}: {stderr} [{location}]")]
    ArchiveFailed {
        commit: String,
        stderr: String,

        #[location]
        location: Location,
    },

    #[error("failed to create temp source dir [{location}]")]
    CreateTemp {
        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("failed to extract staged Git source [{location}]")]
    Extract {
        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
}

// Git and remote helpers can echo credentials, headers or arbitrary server text.
// Report only recognized causes, never raw stderr, even with --verbose.
fn override_diagnostic(stderr: &[u8]) -> &'static str {
    let error = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    let contains = |patterns: &[&str]| patterns.iter().any(|pattern| error.contains(pattern));
    if contains(&[
        "authentication failed",
        "permission denied (publickey",
        "could not read username",
        "could not read password",
        "returned error: 401",
        "returned error: 403",
    ]) {
        "Git authentication or authorization failed. Check your credentials and repository access."
    } else if contains(&[
        "certificate verification failed",
        "ssl certificate problem",
        "host key verification failed",
    ]) {
        "Git could not verify the server identity. Check the server certificate or SSH host key."
    } else if contains(&[
        "could not resolve",
        "failed to connect",
        "connection refused",
        "timed out",
        "network is unreachable",
    ]) {
        "Git could not reach the repository. Check the host name and network connection."
    } else if contains(&[
        "not our ref",
        "couldn't find remote ref",
        "unadvertised object",
    ]) {
        "The published commit is unavailable. Check that the mirror contains and serves this commit."
    } else if contains(&[
        "does not appear to be a git repository",
        "repository not found",
        "could not read from remote repository",
    ]) {
        "Git could not open the repository. Check the repository URL and your access permissions."
    } else if contains(&[
        "no space left on device",
        "permission denied",
        "read-only file system",
    ]) {
        "Check available disk space and filesystem permissions."
    } else {
        "Check your Git configuration and repository access."
    }
}

/// Fetch exactly the published commit, independent of the mirror's branch names.
/// Only the staged files and local cache identity depend on the override.
async fn stage_fetch_override(
    manifest: &enclave_builder::EnclaveManifest,
    url: &str,
    verbose: bool,
) -> Result<(enclave_builder::EnclaveManifest, StagedSource), StageGitSourceError> {
    use StageGitSourceErrorCtx as Ctx;
    let commit = manifest
        .app_source
        .as_ref()
        .map(|app| app.commit.as_str())
        .filter(|commit| hosted_source::commit_valid(commit))
        .ok_or_else(|| StageGitSourceError::MissingPin {
            location: std::panic::Location::caller(),
        })?;
    if url.is_empty() || url.starts_with('-') || url.chars().any(char::is_control) {
        return Err(StageGitSourceError::InvalidOverride {
            location: std::panic::Location::caller(),
        });
    }
    output::status(format_args!(
        "Fetching application commit {commit} from the supplied Git repository"
    ));
    let repo = tempfile::TempDir::new().with_context(Ctx::create_temp())?;
    // Keep relative local repository paths relative to the caller's directory.
    for (operation, args) in [
        ("init", &["--bare"][..]),
        ("fetch", &["--no-tags", "--depth=1", "--", url, commit][..]),
    ] {
        let mut git = git_command(&[]);
        git.env("LC_ALL", "C")
            .arg("--git-dir")
            .arg(repo.path())
            .arg(operation)
            .args(args);
        let result = tokio::process::Command::from(git)
            .kill_on_drop(true)
            .output()
            .await
            .with_context(Ctx::run_git(operation))?;
        if !result.status.success() {
            return Err(StageGitSourceError::OverrideFailed {
                diagnostic: override_diagnostic(&result.stderr),
                operation,
                commit: commit.to_owned(),
                location: std::panic::Location::caller(),
            });
        }
    }
    // Archive by object ID, not FETCH_HEAD or the mirror's default branch.
    let mut git = tokio::process::Command::new("git");
    git.arg("--git-dir").arg(repo.path());
    let mut source = archive_git_commit(git, commit.to_owned(), verbose).await?;
    let mut key = Sha256::new();
    key.update(url.as_bytes());
    key.update(commit.as_bytes());
    source.cache_key = format!("fetch-v1-{:x}", key.finalize());
    Ok((manifest.clone(), source))
}

async fn stage_git_source(
    client: &ApiClient,
    requested_commit: Option<&str>,
) -> Result<StagedSource, StageGitSourceError> {
    use StageGitSourceErrorCtx as Ctx;

    let root_output = tokio::process::Command::new("git")
        .env("LC_ALL", "C")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .await
        .with_context(Ctx::locate_repo())?;

    if !root_output.status.success() {
        let stderr = String::from_utf8_lossy(&root_output.stderr);
        return Err(StageGitSourceError::NotAGitRepo {
            stderr: stderr.trim().to_string(),
            location: std::panic::Location::caller(),
        });
    }

    let repo_root = PathBuf::from(String::from_utf8_lossy(&root_output.stdout).trim());
    let requested_commit = requested_commit
        .map(str::trim)
        .filter(|commit| !commit.is_empty());
    let commit_ish = requested_commit.unwrap_or("HEAD");
    let commit_rev = format!("{commit_ish}^{{commit}}");

    let commit_output = tokio::process::Command::new("git")
        .args(["rev-parse", "--verify", &commit_rev])
        .current_dir(&repo_root)
        .output()
        .await
        .with_context(Ctx::resolve_commit(commit_ish))?;

    if !commit_output.status.success() {
        let stderr = String::from_utf8_lossy(&commit_output.stderr);
        if requested_commit.is_some() {
            return Err(StageGitSourceError::ResolveManifestCommit {
                commit_ish: commit_ish.to_string(),
                stderr: stderr.trim().to_string(),
                location: std::panic::Location::caller(),
            });
        } else {
            return Err(StageGitSourceError::ResolveLocalCommit {
                commit_ish: commit_ish.to_string(),
                stderr: stderr.trim().to_string(),
                location: std::panic::Location::caller(),
            });
        }
    }

    let commit = String::from_utf8_lossy(&commit_output.stdout)
        .trim()
        .to_string();

    let mut git = tokio::process::Command::new("git");
    git.current_dir(repo_root);
    archive_git_commit(git, commit, client.verbose).await
}

async fn archive_git_commit(
    mut git: tokio::process::Command,
    commit: String,
    verbose: bool,
) -> Result<StagedSource, StageGitSourceError> {
    use StageGitSourceErrorCtx as Ctx;
    let archive_output = git
        .args(["archive", "--format=tar.gz", &commit])
        .output()
        .await
        .with_context(Ctx::archive_commit(commit.clone()))?;

    if !archive_output.status.success() {
        let stderr = String::from_utf8_lossy(&archive_output.stderr);
        return Err(StageGitSourceError::ArchiveFailed {
            commit: commit.clone(),
            stderr: stderr.trim().to_string(),
            location: std::panic::Location::caller(),
        });
    }

    let temp_dir = tempfile::TempDir::new().with_context(Ctx::create_temp())?;
    extract_tarball_bytes_to_dir(&archive_output.stdout, temp_dir.path())
        .with_context(Ctx::extract())?;

    output::verbose(
        verbose,
        format!(
            "Staged Git commit {commit} into {}",
            temp_dir.path().display()
        ),
    );

    Ok(StagedSource {
        path: temp_dir.path().to_path_buf(),
        cache_key: commit.clone(),
        app_commit: Some(commit),
        _temp_dir: temp_dir,
    })
}

#[derive(Debug, thiserror::Error, CtxError)]
enum StageTarballSourceError {
    #[error("failed to read tarball: {path} [{location}]")]
    Read {
        path: String,

        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("failed to create temp source dir [{location}]")]
    CreateTemp {
        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    #[error("failed to extract source tarball [{location}]")]
    Extract {
        #[location]
        location: Location,

        #[source]
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
}

fn stage_tarball_source(
    client: &ApiClient,
    tarball_path: &Path,
) -> Result<StagedSource, StageTarballSourceError> {
    use StageTarballSourceErrorCtx as Ctx;

    let archive_bytes =
        fs::read(tarball_path).with_context(Ctx::read(tarball_path.display().to_string()))?;
    let archive_hash = hex::encode(Sha256::digest(&archive_bytes));
    let temp_dir = tempfile::TempDir::new().with_context(Ctx::create_temp())?;

    extract_tarball_bytes_to_dir(&archive_bytes, temp_dir.path()).with_context(Ctx::extract())?;

    output::verbose(
        client.verbose,
        format!(
            "Staged source tarball {} into {}",
            tarball_path.display(),
            temp_dir.path().display()
        ),
    );

    Ok(StagedSource {
        path: temp_dir.path().to_path_buf(),
        cache_key: format!("tarball-{}", &archive_hash[..16]),
        app_commit: None,
        _temp_dir: temp_dir,
    })
}

#[derive(Debug, thiserror::Error, CtxError)]
enum ExtractTarballBytesToDirError {
    #[error("Failed to extract archive [{location}]")]
    Extract {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

fn extract_tarball_bytes_to_dir(
    archive_bytes: &[u8],
    extract_dir: &Path,
) -> Result<(), ExtractTarballBytesToDirError> {
    use ExtractTarballBytesToDirErrorCtx as Ctx;

    if archive_bytes.starts_with(&[0x1f, 0x8b]) {
        let decoder = flate2::read::GzDecoder::new(archive_bytes);
        extract_tar_archive_to_dir(tar::Archive::new(decoder), extract_dir)
            .with_context(Ctx::extract())
    } else {
        extract_tar_archive_to_dir(tar::Archive::new(archive_bytes), extract_dir)
            .with_context(Ctx::extract())
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
enum ExtractTarArchiveToDirError {
    #[error("Failed to read archive entries [{location}]")]
    ReadEntries {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to read archive entry [{location}]")]
    ReadEntry {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to extract entry [{location}]")]
    ExtractEntry {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

fn extract_tar_archive_to_dir<R: std::io::Read>(
    mut archive: tar::Archive<R>,
    extract_dir: &Path,
) -> Result<(), ExtractTarArchiveToDirError> {
    use ExtractTarArchiveToDirErrorCtx as Ctx;

    for entry in archive.entries().with_context(Ctx::read_entries())? {
        let mut entry = entry.with_context(Ctx::read_entry())?;
        entry
            .unpack_in(extract_dir)
            .with_context(Ctx::extract_entry())?;
    }

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
enum BuildDockerImageFromDirError {
    #[error("could not read image build configuration [{location}]")]
    ReadConfig {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to inspect docker image [{location}]")]
    InspectImage {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to read Procfile [{location}]")]
    ReadProcfile {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to build user image [{location}]")]
    BuildUserImage {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

#[tracing::instrument(skip_all, err)]
fn read_image_build_config(
    work_dir: &Path,
    no_cache: bool,
    historical: bool,
) -> Result<BuildConfig, BuildDockerImageFromDirError> {
    use BuildDockerImageFromDirErrorCtx as Ctx;
    let containerfile = read_build_config_from_dir(work_dir, historical)
        .with_context(Ctx::read_config())?
        .and_then(|config| config.enclave)
        .and_then(|e| e.into_iter().next().map(|(_, v)| v))
        .and_then(|e| e.build)
        .and_then(|b| b.containerfile);

    let procfile_path = work_dir.join("Procfile");
    let config = if procfile_path.exists() {
        let content = std::fs::read_to_string(&procfile_path).with_context(Ctx::read_procfile())?;
        let mut build_command = None;
        let mut oci_tarball = None;

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((key, value)) = line.split_once(':') {
                let key = key.trim().to_lowercase();
                let value = value.trim().to_string();
                match key.as_str() {
                    "build" => build_command = Some(value),
                    "oci_tarball" => oci_tarball = Some(value),
                    _ => {}
                }
            }
        }

        BuildConfig {
            build_command,
            containerfile,
            oci_tarball,
            no_cache,
        }
    } else {
        BuildConfig {
            build_command: None,
            containerfile,
            oci_tarball: None,
            no_cache,
        }
    };

    Ok(config)
}

async fn build_docker_image_from_dir(
    client: &ApiClient,
    work_dir: &std::path::Path,
    no_cache: bool,
    historical: bool,
) -> Result<String, BuildDockerImageFromDirError> {
    use BuildDockerImageFromDirErrorCtx as Ctx;
    use tokio::process::Command;

    let commit_sha = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(work_dir)
        .output()
        .await
        .ok()
        .and_then(|o| parse_git_rev_parse_output(o.status.success(), &o.stdout))
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    let tag = format!(
        "caution-local-build:{}",
        &commit_sha[..12.min(commit_sha.len())]
    );

    if !no_cache {
        let inspect = Command::new("docker")
            .args(["inspect", "--type=image", &tag])
            .output()
            .await
            .with_context(Ctx::inspect_image())?;

        if inspect.status.success() {
            output::verbose(
                client.verbose,
                format!("Using cached Docker image: {}", tag),
            );
            return Ok(tag);
        }
    } else {
        output::verbose(
            client.verbose,
            "--no-cache specified, rebuilding Docker image...",
        );
    }

    output::verbose(
        client.verbose,
        format!("Building Docker image with tag: {}", tag),
    );

    let config = read_image_build_config(work_dir, no_cache, historical)?;

    output::verbose(client.verbose, format!("work_dir = {:?}", work_dir));
    output::verbose(client.verbose, format!("BuildConfig = {:?}", config));

    build_user_image(work_dir, &tag, &config)
        .await
        .with_context(Ctx::build_user_image())?;

    output::verbose(
        client.verbose,
        format!("Docker image built successfully: {}", tag),
    );
    Ok(tag)
}

#[derive(Debug, thiserror::Error, CtxError)]
enum DownloadAndExtractAppSourceError {
    #[error("failed to determine home directory [{location}]")]
    NoHomeDir {
        #[location]
        location: Location,
    },

    #[error("failed to create downloads cache directory [{location}]")]
    CreateCacheDir {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to clean up partial extraction [{location}]")]
    Cleanup {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to create HTTP client [{location}]")]
    BuildClient {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to download app source [{location}]")]
    Download {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to download app source: HTTP {status} [{location}]")]
    DownloadStatus {
        status: reqwest::StatusCode,

        #[location]
        location: Location,
    },

    #[error("failed to read archive bytes [{location}]")]
    ReadBytes {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to extract downloaded app source [{location}]")]
    Extract {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

async fn download_and_extract_app_source(
    client: &ApiClient,
    url: &str,
) -> Result<PathBuf, DownloadAndExtractAppSourceError> {
    use DownloadAndExtractAppSourceErrorCtx as Ctx;

    let cache_dir = if let Some(ref workdir) = client.workdir {
        workdir.join("downloads")
    } else {
        dirs::home_dir()
            .ok_or(DownloadAndExtractAppSourceError::NoHomeDir {
                location: std::panic::Location::caller(),
            })?
            .join(".cache/caution/downloads")
    };
    std::fs::create_dir_all(&cache_dir).with_context(Ctx::create_cache_dir())?;

    let url_hash = sha2::Sha256::digest(url.as_bytes());
    let extract_dir = cache_dir.join(hex::encode(&url_hash[..8]));

    // Check if already cached
    if extract_dir.exists()
        && extract_dir
            .read_dir()
            .map(|mut d| d.next().is_some())
            .unwrap_or(false)
    {
        output::verbose(
            client.verbose,
            format!("Using cached app source: {}", extract_dir.display()),
        );
        return Ok(extract_dir);
    }

    output::verbose(client.verbose, format!("Downloading app source: {}", url));

    // Clean up any partial extraction
    if extract_dir.exists() {
        std::fs::remove_dir_all(&extract_dir).with_context(Ctx::cleanup())?;
    }

    let http = reqwest::Client::builder()
        .redirect(enclave_builder::source_transport::redirect_policy())
        .connect_timeout(std::time::Duration::from_secs(30))
        .timeout(std::time::Duration::from_secs(300)) // 5 minutes for full download
        .build()
        .with_context(Ctx::build_client())?;

    let response = http.get(url).send().await.with_context(Ctx::download())?;

    if !response.status().is_success() {
        return Err(DownloadAndExtractAppSourceError::DownloadStatus {
            status: response.status(),
            location: std::panic::Location::caller(),
        });
    }

    let archive_bytes = response.bytes().await.with_context(Ctx::read_bytes())?;

    output::verbose(
        client.verbose,
        format!("Downloaded {} bytes, extracting...", archive_bytes.len()),
    );

    extract_tarball_bytes_to_dir(&archive_bytes, &extract_dir).with_context(Ctx::extract())?;

    output::verbose(
        client.verbose,
        format!("App source extracted to: {}", extract_dir.display()),
    );

    Ok(extract_dir)
}

#[derive(Debug, thiserror::Error, CtxError)]
enum DownloadAndExtractAppSourceWithFallbacksError {
    #[error("no source URLs provided [{location}]")]
    NoUrls {
        #[location]
        location: Location,
    },

    #[error("all source URLs failed [{location}]")]
    AllFailed {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

async fn download_and_extract_app_source_with_fallbacks(
    client: &ApiClient,
    urls: &[String],
) -> Result<PathBuf, DownloadAndExtractAppSourceWithFallbacksError> {
    if urls.is_empty() {
        return Err(DownloadAndExtractAppSourceWithFallbacksError::NoUrls {
            location: std::panic::Location::caller(),
        });
    }

    let mut last_error: Option<DownloadAndExtractAppSourceError> = None;

    for (i, url) in urls.iter().enumerate() {
        if i > 0 {
            output::verbose(
                client.verbose,
                format!("Trying fallback URL ({}/{}): {}", i + 1, urls.len(), url),
            );
        }

        match download_and_extract_app_source(client, url).await {
            Ok(path) => return Ok(path),
            Err(e) => {
                output::verbose(
                    client.verbose,
                    format!("Failed to download from {}: {}", url, e),
                );
                last_error = Some(e);
            }
        }
    }

    // `urls` is non-empty here (we return `NoUrls` above for empty input), so at
    // least one download was attempted and `last_error` is populated.
    let source = last_error.expect("a non-empty URL list always yields a failed attempt");
    Err(DownloadAndExtractAppSourceWithFallbacksError::AllFailed {
        location: std::panic::Location::caller(),
        source: source.into(),
    })
}

/// Build a non-interactive, stall-bounded `git` command that cannot prompt
/// for credentials or block on a TTY. During verification the source URL
/// comes from the remote response manifest and may point at a repo the
/// host refuses to serve anonymously — e.g. a non-existent Codeberg/Forgejo
/// repo, which returns `401` (rather than `404`, to avoid leaking
/// existence). Without these guards, `git` falls back to prompting
/// `Username for ...` on the inherited `/dev/tty` and blocks forever,
/// leaving the "Reproducing enclave image" spinner spinning. Verification
/// sources are public and reproducible, so a credential prompt is always a
/// failure, never an interaction.
pub(crate) fn git_command(args: &[&str]) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.args([
        // Abort a transfer that drips below 1000 B/s for 300s, so a server
        // that accepts the connection but never makes progress can't hang
        // the build. (git has no working connect-timeout config knob; the
        // connect phase falls back to libcurl's default. A hard wall-clock
        // bound would need a process-level deadline.) These precede the
        // subcommand so git applies them; harmless for local ops.
        "-c",
        "http.lowSpeedLimit=1000",
        "-c",
        "http.lowSpeedTime=300",
    ])
    .args(args)
    // Never prompt on /dev/tty for a username/password.
    .env("GIT_TERMINAL_PROMPT", "0")
    // Belt-and-suspenders: if a credential helper/askpass is somehow
    // configured, make it non-interactive. `true` exits 0 with empty
    // output, so git gets empty credentials and fails fast.
    .env("GIT_ASKPASS", "true")
    // Detach stdin so git can't wait on the parent's TTY either.
    .stdin(std::process::Stdio::null())
    // Prevent SSH from prompting for host-key confirmation or credentials
    // via /dev/tty, which hangs non-interactive callers. BatchMode=yes
    // makes SSH fail immediately instead. accept-new accepts unknown hosts
    // on first contact (no TOFU hang in fresh CI) while still rejecting
    // changed keys (MITM protection). Preserve any caller-set
    // GIT_SSH_COMMAND (e.g. a custom -i key) by appending rather than
    // replacing.
    .env(
        "GIT_SSH_COMMAND",
        format!(
            "{} -o BatchMode=yes -o StrictHostKeyChecking=accept-new",
            std::env::var("GIT_SSH_COMMAND").unwrap_or_else(|_| "ssh".to_string())
        ),
    );
    cmd
}

/// Fail-fast reachability check for an enclave/framework source archive.
/// Try configured mirrors in order, then stop before the expensive build.
#[derive(Debug, thiserror::Error, CtxError)]
enum PreflightArchiveUrlError {
    #[error("archive preflight failed [{location}]")]
    Preflight {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

async fn preflight_archive_url(
    client: &ApiClient,
    label: &str,
    url: &str,
) -> Result<(), PreflightArchiveUrlError> {
    use PreflightArchiveUrlErrorCtx as Ctx;

    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Ok(());
    }

    let candidates = enclave_builder::archive_url_candidates(url);
    preflight_archive_urls(client, label, &candidates)
        .await
        .with_context(Ctx::preflight())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum PreflightArchiveUrlsError {
    #[error("no archive URLs provided for {label} [{location}]")]
    NoUrls {
        label: String,

        #[location]
        location: Location,
    },

    #[error("failed to create archive preflight client [{location}]")]
    BuildClient {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "{label} archive is not available on the remote (HTTP {code}):\n  \
             {url}\n\n\
             The deployed enclave references a {lower} commit that the remote \
             no longer serves — it may have been garbage-collected, or the \
             manifest is stale. This build cannot be reproduced from the \
             remote manifest. [{location}]"
    )]
    MissingSingle {
        label: String,
        lower: String,
        code: u16,
        url: String,

        #[location]
        location: Location,
    },

    #[error(
        "{label} preflight failed (HTTP {code}):\n  {url}\n\n\
             Refusing to start the reproduction build. [{location}]"
    )]
    FailedSingle {
        label: String,
        code: u16,
        url: String,

        #[location]
        location: Location,
    },

    #[error(
        "{label} preflight failed after {attempts} attempts:\n  {url}\n  \
             {error}\n\nRefusing to start the reproduction build. [{location}]"
    )]
    FailedAfterAttempts {
        label: String,
        attempts: usize,
        url: String,
        error: String,

        #[location]
        location: Location,
    },

    #[error(
        "all {label} archive preflights failed:\n  {failures}\n\n\
             Refusing to start the reproduction build. [{location}]"
    )]
    AllFailed {
        label: String,
        failures: String,

        #[location]
        location: Location,
    },
}

pub(crate) async fn preflight_archive_urls(
    client: &ApiClient,
    label: &str,
    urls: &[String],
) -> Result<(), PreflightArchiveUrlsError> {
    use PreflightArchiveUrlsErrorCtx as Ctx;

    if urls.is_empty() {
        return Err(PreflightArchiveUrlsError::NoUrls {
            label: label.to_string(),
            location: std::panic::Location::caller(),
        });
    }
    let verbose = client.verbose;

    output::status(format_args!(
        "\nChecking {} is reachable on remote...",
        label.to_lowercase()
    ));
    // Forges may redirect to HTTPS mirrors/CDNs, but must never downgrade a
    // reviewed HTTPS source to an unauthenticated HTTP transport.
    let http_client = reqwest::Client::builder()
        .redirect(enclave_builder::source_transport::redirect_policy())
        .build()
        .with_context(Ctx::build_client())?;
    let attempts = ARCHIVE_PREFLIGHT_ATTEMPTS;
    let mut failures = Vec::new();

    for url in urls {
        for attempt in 1..=attempts {
            match http_client
                .head(url)
                .timeout(ARCHIVE_PREFLIGHT_TIMEOUT)
                .send()
                .await
            {
                Ok(response) => {
                    match classify_archive_preflight(response.status(), attempt, attempts) {
                        ArchivePreflightStatus::Passed => {
                            output::verbose(
                                verbose,
                                format_args!(
                                    "{} reachable via {} (HTTP {})",
                                    label,
                                    url,
                                    response.status().as_u16()
                                ),
                            );
                            output::status(format_args!("  {} preflight passed ✓", label));
                            return Ok(());
                        }
                        ArchivePreflightStatus::Missing if urls.len() == 1 => {
                            return Err(PreflightArchiveUrlsError::MissingSingle {
                                label: label.to_string(),
                                lower: label.to_lowercase(),
                                code: response.status().as_u16(),
                                url: url.to_string(),
                                location: std::panic::Location::caller(),
                            });
                        }
                        ArchivePreflightStatus::Retry => {
                            output::warning(format_args!(
                                "  {} preflight returned HTTP {}; retrying once",
                                label,
                                response.status().as_u16()
                            ));
                        }
                        ArchivePreflightStatus::Failed if urls.len() == 1 => {
                            return Err(PreflightArchiveUrlsError::FailedSingle {
                                label: label.to_string(),
                                code: response.status().as_u16(),
                                url: url.to_string(),
                                location: std::panic::Location::caller(),
                            });
                        }
                        ArchivePreflightStatus::Missing | ArchivePreflightStatus::Failed => {
                            let code = response.status().as_u16().to_string();
                            failures.push([url.as_str(), ": HTTP ", code.as_str()].concat());
                            break;
                        }
                    }
                }
                Err(error) if attempt < attempts => {
                    output::warning(format_args!(
                        "  {} preflight failed: {}; retrying once",
                        label, error
                    ));
                }
                Err(error) if urls.len() == 1 => {
                    return Err(PreflightArchiveUrlsError::FailedAfterAttempts {
                        label: label.to_string(),
                        attempts,
                        url: url.to_string(),
                        error: error.to_string(),
                        location: std::panic::Location::caller(),
                    });
                }
                Err(error) => {
                    let details = error.to_string();
                    failures.push([url.as_str(), ": ", details.as_str()].concat());
                    break;
                }
            }
        }
    }

    let failures = failures.join("\n  ");
    let lower_label = label.to_lowercase();
    Err(PreflightArchiveUrlsError::AllFailed {
        label: lower_label,
        failures,
        location: std::panic::Location::caller(),
    })
}

/// Cheap network preflight: confirm the app source branch is present on the
/// remote before kicking off an expensive reproduce build.
///
/// `git ls-remote` lists refs without transferring any objects, so a branch
/// that was never pushed (or was renamed/deleted) fails here in seconds
/// instead of after minutes of archive downloads and clone/fetch fallbacks.
///
/// Scope and limits (intentionally conservative — never blocks a valid build):
/// - We run `ls-remote` with credentials disabled, so a **private** repo
///   auth-fails and is treated as inconclusive: the fast-fail only fires for
///   public (or SSH-agent-reachable) remotes.
/// - A missing/unreachable repo (`ls-remote` non-zero) is also inconclusive,
///   not a hard fail — only an *existing, reachable* remote that lacks the
///   branch fast-fails.
/// - A commit force-pushed off an existing branch is **not** caught here
///   (we only check branch presence, not commit reachability); the real fetch
///   surfaces that.
#[derive(Debug, thiserror::Error)]
enum PreflightAppSourceRefError {
    #[error(
        "App source branch '{branch}' is not present on the remote:\n  \
             {url}\n\n\
             The deployed enclave was built from commit {commit} on branch \
             '{branch}', but that branch is not on the remote — it was never \
             pushed, or was renamed/deleted. This build cannot be reproduced \
             from the remote manifest.\n\n\
             Fixes:\n  \
             - Push the branch:        git push <remote> {branch}\n  \
             - Verify a local checkout: caution verify\n  \
             - Verify a source tarball: caution verify --from-tarball <path> \
             [{location}]"
    )]
    MissingBranch {
        branch: String,
        url: String,
        commit: String,

        location: Location,
    },
}

/// Resolve the manifest's enclave source to the builder's `(source, version)`.
/// The builder treats any source that is not an archive download or a remote
/// Git URL as a local directory and copies it into the build, so a manifest
/// from the remote side may only name a remote source.
fn manifest_enclave_source(
    source: &enclave_builder::EnclaveSource,
) -> Result<(String, String), BuildAndGetPcrsError> {
    let (source, version) = match source {
        enclave_builder::EnclaveSource::GitArchive { urls, commit } => {
            let Some(url) = urls.first().cloned() else {
                return Err(BuildAndGetPcrsError::MissingEnclaveSourceUrl {
                    location: std::panic::Location::caller(),
                });
            };
            let pinned = if let Some(commit) = commit {
                enclave_builder::pin_archive_url_to_commit(&url, commit)
            } else {
                url
            };
            (pinned, "unused".to_string())
        }
        enclave_builder::EnclaveSource::GitRepository { url, branch, .. } => {
            (url.clone(), branch.clone())
        }
        enclave_builder::EnclaveSource::Local { path } => (path.clone(), "local".to_string()),
    };
    let remote = ["https://", "http://", "git@"]
        .iter()
        .any(|prefix| source.starts_with(prefix));
    if !remote {
        return Err(BuildAndGetPcrsError::LocalEnclaveSource {
            path: source,
            location: std::panic::Location::caller(),
        });
    }
    Ok((source, version))
}

/// The app source ref comes from the unsigned attestation manifest and reaches
/// `git ls-remote`, `clone` and `fetch` as positional arguments. Accept only a
/// full commit hash (or `HEAD`, used when the manifest names no app source) and
/// URLs/branches that cannot be parsed as Git options. Only `--app-source-url`
/// reaches this, with the user's own URL, so local and `file://` URLs stay
/// allowed here, unlike enclave sources.
fn validate_app_source_ref(
    urls: &[String],
    commit: &str,
    branch: Option<&str>,
) -> Result<(), BuildAndGetPcrsError> {
    let unsafe_ref = |field: &'static str, value: &str| BuildAndGetPcrsError::UnsafeAppSourceRef {
        field,
        value: value.to_string(),
        location: std::panic::Location::caller(),
    };
    if commit != "HEAD" && !hosted_source::commit_valid(commit) {
        return Err(unsafe_ref("commit", commit));
    }
    for url in urls {
        if url.starts_with('-') || url.chars().any(char::is_control) {
            return Err(unsafe_ref("URL", url));
        }
    }
    if let Some(branch) = branch
        && (branch.starts_with('-') || branch.chars().any(char::is_control))
    {
        return Err(unsafe_ref("branch", branch));
    }
    Ok(())
}

fn preflight_app_source_ref(
    client: &ApiClient,
    git_url: &str,
    commit: &str,
    branch: Option<&str>,
) -> Result<(), PreflightAppSourceRefError> {
    // Archive tarball URLs aren't ls-remote-able and 404 quickly on their own.
    if git_url.contains("/archive/") && (git_url.ends_with(".tar.gz") || git_url.ends_with(".tar"))
    {
        return Ok(());
    }

    output::status("\nChecking app source is reachable on remote...");
    let output = match git_command(&["ls-remote", git_url]).output() {
        Ok(output) => output,
        Err(e) => {
            output::verbose(
                client.verbose,
                format!(
                    "App source preflight skipped (ls-remote could not run): {}",
                    e
                ),
            );
            return Ok(());
        }
    };

    if !output.status.success() {
        // Likely auth/network rather than a missing ref; don't hard-block.
        let stderr = String::from_utf8_lossy(&output.stderr);
        output::verbose(
            client.verbose,
            format!(
                "App source preflight inconclusive (ls-remote failed): {}",
                stderr.trim()
            ),
        );
        return Ok(());
    }

    let listing = String::from_utf8_lossy(&output.stdout);
    match classify_app_source_refs(&listing, commit, branch) {
        Ok(true) => {
            output::status("  App source reachable ✓");
        }
        Ok(false) => {
            // No branch hint and the commit is not a current ref tip. It may
            // still live in history; only warn and let the fetch resolve it.
            output::verbose(
                client.verbose,
                format!(
                    "App source commit {} is not a current ref tip; relying on fetch to resolve",
                    commit
                ),
            );
        }
        Err(missing_branch) => {
            return Err(PreflightAppSourceRefError::MissingBranch {
                branch: missing_branch,
                url: git_url.to_string(),
                commit: commit.to_string(),
                location: std::panic::Location::caller(),
            });
        }
    }

    Ok(())
}

/// Decide whether a `git ls-remote` listing confirms the app source is
/// reachable. Pure logic split out from [`Self::preflight_app_source_ref`]
/// so it can be unit-tested without the network.
///
/// - `Ok(true)`  — reachable confirmed (branch present, or commit is a ref tip)
/// - `Ok(false)` — inconclusive (no branch hint and commit isn't a tip; proceed)
/// - `Err(branch)` — the named branch is definitively absent from the remote
pub(crate) fn classify_app_source_refs(
    listing: &str,
    commit: &str,
    branch: Option<&str>,
) -> std::result::Result<bool, String> {
    // Require a meaningful abbreviation before prefix-matching a commit against
    // a ref tip. Without this, a blank ls-remote field (empty `sha`) or a
    // 1-char `commit` would falsely match an unrelated ref. Git's default
    // minimum abbreviation is 7; deployed manifests carry full 40-char SHAs.
    const MIN_SHA_PREFIX: usize = 7;
    let commit_matchable = commit.len() >= MIN_SHA_PREFIX;

    let branch_ref = branch.map(|b| format!("refs/heads/{}", b));
    let mut branch_present = false;
    let mut commit_is_ref_tip = false;
    for line in listing.lines() {
        let mut parts = line.split('\t');
        let sha = parts.next().unwrap_or("");
        let r = parts.next().unwrap_or("");
        if commit_matchable
            && sha.len() >= MIN_SHA_PREFIX
            && (sha.starts_with(commit) || commit.starts_with(sha))
        {
            commit_is_ref_tip = true;
        }
        if let Some(ref br) = branch_ref
            && r == br
        {
            branch_present = true;
        }
    }

    match branch {
        Some(branch_name) if !branch_present => Err(branch_name.to_string()),
        Some(_) => Ok(true),
        None if commit_is_ref_tip => Ok(true),
        None => Ok(false),
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
enum DownloadAndExtractAppSourceWithGitFallbackError {
    #[error("failed to create temp directory [{location}]")]
    CreateTempDir {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to clone repository [{location}]")]
    CloneRepo {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to checkout commit [{location}]")]
    CheckoutCommit {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to checkout commit after unshallow [{location}]")]
    CheckoutAfterUnshallow {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to reset git checkout [{location}]")]
    ResetCheckout {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to create git checkout directory [{location}]")]
    CreateCloneDir {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to run git init [{location}]")]
    GitInit {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("git init failed: {stderr} [{location}]")]
    GitInitFailed {
        stderr: String,

        #[location]
        location: Location,
    },

    #[error("failed to fetch branch [{location}]")]
    FetchBranch {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("failed to fetch commit [{location}]")]
    FetchCommit {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("git fetch failed: {details} [{location}]")]
    FetchFailed {
        details: String,

        #[location]
        location: Location,
    },

    #[error("git checkout failed: {stderr} [{location}]")]
    CheckoutFailed {
        stderr: String,

        #[location]
        location: Location,
    },

    #[error("no source URLs available and no git fallback configured [{location}]")]
    NoSource {
        #[location]
        location: Location,
    },
}

async fn download_and_extract_app_source_with_git_fallback(
    client: &ApiClient,
    archive_urls: &[String],
    git_fallback: Option<(&str, &str, Option<&str>)>,
) -> Result<PathBuf, DownloadAndExtractAppSourceWithGitFallbackError> {
    use DownloadAndExtractAppSourceWithGitFallbackErrorCtx as Ctx;

    if !archive_urls.is_empty() {
        match download_and_extract_app_source_with_fallbacks(client, archive_urls).await {
            Ok(path) => return Ok(path),
            Err(e) => {
                output::verbose(client.verbose, format!("Archive download failed: {}", e));
            }
        }
    }

    if let Some((git_url, commit, branch)) = git_fallback {
        output::verbose(
            client.verbose,
            "Archive download failed. Trying git clone...",
        );

        let temp_dir = tempfile::TempDir::new().with_context(Ctx::create_temp_dir())?;
        let clone_path = temp_dir.path().join("repo");

        // If we have a branch, clone by branch first (works with Forgejo/Codeberg)
        // then checkout the specific commit
        if let Some(branch_name) = branch {
            output::verbose(
                client.verbose,
                format!(
                    "Cloning branch '{}' then checking out commit '{}'",
                    branch_name, commit
                ),
            );

            let clone_output = git_command(&[
                "clone",
                "--depth",
                "100",
                "--single-branch",
                "--branch",
                branch_name,
                git_url,
                clone_path.to_str().unwrap(),
            ])
            .output()
            .with_context(Ctx::clone_repo())?;

            if !clone_output.status.success() {
                let stderr = String::from_utf8_lossy(&clone_output.stderr);
                output::verbose(client.verbose, format!("Branch clone failed: {}", stderr));
                // Fall through to try commit-based fetch
            } else {
                // Checkout the specific commit
                let checkout_output = git_command(&["checkout", commit])
                    .current_dir(&clone_path)
                    .output()
                    .with_context(Ctx::checkout_commit())?;

                if checkout_output.status.success() {
                    let extract_dir = temp_dir.keep().join("repo");
                    output::verbose(
                        client.verbose,
                        format!("Git clone successful: {}", extract_dir.display()),
                    );
                    return Ok(extract_dir);
                } else {
                    let stderr = String::from_utf8_lossy(&checkout_output.stderr);
                    output::verbose(
                        client.verbose,
                        format!("Commit checkout failed: {}, will try deeper clone", stderr),
                    );

                    // Try fetching more history to find the commit
                    let _ = git_command(&["fetch", "--unshallow"])
                        .current_dir(&clone_path)
                        .output();

                    let checkout_retry = git_command(&["checkout", commit])
                        .current_dir(&clone_path)
                        .output()
                        .with_context(Ctx::checkout_after_unshallow())?;

                    if checkout_retry.status.success() {
                        let extract_dir = temp_dir.keep().join("repo");
                        output::verbose(
                            client.verbose,
                            format!(
                                "Git clone successful after unshallow: {}",
                                extract_dir.display()
                            ),
                        );
                        return Ok(extract_dir);
                    }
                }
            }
        }

        // Fallback: fetch the full advertised branch ref into a fresh repo.
        // Some forges reject raw SHA fetches unless the object is reachable
        // from a requested ref, and reusing a failed shallow clone can leave
        // the object database incomplete.
        let mut branch_fetch_error = None;
        if let Some(branch_name) = branch {
            if clone_path.exists() {
                std::fs::remove_dir_all(&clone_path).with_context(Ctx::reset_checkout())?;
            }

            std::fs::create_dir_all(&clone_path).with_context(Ctx::create_clone_dir())?;

            let init_output = git_command(&["init"])
                .current_dir(&clone_path)
                .output()
                .with_context(Ctx::git_init())?;

            if !init_output.status.success() {
                let stderr = String::from_utf8_lossy(&init_output.stderr);
                return Err(
                    DownloadAndExtractAppSourceWithGitFallbackError::GitInitFailed {
                        stderr: stderr.to_string(),
                        location: std::panic::Location::caller(),
                    },
                );
            }

            let branch_ref = format!("refs/heads/{}", branch_name);
            let fetch_branch_output = git_command(&["fetch", git_url, &branch_ref])
                .current_dir(&clone_path)
                .output()
                .with_context(Ctx::fetch_branch())?;

            if fetch_branch_output.status.success() {
                let checkout_output = git_command(&["checkout", commit])
                    .current_dir(&clone_path)
                    .output()
                    .with_context(Ctx::checkout_commit())?;

                if checkout_output.status.success() {
                    let extract_dir = temp_dir.keep().join("repo");
                    output::verbose(
                        client.verbose,
                        format!("Git fetch successful: {}", extract_dir.display()),
                    );
                    return Ok(extract_dir);
                }

                let stderr = String::from_utf8_lossy(&checkout_output.stderr);
                branch_fetch_error = Some(format!(
                    "Fetched branch '{}' but could not checkout commit '{}': {}",
                    branch_name, commit, stderr
                ));
            } else {
                let stderr = String::from_utf8_lossy(&fetch_branch_output.stderr);
                branch_fetch_error = Some(format!(
                    "Git branch fetch failed for '{}': {}",
                    branch_name, stderr
                ));
            }
        }

        // Last resort: direct fetch by commit. This works on hosts that allow
        // fetching reachable objects by SHA, but not all forges permit it.
        if clone_path.exists() {
            std::fs::remove_dir_all(&clone_path).with_context(Ctx::reset_checkout())?;
        }
        std::fs::create_dir_all(&clone_path).with_context(Ctx::create_clone_dir())?;

        let init_output = git_command(&["init"])
            .current_dir(&clone_path)
            .output()
            .with_context(Ctx::git_init())?;

        if !init_output.status.success() {
            let stderr = String::from_utf8_lossy(&init_output.stderr);
            return Err(
                DownloadAndExtractAppSourceWithGitFallbackError::GitInitFailed {
                    stderr: stderr.to_string(),
                    location: std::panic::Location::caller(),
                },
            );
        }

        let fetch_output = git_command(&["fetch", "--depth", "1", git_url, commit])
            .current_dir(&clone_path)
            .output()
            .with_context(Ctx::fetch_commit())?;

        if !fetch_output.status.success() {
            let stderr = String::from_utf8_lossy(&fetch_output.stderr);
            let details = if let Some(branch_error) = branch_fetch_error {
                format!("{}\n{}", stderr, branch_error)
            } else {
                stderr.to_string()
            };
            return Err(
                DownloadAndExtractAppSourceWithGitFallbackError::FetchFailed {
                    details,
                    location: std::panic::Location::caller(),
                },
            );
        }

        let checkout_output = git_command(&["checkout", "FETCH_HEAD"])
            .current_dir(&clone_path)
            .output()
            .with_context(Ctx::checkout_commit())?;

        if !checkout_output.status.success() {
            let stderr = String::from_utf8_lossy(&checkout_output.stderr);
            return Err(
                DownloadAndExtractAppSourceWithGitFallbackError::CheckoutFailed {
                    stderr: stderr.to_string(),
                    location: std::panic::Location::caller(),
                },
            );
        }

        let extract_dir = temp_dir.keep().join("repo");
        output::verbose(
            client.verbose,
            format!("Git clone successful: {}", extract_dir.display()),
        );
        return Ok(extract_dir);
    }

    Err(DownloadAndExtractAppSourceWithGitFallbackError::NoSource {
        location: std::panic::Location::caller(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn mirror_fetch_respects_explicit_bare_repository_policy() {
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "verify::tests::mirror_fetch_preserves_the_published_builder_manifest",
                "--nocapture",
            ])
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "safe.bareRepository")
            .env("GIT_CONFIG_VALUE_0", "explicit")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
    }

    #[test]
    fn mirror_diagnostics_never_echo_credentials() {
        for (cause, expected) in [
            ("Authentication failed", "credentials"),
            ("SSL certificate problem", "certificate"),
            ("Could not resolve host", "network"),
            ("upload-pack: not our ref", "published commit"),
            ("unknown failure", "Git configuration"),
        ] {
            let stderr = format!(
                "fatal: {cause} for https://user:secret@example.org/?token=secret\nAuthorization: Bearer secret"
            );
            let diagnostic = override_diagnostic(stderr.as_bytes());
            assert!(diagnostic.contains(expected));
            assert!(!diagnostic.contains("secret"));
        }
    }

    #[tokio::test]
    async fn mirror_fetch_preserves_the_published_builder_manifest() {
        let mirror = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let result = git_command(args)
                .current_dir(mirror.path())
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            String::from_utf8(result.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-b", "mirror-only"]);
        let commit = |content: &str| {
            fs::write(mirror.path().join("source.txt"), content).unwrap();
            git(&["add", "source.txt"]);
            git(&[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.org",
                "commit",
                "-m",
                content,
            ]);
            git(&["rev-parse", "HEAD"])
        };
        let pin = commit("published");
        commit("newer mirror tip");
        let mut manifest: enclave_builder::EnclaveManifest = serde_json::from_value(serde_json::json!({
            "version":"1.0", "powered_by":"https://caution.co",
            "app_source":{"urls":["https://original.invalid/app.git"],"branch":"main","commit":pin},
            "framework_source":{"type":"git_archive","url":"https://example.org/framework.tar.gz","commit":"bb".repeat(20)},
            "enclave_source":{"type":"git_archive","urls":["https://example.org/enclave.tar.gz"],"commit":"cc".repeat(20)}
        })).unwrap();
        let url = mirror.path().to_str().unwrap();
        let (builder_manifest, staged) = stage_fetch_override(&manifest, url, false).await.unwrap();
        assert_eq!(
            fs::read_to_string(staged.path.join("source.txt")).unwrap(),
            "published"
        );
        assert!(!staged.path.join(".git").exists());
        assert_eq!(
            serde_json::to_value(&builder_manifest).unwrap(),
            serde_json::to_value(&manifest).unwrap()
        );
        let app = builder_manifest.app_source.unwrap();
        assert_eq!(app.urls, ["https://original.invalid/app.git"]);
        assert_eq!(app.branch.as_deref(), Some("main"));
        assert_eq!(app.commit, pin);
        let alias = reqwest::Url::from_directory_path(mirror.path()).unwrap();
        let (_, other) = stage_fetch_override(&manifest, alias.as_str(), false)
            .await
            .unwrap();
        assert_ne!(staged.cache_key, other.cache_key);
        assert!(staged.cache_key.starts_with("fetch-v1-"));
        assert!(!staged.cache_key.contains(url));
        let missing = mirror.path().join("secret-missing.git");
        let Err(error) = stage_fetch_override(&manifest, missing.to_str().unwrap(), true).await
        else {
            panic!("missing repository unexpectedly fetched");
        };
        assert!(error.to_string().contains("repository URL"), "{error}");
        assert!(!format!("{error:?}").contains("secret-missing"));
        manifest.app_source.as_mut().unwrap().commit = "HEAD".into();
        assert!(matches!(
            stage_fetch_override(&manifest, url, false).await,
            Err(StageGitSourceError::MissingPin { .. })
        ));
        manifest.app_source = None;
        assert!(matches!(
            stage_fetch_override(&manifest, url, false).await,
            Err(StageGitSourceError::MissingPin { .. })
        ));
    }

    #[test]
    fn local_cache_keys_bind_locksmith_only_for_vault() {
        // Exercise the builder's real environment override in isolated processes.
        // Other tests may resolve the same variable concurrently.
        const PROBE: &str = "CAUTION_TEST_CACHE_KEYS";
        if std::env::var_os(PROBE).is_some() {
            let hcl = r#"
enclave "main" {
  unit "default" {
    command = "/app"
    env {
      API_KEY = env::vault("API_KEY")
    }
  }
}
"#;
            let vault = caution_config::ConfigurationFile::from_str(hcl).unwrap();
            let plain = caution_config::ConfigurationFile::from_str(
                &hcl.replace(r#"env::vault("API_KEY")"#, r#""plain""#),
            )
            .unwrap();
            let keys = [
                measured_build_cache_key("source", &vault, Some("steve"), None).unwrap(),
                measured_build_cache_key("source", &plain, Some("steve"), None).unwrap(),
                measured_build_cache_key("manifest", &vault, None, Some(COMMIT)).unwrap(),
            ];
            println!("keys={}", serde_json::to_string(&keys).unwrap());
            return;
        }
        let keys = |commit: &str| -> [String; 3] {
            let result = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "verify::tests::local_cache_keys_bind_locksmith_only_for_vault",
                    "--nocapture",
                ])
                .env("LOCKSMITH_COMMIT", commit)
                .env(PROBE, "1")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let stdout = String::from_utf8(result.stdout).unwrap();
            let encoded = stdout
                .lines()
                .find_map(|line| line.strip_prefix("keys="))
                .unwrap();
            serde_json::from_str(encoded).unwrap()
        };
        let a = keys(&"a".repeat(40));
        let b = keys(&"b".repeat(40));
        assert_ne!(a[0], b[0]);
        assert_eq!(a[1], b[1]);
        assert_eq!(a[2], b[2]);
    }

    #[test]
    fn app_source_ref_rejects_option_shaped_values() {
        let url = vec!["file:///tmp/app".to_string()];
        for (urls, commit, branch) in [
            (url.clone(), "--upload-pack=touch /tmp/pwned", None),
            (url.clone(), "abc123", None),
            (
                vec!["-oProxyCommand=touch /tmp/pwned".to_string()],
                COMMIT,
                None,
            ),
            (url.clone(), COMMIT, Some("--upload-pack=x")),
            (url.clone(), COMMIT, Some("main\nx")),
        ] {
            assert!(
                matches!(
                    validate_app_source_ref(&urls, commit, branch),
                    Err(BuildAndGetPcrsError::UnsafeAppSourceRef { .. })
                ),
                "{urls:?} {commit:?} {branch:?} must be rejected"
            );
        }
    }

    #[test]
    fn manifest_enclave_source_rejects_local_paths() {
        use enclave_builder::EnclaveSource;
        for source in [
            EnclaveSource::Local {
                path: ".".to_string(),
            },
            EnclaveSource::GitArchive {
                urls: vec![".".to_string()],
                commit: None,
            },
            EnclaveSource::GitRepository {
                url: "/home/user".to_string(),
                branch: "main".to_string(),
                commit: None,
            },
        ] {
            assert!(
                matches!(
                    manifest_enclave_source(&source),
                    Err(BuildAndGetPcrsError::LocalEnclaveSource { .. })
                ),
                "{source:?} must be rejected"
            );
        }
    }

    #[test]
    fn manifest_enclave_source_without_urls_says_so() {
        let source = enclave_builder::EnclaveSource::GitArchive {
            urls: Vec::new(),
            commit: None,
        };
        assert!(matches!(
            manifest_enclave_source(&source),
            Err(BuildAndGetPcrsError::MissingEnclaveSourceUrl { .. })
        ));
    }

    #[test]
    fn manifest_enclave_source_keeps_remote_sources() {
        let source = enclave_builder::EnclaveSource::GitArchive {
            urls: vec!["https://git.caution.co/public/enclaveos/archive/main.tar.gz".to_string()],
            commit: Some(COMMIT.to_string()),
        };
        let (url, version) = manifest_enclave_source(&source).unwrap();
        assert_eq!(
            url,
            format!("https://git.caution.co/public/enclaveos/archive/{COMMIT}.tar.gz")
        );
        assert_eq!(version, "unused");
    }

    #[test]
    fn app_source_ref_accepts_full_commit_or_head() {
        let urls = vec!["https://git.example.com/app.git".to_string()];
        validate_app_source_ref(&urls, COMMIT, Some("main")).unwrap();
        validate_app_source_ref(&urls, "HEAD", None).unwrap();
    }

    #[test]
    fn reproduction_failure_preserves_cause_and_gives_component_compatibility_guidance() {
        let framework = "https://example.com/platform/archive/selected-commit.tar.gz";
        let error = Err::<(), _>(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "components/tap-framer/src/main.rs",
        ))
        .with_context(BuildAndGetPcrsErrorCtx::build_enclave(framework))
        .unwrap_err();
        let BuildAndGetPcrsError::BuildEnclave {
            framework_source,
            source,
            ..
        } = &error
        else {
            panic!("expected reproduction build failure");
        };
        assert_eq!(framework_source, framework);
        assert_eq!(
            source.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::NotFound
        );
        let message = error.to_string();
        assert!(message.contains(framework));
        assert!(message.contains("If the failure concerns"));
        assert!(message.contains("standalone component Containerfile rendering"));
        assert!(message.contains("selected-revision source staging"));
        assert!(!message.contains("PR #"));
        assert!(message.contains("--no-cache"));
        assert!(message.contains("Keep the manifest's framework pin"));
        assert!(message.contains("do not bypass PCR verification"));
    }

    #[test]
    fn historical_reproduction_config_preserves_procfile_inputs() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Procfile"),
            "run: /app\nhttp_port: 8080\ncontainerfile: Historical.Containerfile\nbuild: make old-image\noci_tarball: historical.tar\n",
        )
        .unwrap();
        assert!(read_image_build_config(dir.path(), false, false).is_err());
        let build =
            read_image_build_config(dir.path(), true, true).expect("historical image build");
        assert_eq!(
            build.containerfile.as_deref(),
            Some("Historical.Containerfile")
        );
        assert!(build.no_cache);
        assert_eq!(build.build_command.as_deref(), Some("make old-image"));
        assert_eq!(build.oci_tarball.as_deref(), Some("historical.tar"));
        let cfg = read_reproduction_config_from_dir(dir.path())
            .expect("historical Procfile")
            .unwrap();
        let enclave = configured_enclave(&cfg).unwrap();
        let network = enclave.network.as_ref().unwrap();
        assert!(historical_ingress_ports(Some(network)).is_empty());
        assert_eq!(network.http.as_ref().unwrap().port, 8080);
        assert!(!config_egress_enabled(&cfg));
        assert_eq!(
            enclave.build.as_ref().unwrap().containerfile.as_deref(),
            Some("Historical.Containerfile")
        );
    }

    #[test]
    fn historical_reproduction_config_preserves_raw_hcl_network() {
        let dir = tempfile::tempdir().unwrap();
        let input = r#"enclave "main" {
            build { containerfile = "Historical.Containerfile" }
            network {
                ingress {
                    cidr_ipv4 = "192.0.2.0/24"
                    start_port = 8080
                    end_port = 8082
                    ip_protocol = "udp"
                }
                ingress {
                    cidr_ipv4 = "198.51.100.0/24"
                    port = 8080
                }
                egress {
                    cidr_ipv4 = "0.0.0.0/0"
                    ip_protocol = "-1"
                }
                http { port = 8080 }
            }
        }"#;
        assert!(matches!(
            caution_config::ConfigurationFile::from_str(input),
            Err(caution_config::FromStrError::NetworkPolicy { .. })
        ));
        std::fs::write(dir.path().join("caution.hcl"), input).unwrap();
        assert!(read_image_build_config(dir.path(), false, false).is_err());
        let build =
            read_image_build_config(dir.path(), false, true).expect("historical image build");
        assert_eq!(
            build.containerfile.as_deref(),
            Some("Historical.Containerfile")
        );
        let cfg = read_reproduction_config_from_dir(dir.path())
            .expect("historical HCL")
            .unwrap();
        let network = configured_enclave(&cfg).unwrap().network.as_ref().unwrap();
        let ports = historical_ingress_ports(Some(network));
        assert_eq!(ports, (8080..=8082).collect::<Vec<u16>>());
        assert!(config_egress_enabled(&cfg));
        assert_eq!(network.http.as_ref().unwrap().port, 8080);
    }

    #[test]
    fn historical_reproduction_allows_source_without_a_config_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Containerfile"), "FROM scratch\n").unwrap();
        let cfg = read_reproduction_config_from_dir(dir.path()).unwrap();
        assert!(cfg.is_none());
        assert!(resolve_reproduction_locksmith(cfg.as_ref(), true));
        assert!(!resolve_reproduction_locksmith(cfg.as_ref(), false));
        let empty_config = caution_config::ConfigurationFile::from_historical_hcl("").unwrap();
        assert!(!resolve_reproduction_locksmith(Some(&empty_config), true));
        assert!(historical_ingress_ports(None).is_empty());
        let build = read_image_build_config(dir.path(), false, true).unwrap();
        assert!(build.containerfile.is_none());
        assert!(read_image_build_config(dir.path(), false, false).is_err());
        assert!(read_reproduction_config_from_dir(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn historical_reproduction_read_does_not_fall_back_from_invalid_hcl() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("caution.hcl"), "invalid {").unwrap();
        std::fs::write(dir.path().join("Procfile"), "run: /app\n").unwrap();
        assert!(matches!(
            read_reproduction_config_from_dir(dir.path()),
            Err(ReadReproductionConfigError::Parse { .. })
        ));
        assert!(read_image_build_config(dir.path(), false, true).is_err());
    }

    #[test]
    fn historical_port_expansion_ignores_current_quotas_and_reserved_ports() {
        let cfg = caution_config::ConfigurationFile::from_historical_hcl(
            r#"
            enclave "main" {
                network {
                    ingress {
                        cidr_ipv4 = "0.0.0.0/0"
                        start_port = 49000
                        end_port = 50000
                    }
                    ingress {
                        cidr_ipv4 = "0.0.0.0/0"
                        port = 49500
                    }
                }
            }
        "#,
        )
        .unwrap();
        let network = configured_enclave(&cfg).unwrap().network.as_ref().unwrap();
        assert!(configured_ingress_ports(Some(network)).is_err());
        assert_eq!(
            historical_ingress_ports(Some(network)),
            (49000..=50000).collect::<Vec<u16>>()
        );
    }

    #[test]
    fn shared_ingress_ports_match_policy_for_ranges_duplicates_and_http() {
        let cfg = caution_config::ConfigurationFile::from_str(
            r#"
            enclave "main" {
                network {
                    ingress {
                        cidr_ipv4 = "192.0.2.0/24"
                        start_port = 8080
                        end_port = 8082
                    }
                    ingress {
                        cidr_ipv4 = "198.51.100.1/32"
                        port = 8081
                    }
                    http { port = 8081 }
                }
            }
        "#,
        )
        .expect("config");
        let network = configured_enclave(&cfg).and_then(|enclave| enclave.network.as_ref());
        assert_eq!(
            configured_ingress_ports(network).expect("ports"),
            [8080, 8081, 8082]
        );
        assert_eq!(
            configured_ingress_ports(network).expect("ports"),
            network.expect("network").policy().expect("policy").ports()
        );
        assert!(
            configured_ingress_ports(None)
                .expect("no network")
                .is_empty()
        );
    }

    #[test]
    fn shared_ingress_ports_propagate_invalid_programmatic_rules() {
        let network: caution_config::NetworkConfig = serde_json::from_value(serde_json::json!({
            "ingress": [{"cidr_ipv4":"192.0.2.0/24", "port":8080, "ip_protocol":"udp"}]
        }))
        .expect("raw config");
        assert!(matches!(
            configured_ingress_ports(Some(&network)),
            Err(caution_config::NetworkPolicyError::InvalidProtocol { .. })
        ));
    }

    #[test]
    fn parse_git_rev_parse_output_returns_value_on_success() {
        let stdout = b"0123456789abcdef0123456789abcdef01234567\n";
        assert_eq!(
            parse_git_rev_parse_output(true, stdout).as_deref(),
            Some("0123456789abcdef0123456789abcdef01234567")
        );
    }

    #[test]
    fn parse_git_rev_parse_output_trims_surrounding_whitespace() {
        assert_eq!(
            parse_git_rev_parse_output(true, b"  deadbeef  \n").as_deref(),
            Some("deadbeef")
        );
    }

    #[test]
    fn parse_git_rev_parse_output_treats_empty_stdout_as_failure() {
        // The bug this guards against: `git rev-parse HEAD` exits 0 but emits
        // nothing. Without the empty guard the Docker tag becomes the invalid
        // `caution-local-build:` and the UUID fallback never fires.
        assert_eq!(parse_git_rev_parse_output(true, b""), None);
    }

    #[test]
    fn parse_git_rev_parse_output_treats_whitespace_only_stdout_as_failure() {
        assert_eq!(parse_git_rev_parse_output(true, b"   \n\t  "), None);
    }

    #[test]
    fn parse_git_rev_parse_output_returns_none_on_nonzero_exit() {
        assert_eq!(parse_git_rev_parse_output(false, b"deadbeef\n"), None);
    }

    #[test]
    fn trust_is_stored_per_deployment() {
        let id = "2b7d4f6e-8a40-4c3e-9f1a-5d6c7b8a9e01";
        assert_eq!(
            trusted_hashes_path(None),
            PathBuf::from(".caution/trusted_hashes.json")
        );
        assert_eq!(
            trusted_hashes_path(Some(id)),
            PathBuf::from(format!(".caution/deployments/{id}/trusted_hashes.json"))
        );
    }

    #[test]
    fn tls_may_be_pending_only_for_await_address_builds() {
        // Legacy and every build without the manifest flag: unchanged failures.
        assert_eq!(tls_pending_policy(false, false), TlsPending::Never);
        assert_eq!(tls_pending_policy(false, true), TlsPending::Never);
        // A candidate: the domain points at the live deployment and it has no certificate.
        assert_eq!(tls_pending_policy(true, true), TlsPending::Cutover);
        // Live (or bare): the domain must resolve to it; only issuance may still be pending.
        assert_eq!(tls_pending_policy(true, false), TlsPending::Issuance);
    }

    #[tokio::test]
    async fn pending_tls_is_reported_only_where_allowed() {
        // `localhost` resolves to 127.0.0.1 (and ::1) without network access.
        let expected = TlsExpectation {
            domain: "localhost".to_string(),
        };
        // No certificate published yet: no TLS user data.
        let payload = serde_cbor::Value::Map(Default::default());
        let elsewhere = reqwest::Url::parse("http://127.0.0.2/attestation").unwrap();
        let resolved = reqwest::Url::parse("http://127.0.0.1/attestation").unwrap();
        // Bare and Legacy verification fail exactly as before.
        assert!(
            verify_tls_binding(&expected, &payload, &elsewhere, None, TlsPending::Never)
                .await
                .is_err()
        );
        assert!(
            verify_tls_binding(&expected, &payload, &resolved, None, TlsPending::Never)
                .await
                .is_err()
        );
        // A candidate before its switch.
        assert_eq!(
            verify_tls_binding(&expected, &payload, &elsewhere, None, TlsPending::Cutover)
                .await
                .unwrap(),
            TlsVerification::Pending
        );
        // Live before issuance is pending; live where the domain does not resolve still fails.
        assert_eq!(
            verify_tls_binding(&expected, &payload, &resolved, None, TlsPending::Issuance)
                .await
                .unwrap(),
            TlsVerification::Pending
        );
        assert!(
            verify_tls_binding(&expected, &payload, &elsewhere, None, TlsPending::Issuance)
                .await
                .is_err()
        );
        // A candidate whose attested data carries a certificate is not pending:
        // the domain not resolving to it fails, whatever role the API reports.
        let attested = serde_cbor::Value::Map(
            [(
                serde_cbor::Value::Text("user_data".to_string()),
                serde_cbor::Value::Bytes(b"{}".to_vec()),
            )]
            .into_iter()
            .collect(),
        );
        let error = verify_tls_binding(&expected, &attested, &elsewhere, None, TlsPending::Cutover)
            .await
            .unwrap_err();
        assert!(
            matches!(error, VerifyTlsBindingError::DnsCheck { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn hosted_service_rejects_expected_tls_binding_that_was_not_verified() {
        let verified = TlsVerification::Verified(TrustedTls {
            domain: "service.example".to_owned(),
            certfp: "ab".repeat(32),
        });
        for hosted in [false, true] {
            assert!(check_hosted_tls(hosted, &verified).is_ok());
            // No TLS mode means no binding to check, hosted or not.
            assert!(check_hosted_tls(hosted, &TlsVerification::NotApplicable).is_ok());
            for skipped in [
                TlsVerification::SkippedNoDns,
                TlsVerification::PcrOnly,
                TlsVerification::Pending,
            ] {
                assert_eq!(check_hosted_tls(hosted, &skipped).is_err(), hosted);
            }
        }
    }
}
