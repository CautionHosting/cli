// SPDX-FileCopyrightText: 2025 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

// The `CtxError` derive generates a `{Error}Ctx` mirror type per error enum;
// the generated struct initializations trip `redundant_field_names`, and the
// lint cannot be placed on the generated items themselves.
#![allow(
    clippy::redundant_field_names,
    reason = "generated {Error}Ctx mirrors trip redundant_field_names"
)]

use keymaker_models::v2::KeyIdentity;
use locksmith::bundle::{LoadedBundle, RecoverySource};
use std::collections::HashSet;
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use dterror::{BoxError, CtxError, FromContext, Location, ResultExt};
use openpgp::cert::{CertParser, prelude::CertBuilder};
use openpgp::parse::Parse;
use openpgp::policy::StandardPolicy as OpenPgpPolicy;
use openpgp::serialize::Serialize as _;
use openpgp::serialize::stream::{Armorer, Encryptor, LiteralWriter, Message};
use sequoia_openpgp as openpgp;

use crate::{ApiClient, output};

const PLAINTEXT_KEYGEN_WARNING: &str = "This helper writes private OpenPGP key material to an \
unencrypted file on disk. That is unsafe for real shard holders: anyone who can read the file can \
submit that holder's shard. Prefer a smart card containing the OpenPGP key. Keyfork supports \
offline OpenPGP key derivation and smart-card-oriented workflows: https://git.distrust.co/public/keyfork";

#[derive(Debug, Clone, PartialEq, Eq)]
struct EnvAssignment {
    key: String,
    value: String,
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };

    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn parse_env_value(value: &str) -> String {
    // Encrypt the parsed value itself. Shell escaping belongs at export time,
    // otherwise the application receives the quoting characters as secret data.
    if let Some(mut words) = shlex::split(value)
        && !words.is_empty()
    {
        words.swap_remove(0)
    } else {
        String::new()
    }
}

fn parse_env_assignments(content: &str) -> Vec<EnvAssignment> {
    let mut assignments = Vec::new();

    for line in content.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let assignment = match trimmed.strip_prefix("export") {
            Some(rest)
                if rest
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_whitespace()) =>
            {
                rest.trim_start()
            }
            _ => trimmed,
        };

        let Some((key, value)) = assignment.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();

        if !is_valid_env_key(key) {
            continue;
        }

        assignments.push(EnvAssignment {
            key: key.to_string(),
            value: parse_env_value(value),
        });
    }

    assignments
}

enum Recipient {
    V1(openpgp::Cert),
    V2 {
        cert: openpgp::Cert,
        key: KeyIdentity,
    },
    ImportedV0(openpgp::Cert),
}

impl Recipient {
    fn from_bundle(bundle: &LoadedBundle) -> Result<Self, LoadRecipientCertError> {
        let cert = load_recipient_cert(bundle.recovery().public_key)?;
        Ok(match bundle {
            LoadedBundle::V1(_) => Self::V1(cert),
            LoadedBundle::V2(v2) => Self::V2 {
                cert,
                key: v2.data().application_key.clone(),
            },
            LoadedBundle::ImportedV0(_) => {
                output::status(
                    "Legacy V0 — no Keymaker generation proof (--allow-legacy accepted)",
                );
                Self::ImportedV0(cert)
            }
        })
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum LoadRecipientCertError {
    #[error("Failed to parse recipient public key [{location}]")]
    ParseCert {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

fn load_recipient_cert(public_key: &str) -> Result<openpgp::Cert, LoadRecipientCertError> {
    use LoadRecipientCertErrorCtx as Ctx;

    openpgp::Cert::from_reader(public_key.as_bytes()).with_context(Ctx::parse_cert())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum EncryptSecretValueError {
    #[error("Recipient public key has no suitable encryption subkey [{location}]")]
    NoEncryptionKey {
        #[location]
        location: Location,
    },

    #[error("Failed to armor encrypted secret [{location}]")]
    Armor {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to create OpenPGP encryptor [{location}]")]
    Encryptor {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to create OpenPGP literal writer [{location}]")]
    LiteralWriter {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to write secret plaintext [{location}]")]
    WritePlaintext {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to finalize encrypted secret [{location}]")]
    Finalize {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Encrypted OpenPGP armor was not valid UTF-8 [{location}]")]
    Utf8 {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

fn legacy_recipients<'a>(
    recipient: &'a openpgp::Cert,
    policy: &'a OpenPgpPolicy<'_>,
    legacy: bool,
) -> Result<Vec<openpgp::serialize::stream::Recipient<'a>>, EncryptSecretValueError> {
    if legacy
        && matches!(
            recipient.revocation_status(policy, None),
            openpgp::types::RevocationStatus::Revoked(_)
        )
    {
        return Err(EncryptSecretValueError::NoEncryptionKey {
            location: std::panic::Location::caller(),
        });
    }
    // Only an explicitly accepted ImportedV0 artifact may use expired keys.
    // Keep algorithm support, certificate bindings and revocation checks intact.
    let keys = || {
        let keys = recipient
            .keys()
            .with_policy(policy, None)
            .supported()
            .revoked(false);
        if legacy { keys } else { keys.alive() }
    };
    let mut recipients: Vec<_> = keys().for_storage_encryption().collect();
    if recipients.is_empty() {
        recipients = keys().for_transport_encryption().collect();
    }

    if recipients.is_empty() {
        return Err(EncryptSecretValueError::NoEncryptionKey {
            location: std::panic::Location::caller(),
        });
    }

    Ok(recipients
        .into_iter()
        .map(|recipient| named_recipient(recipient.key()))
        .collect())
}

// Sequoia 2 otherwise negotiates SEIPDv2 from the certificate's advertised
// features. Both the V1 wire format and the hybrid profile use named v3 PKESKs.
fn named_recipient(
    key: &openpgp::packet::Key<
        openpgp::packet::key::PublicParts,
        openpgp::packet::key::UnspecifiedRole,
    >,
) -> openpgp::serialize::stream::Recipient<'_> {
    openpgp::serialize::stream::Recipient::new(
        openpgp::types::Features::empty().set_seipdv1(),
        openpgp::KeyHandle::from(key.keyid()),
        key,
    )
}

fn encrypt_secret_value(
    recipient: &Recipient,
    plaintext: &[u8],
) -> Result<String, EncryptSecretValueError> {
    use EncryptSecretValueErrorCtx as Ctx;

    let policy = OpenPgpPolicy::new();
    let recipients = match recipient {
        Recipient::V1(cert) => legacy_recipients(cert, &policy, false)?,
        Recipient::ImportedV0(cert) => legacy_recipients(cert, &policy, true)?,
        Recipient::V2 { cert, key } => {
            // The proof uses generation time. A new secret also requires a live
            // recipient now, with exactly the proof-bound algorithm and packet.
            let fp = openpgp::Fingerprint::V4(*key.fingerprint());
            let invalid = || EncryptSecretValueError::NoEncryptionKey {
                location: std::panic::Location::caller(),
            };
            if key.algorithm() != 35
                || KeyIdentity::from_subkey(cert, &fp, std::time::SystemTime::now())
                    .ok()
                    .as_ref()
                    != Some(key)
            {
                return Err(invalid());
            }
            let subkey = cert
                .keys()
                .subkeys()
                .find(|k| k.key().fingerprint() == fp)
                .ok_or_else(invalid)?;
            vec![named_recipient(subkey.key().role_as_unspecified())]
        }
    };
    let mut ciphertext = Vec::new();
    let message = Message::new(&mut ciphertext);
    let message = Armorer::new(message).build().with_context(Ctx::armor())?;
    let message = Encryptor::for_recipients(message, recipients)
        .symmetric_algo(openpgp::types::SymmetricAlgorithm::AES256)
        .build()
        .with_context(Ctx::encryptor())?;
    let mut message = LiteralWriter::new(message)
        .build()
        .with_context(Ctx::literal_writer())?;

    message
        .write_all(plaintext)
        .with_context(Ctx::write_plaintext())?;
    message.finalize().with_context(Ctx::finalize())?;

    String::from_utf8(ciphertext).with_context(Ctx::utf8())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum WriteSecretFileAtomicallyError {
    #[error("Output path has no parent: {path} [{location}]")]
    NoParent {
        path: PathBuf,

        #[location]
        location: Location,
    },

    #[error("Output path has invalid file name: {path} [{location}]")]
    InvalidFileName {
        path: PathBuf,

        #[location]
        location: Location,
    },

    #[error("Failed to create temporary file in {parent} [{location}]")]
    CreateTmp {
        #[context(borrow = Path)]
        parent: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to write temporary file {tmp_path} [{location}]")]
    WriteTmp {
        #[context(borrow = Path)]
        tmp_path: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to move encrypted secret to {path} [{location}]")]
    Rename {
        #[context(borrow = Path)]
        path: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

fn write_secret_file_atomically(
    path: &Path,
    content: &str,
) -> Result<(), WriteSecretFileAtomicallyError> {
    use WriteSecretFileAtomicallyErrorCtx as Ctx;

    let parent = match path.parent() {
        Some(parent) => parent,
        None => {
            return Err(WriteSecretFileAtomicallyError::NoParent {
                path: path.to_path_buf(),
                location: std::panic::Location::caller(),
            });
        }
    };
    if path.file_name().and_then(|name| name.to_str()).is_none() {
        return Err(WriteSecretFileAtomicallyError::InvalidFileName {
            path: path.to_path_buf(),
            location: std::panic::Location::caller(),
        });
    }
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };

    // Exclusive creation avoids following stale temp symlinks. The file starts
    // private (0600 on Unix), including while it is being written. Keeping it
    // beside the destination makes replacement atomic and fixes old broad modes.
    let mut tmp = tempfile::NamedTempFile::new_in(parent).with_context(Ctx::create_tmp(parent))?;
    tmp.write_all(content.as_bytes())
        .with_context(Ctx::write_tmp(tmp.path()))?;

    // Dropping the temporary file cleans it up on either write or persist failure.
    tmp.persist(path)
        .map_err(|error| error.error)
        .with_context(Ctx::rename(path))?;

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum EncryptEnvFileError {
    #[error("Invalid env key: {key} [{location}]")]
    InvalidEnvKey {
        key: String,

        #[location]
        location: Location,
    },

    #[error(
        "No secrets file found at {}\n\nBy default, Caution looks for secrets in .env.\nYou can specify any file containing KEY=VALUE pairs:\n\n  caution secret encrypt --env-file /path/to/secrets [{location}]",
        crate::share_release::terminal_label(&.env_file.display().to_string())
    )]
    MissingEnvFile {
        env_file: PathBuf,

        #[location]
        location: Location,
    },

    #[error(
        "Quorum bundle not found: {bundle_file}. Select an existing bundle with --bundle <PATH>, or create a new quorum with `caution secret init` [{location}]"
    )]
    MissingBundleFile {
        bundle_file: PathBuf,

        #[location]
        location: Location,
    },

    #[error("Failed to read env file {env_file} [{location}]")]
    ReadEnvFile {
        #[context(borrow = Path)]
        env_file: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Env key(s) not found in {env_file}: {missing:?} [{location}]")]
    MissingRequestedKeys {
        env_file: PathBuf,

        missing: Vec<String>,

        #[location]
        location: Location,
    },

    #[error("Failed to read quorum bundle {bundle_file} [{location}]")]
    ReadBundleFile {
        #[context(borrow = Path)]
        bundle_file: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to parse quorum bundle {bundle_file} [{location}]")]
    ParseBundle {
        #[context(borrow = Path)]
        bundle_file: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to load recipient certificate [{location}]")]
    LoadRecipient {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to create {secrets_dir} [{location}]")]
    CreateSecretsDir {
        #[context(borrow = Path)]
        secrets_dir: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to encrypt {key} [{location}]")]
    EncryptValue {
        #[context(borrow = str)]
        key: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to write encrypted secret to {path} [{location}]")]
    WriteValue {
        #[context(borrow = Path)]
        path: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

fn encrypt_env_file(
    env_file: &Path,
    bundle_file: &Path,
    secrets_dir: &Path,
    requested_keys: &[String],
    allow_legacy: bool,
    client: Option<&ApiClient>,
) -> Result<usize, EncryptEnvFileError> {
    use EncryptEnvFileErrorCtx as Ctx;

    for key in requested_keys {
        if !is_valid_env_key(key) {
            return Err(EncryptEnvFileError::InvalidEnvKey {
                key: key.clone(),
                location: std::panic::Location::caller(),
            });
        }
    }

    fn require_regular_file(path: &Path) -> std::io::Result<()> {
        if path.metadata()?.is_file() {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "expected a regular file",
            ))
        }
    }

    match require_regular_file(env_file) {
        Ok(()) => {}
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Err(EncryptEnvFileError::MissingEnvFile {
                env_file: std::path::absolute(env_file).unwrap_or_else(|_| env_file.to_path_buf()),
                location: std::panic::Location::caller(),
            });
        }
        Err(source) => return Err(source).with_context(Ctx::read_env_file(env_file)),
    }
    match require_regular_file(bundle_file) {
        Ok(()) => {}
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Err(EncryptEnvFileError::MissingBundleFile {
                bundle_file: bundle_file.to_path_buf(),
                location: std::panic::Location::caller(),
            });
        }
        Err(source) => return Err(source).with_context(Ctx::read_bundle_file(bundle_file)),
    }

    let env_text = fs::read_to_string(env_file).with_context(Ctx::read_env_file(env_file))?;
    let assignments = parse_env_assignments(&env_text);
    let requested: HashSet<&str> = requested_keys.iter().map(String::as_str).collect();

    if !requested.is_empty() {
        let env_keys: HashSet<&str> = assignments
            .iter()
            .map(|assignment| assignment.key.as_str())
            .collect();
        let mut missing: Vec<&str> = requested
            .iter()
            .copied()
            .filter(|key| !env_keys.contains(key))
            .collect();
        missing.sort_unstable();

        if !missing.is_empty() {
            return Err(EncryptEnvFileError::MissingRequestedKeys {
                env_file: env_file.to_path_buf(),
                missing: missing.iter().map(|key| (*key).to_string()).collect(),
                location: std::panic::Location::caller(),
            });
        }
    }

    let bundle_text =
        fs::read_to_string(bundle_file).with_context(Ctx::read_bundle_file(bundle_file))?;
    let (bundle, _) = crate::quorum_legacy::load(&bundle_text, allow_legacy, None, client)
        .with_context(Ctx::parse_bundle(bundle_file))?;
    let recipient = Recipient::from_bundle(&bundle).with_context(Ctx::load_recipient())?;

    fs::create_dir_all(secrets_dir).with_context(Ctx::create_secrets_dir(secrets_dir))?;

    let mut count = 0usize;
    for assignment in assignments {
        if !requested.is_empty() && !requested.contains(assignment.key.as_str()) {
            continue;
        }

        if assignment.value.is_empty() {
            output::status(format!("skipping empty value for {}", assignment.key));
            continue;
        }

        if assignment.value.trim() != assignment.value {
            output::warning(format!(
                "Warning: leading or trailing whitespace in {} will be trimmed by Locksmith on export.",
                assignment.key
            ));
        }

        let encrypted = encrypt_secret_value(&recipient, assignment.value.as_bytes())
            .with_context(Ctx::encrypt_value(&assignment.key))?;
        let output = secrets_dir.join(format!("{}.asc", assignment.key));
        write_secret_file_atomically(&output, &encrypted)
            .with_context(Ctx::write_value(&output))?;

        output::status(format!(
            "encrypted {} -> {}",
            assignment.key,
            output.display()
        ));
        count += 1;
    }

    output::success(format!("encrypted {} secret(s)", count));

    Ok(count)
}

/// Key roles used to determine Keymaker eligibility of a single certificate.
struct CertEligibility {
    has_sign: bool,
    has_auth: bool,
    has_enc: bool,
}

impl CertEligibility {
    fn is_eligible(&self) -> bool {
        self.has_sign && self.has_auth && self.has_enc
    }
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum KeymakerCertEligibilityError {
    #[error("Failed to parse keyring as OpenPGP public certificates [{location}]")]
    ParseKeyring {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to parse OpenPGP public certificate [{location}]")]
    ParseCert {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("OpenPGP public certificate is not valid under the standard policy [{location}]")]
    InvalidCert {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

/// Inspect each certificate in an armored keyring for Keymaker eligibility.
///
/// A certificate is eligible only if it carries signing, authentication, and
/// storage-encryption subkeys valid under the standard policy.
fn keymaker_cert_eligibility(
    armored_keyring: &str,
) -> Result<Vec<CertEligibility>, KeymakerCertEligibilityError> {
    use KeymakerCertEligibilityErrorCtx as Ctx;

    let cert_parser = CertParser::from_bytes(armored_keyring).with_context(Ctx::parse_keyring())?;
    let policy = openpgp::policy::StandardPolicy::new();
    let mut certs = Vec::new();

    for parseable_cert in cert_parser {
        let cert = parseable_cert.with_context(Ctx::parse_cert())?;
        let valid_cert = cert
            .with_policy(&policy, None)
            .with_context(Ctx::invalid_cert())?;

        certs.push(CertEligibility {
            has_sign: valid_cert.keys().for_signing().next().is_some(),
            has_auth: valid_cert.keys().for_authentication().next().is_some(),
            has_enc: valid_cert.keys().for_storage_encryption().next().is_some(),
        });
    }

    Ok(certs)
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum KeymakerEligibleCertCountError {
    #[error("Failed to inspect keyring eligibility [{location}]")]
    InspectKeyring {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

fn keymaker_eligible_cert_count(
    armored_keyring: &str,
) -> Result<usize, KeymakerEligibleCertCountError> {
    use KeymakerEligibleCertCountErrorCtx as Ctx;

    Ok(keymaker_cert_eligibility(armored_keyring)
        .with_context(Ctx::inspect_keyring())?
        .iter()
        .filter(|cert| cert.is_eligible())
        .count())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum ResolveQuorumParametersError {
    #[error(
        "keyring contains no Keymaker-eligible public certificates \
         (each certificate needs signing, authentication, and storage-encryption keys) [{location}]"
    )]
    NoEligibleCerts {
        #[location]
        location: Location,
    },

    #[error(
        "keyring contains more than 254 Keymaker-eligible public certificates (found {eligible_certs}) [{location}]"
    )]
    TooManyCerts {
        eligible_certs: usize,

        #[location]
        location: Location,

        #[source]
        source: Option<BoxError>,
    },

    #[error(
        "--max ({max}) must match the number of Keymaker-eligible public certificates \
         in the keyring ({eligible_certs}); use --max {eligible_certs}, or pass a keyring with \
         exactly {max} eligible certificate(s) [{location}]"
    )]
    MaxMismatch {
        max: u8,

        eligible_certs: usize,

        #[location]
        location: Location,
    },

    #[error(
        "--threshold must be between 1 and --max (got threshold={threshold}, max={max}) [{location}]"
    )]
    InvalidThreshold {
        threshold: u8,

        max: u8,

        #[location]
        location: Location,
    },
}

pub(crate) fn resolve_quorum_parameters(
    threshold: Option<u8>,
    max: Option<u8>,
    eligible_certs: usize,
) -> Result<(u8, u8), ResolveQuorumParametersError> {
    if eligible_certs == 0 {
        return Err(ResolveQuorumParametersError::NoEligibleCerts {
            location: std::panic::Location::caller(),
        });
    }

    if eligible_certs > 254 {
        return Err(ResolveQuorumParametersError::TooManyCerts {
            eligible_certs,
            location: std::panic::Location::caller(),
            source: None,
        });
    }
    let inferred_max = eligible_certs as u8;
    let threshold = threshold.unwrap_or(1);
    let max = max.unwrap_or(inferred_max);

    if max as usize != eligible_certs {
        return Err(ResolveQuorumParametersError::MaxMismatch {
            max,
            eligible_certs,
            location: std::panic::Location::caller(),
        });
    }

    if threshold == 0 || threshold > max {
        return Err(ResolveQuorumParametersError::InvalidThreshold {
            threshold,
            max,
            location: std::panic::Location::caller(),
        });
    }

    Ok((threshold, max))
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum KeymakerCertError {
    #[error("Failed to generate OpenPGP key [{location}]")]
    Generate {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

fn keymaker_cert(user_id: String) -> Result<openpgp::Cert, KeymakerCertError> {
    use KeymakerCertErrorCtx as Ctx;

    let (cert, _) = CertBuilder::new()
        .add_userid(user_id)
        .add_signing_subkey()
        .add_storage_encryption_subkey()
        .add_authentication_subkey()
        .generate()
        .with_context(Ctx::generate())?;

    Ok(cert)
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum ArmoredKeyringsForCertError {
    #[error("Failed to serialize public keyring [{location}]")]
    SerializePublic {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to serialize private keyring [{location}]")]
    SerializePrivate {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

fn armored_keyrings_for_cert(
    cert: &openpgp::Cert,
) -> Result<(Vec<u8>, Vec<u8>), ArmoredKeyringsForCertError> {
    use ArmoredKeyringsForCertErrorCtx as Ctx;

    let mut public_keyring = Vec::new();
    cert.armored()
        .serialize(&mut public_keyring)
        .with_context(Ctx::serialize_public())?;

    let mut private_keyring = Vec::new();
    cert.as_tsk()
        .armored()
        .serialize(&mut private_keyring)
        .with_context(Ctx::serialize_private())?;

    Ok((public_keyring, private_keyring))
}

fn default_private_keyring_path(public_keyring: &Path) -> PathBuf {
    let mut private_keyring = public_keyring.to_path_buf();
    let extension = public_keyring
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| format!("private.{extension}"))
        .unwrap_or_else(|| "private".to_string());
    private_keyring.set_extension(extension);
    private_keyring
}

/// Which step of writing the keyring file failed, plus any step-specific context.
#[derive(Debug, FromContext)]
pub enum WriteKeyringErrorKind {
    // `parent` surfaces in the message through the kind's derived `Debug`; rustc intentionally
    // ignores reads through derived impls during dead-code analysis, so silence it explicitly.
    #[expect(
        dead_code,
        reason = "read via the kind's derived Debug when formatting the error"
    )]
    CreateParentDir {
        #[context(borrow = Path)]
        parent: PathBuf,
    },
    OpenFile,
    AlreadyExists,
    Write,
    SetPermissions,
}

#[derive(Debug, thiserror::Error, CtxError)]
#[error("failed to write keyring {path} ({kind:?}) [{location}]")]
pub struct WriteKeyringError {
    #[context(borrow = Path)]
    path: PathBuf,

    #[context(from = WriteKeyringErrorKindCtx<'a>)]
    kind: WriteKeyringErrorKind,

    #[location]
    location: Location,

    #[source]
    source: BoxError,
}

fn write_keyring(
    path: &Path,
    contents: &[u8],
    force: bool,
    sensitive: bool,
) -> Result<(), WriteKeyringError> {
    use WriteKeyringErrorCtx as Ctx;
    use WriteKeyringErrorKindCtx as KindCtx;

    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(Ctx::new(path, KindCtx::create_parent_dir(parent)))?;
    }

    let mut options = fs::OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    #[cfg(unix)]
    if sensitive {
        options.mode(0o600);
    }

    let kind_ctx = if force {
        KindCtx::open_file()
    } else {
        KindCtx::already_exists()
    };
    let mut file = options.open(path).with_context(Ctx::new(path, kind_ctx))?;
    file.write_all(contents)
        .with_context(Ctx::new(path, KindCtx::write()))?;

    #[cfg(unix)]
    if sensitive {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(Ctx::new(path, KindCtx::set_permissions()))?;
    }

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum KeygenError {
    #[error(
        "Refusing to generate an unencrypted private keyring without \
         --shoot-self-in-foot.\n\n{warning} [{location}]"
    )]
    NotAcknowledged {
        warning: &'static str,

        #[location]
        location: Location,
    },

    #[error("--name must not be empty [{location}]")]
    EmptyName {
        #[location]
        location: Location,
    },

    #[error("--email must not be empty [{location}]")]
    EmptyEmail {
        #[location]
        location: Location,
    },

    #[error("--name and --email must not contain newlines or angle brackets [{location}]")]
    InvalidCharacters {
        #[location]
        location: Location,
    },

    #[error("--email must be an email address [{location}]")]
    InvalidEmail {
        #[location]
        location: Location,
    },

    #[error("public and private keyring paths must be different [{location}]")]
    IdenticalPaths {
        #[location]
        location: Location,
    },

    #[error("{path} already exists; pass --force to overwrite it [{location}]")]
    AlreadyExists {
        path: PathBuf,

        #[location]
        location: Location,
    },

    #[error("Failed to generate OpenPGP key [{location}]")]
    GenerateKey {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to serialize keyrings [{location}]")]
    SerializeKeyrings {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Generated public keyring is not valid UTF-8 [{location}]")]
    PublicKeyringUtf8 {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Generated keyring is not Keymaker-eligible [{location}]")]
    EligibleCount {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "generated keyring should contain exactly one eligible certificate, found {count} [{location}]"
    )]
    UnexpectedEligibleCount {
        count: usize,

        #[location]
        location: Location,
    },

    #[error("Failed to write public keyring to {path} [{location}]")]
    WritePublicKeyring {
        #[context(borrow = Path)]
        path: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to write private keyring to {path} [{location}]")]
    WritePrivateKeyring {
        #[context(borrow = Path)]
        path: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

/// Generate unsafe plaintext Keymaker-compatible OpenPGP keyrings.
pub fn keygen(
    output: PathBuf,
    private_keyring: Option<PathBuf>,
    name: String,
    email: String,
    force: bool,
    shoot_self_in_foot: bool,
) -> Result<(), KeygenError> {
    use KeygenErrorCtx as Ctx;

    if !shoot_self_in_foot {
        return Err(KeygenError::NotAcknowledged {
            warning: PLAINTEXT_KEYGEN_WARNING,
            location: std::panic::Location::caller(),
        });
    }

    let name = name.trim();
    let email = email.trim();

    if name.is_empty() {
        return Err(KeygenError::EmptyName {
            location: std::panic::Location::caller(),
        });
    }
    if email.is_empty() {
        return Err(KeygenError::EmptyEmail {
            location: std::panic::Location::caller(),
        });
    }
    if name.chars().any(|ch| matches!(ch, '\n' | '\r' | '<' | '>'))
        || email
            .chars()
            .any(|ch| matches!(ch, '\n' | '\r' | '<' | '>'))
    {
        return Err(KeygenError::InvalidCharacters {
            location: std::panic::Location::caller(),
        });
    }
    if !email.contains('@') {
        return Err(KeygenError::InvalidEmail {
            location: std::panic::Location::caller(),
        });
    }

    let private_keyring = private_keyring.unwrap_or_else(|| default_private_keyring_path(&output));
    if output == private_keyring {
        return Err(KeygenError::IdenticalPaths {
            location: std::panic::Location::caller(),
        });
    }
    if !force {
        if output.exists() {
            return Err(KeygenError::AlreadyExists {
                path: output.clone(),
                location: std::panic::Location::caller(),
            });
        }
        if private_keyring.exists() {
            return Err(KeygenError::AlreadyExists {
                path: private_keyring.clone(),
                location: std::panic::Location::caller(),
            });
        }
    }

    let user_id = format!("{name} <{email}>");
    output::status(format!("Generating OpenPGP key for {user_id}..."));

    let cert = keymaker_cert(user_id).with_context(Ctx::generate_key())?;
    let fingerprint = cert.fingerprint();
    let (public_keyring, private_keyring_contents) =
        armored_keyrings_for_cert(&cert).with_context(Ctx::serialize_keyrings())?;

    let public_keyring_text =
        std::str::from_utf8(&public_keyring).with_context(Ctx::public_keyring_utf8())?;
    let eligible_certs =
        keymaker_eligible_cert_count(public_keyring_text).with_context(Ctx::eligible_count())?;
    if eligible_certs != 1 {
        return Err(KeygenError::UnexpectedEligibleCount {
            count: eligible_certs,
            location: std::panic::Location::caller(),
        });
    }

    write_keyring(&output, &public_keyring, force, false)
        .with_context(Ctx::write_public_keyring(&output))?;
    write_keyring(&private_keyring, &private_keyring_contents, force, true)
        .with_context(Ctx::write_private_keyring(&private_keyring))?;

    output::success(format!("Wrote public keyring to {}", output.display()));
    output::status(format!("Fingerprint: {}", fingerprint));
    output::success(format!(
        "Wrote private keyring to {}",
        private_keyring.display()
    ));
    output::warning(PLAINTEXT_KEYGEN_WARNING);
    output::warning(format!(
        "Use the private keyring with: caution secret send-shard --keyring {}",
        private_keyring.display()
    ));

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum EncryptError {
    #[error("Failed to encrypt env file [{location}]")]
    EncryptEnvFile {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },
}

/// Encrypt env file values into `.caution/secrets/*.asc`.
pub(crate) fn encrypt(
    client: &ApiClient,
    keys: Vec<String>,
    env_file: PathBuf,
    bundle: PathBuf,
    secrets_dir: PathBuf,
    allow_legacy: bool,
) -> Result<(), EncryptError> {
    use EncryptErrorCtx as Ctx;

    encrypt_env_file(
        &env_file,
        &bundle,
        &secrets_dir,
        &keys,
        allow_legacy,
        Some(client),
    )
    .with_context(Ctx::encrypt_env_file())?;

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum RenameError {
    #[error("Failed to authenticate with Caution [{location}]")]
    EnsureAuthenticated {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to connect to server [{location}]")]
    ConnectPatch {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to rename quorum bundle ({status}): {message} [{location}]")]
    RenameFailed {
        status: reqwest::StatusCode,

        message: String,

        #[location]
        location: Location,
    },
}

/// Rename a quorum bundle.
pub async fn rename(client: &ApiClient, id: String, name: String) -> Result<(), RenameError> {
    use RenameErrorCtx as Ctx;

    let config = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::ensure_authenticated())?;

    let body = serde_json::json!({
        "name": name,
    });

    let response = client
        .signed_request(
            &config.session_id,
            &["/api/quorum-bundles/", &id].concat(),
            reqwest::Method::PATCH,
            serde_json::to_vec(&body).with_context(Ctx::connect_patch())?,
        )
        .await
        .with_context(Ctx::connect_patch())?;

    if response.status().is_success() {
        output::success(format!("Quorum bundle renamed to \"{}\"", name));
    } else {
        let status = response.status();
        let error = client.api_error_message(response).await;
        return Err(RenameError::RenameFailed {
            status,
            message: error,
            location: std::panic::Location::caller(),
        });
    }

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum LabelSetError {
    #[error("Failed to authenticate with Caution [{location}]")]
    EnsureAuthenticated {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to fetch quorum bundle {id} [{location}]")]
    FetchBundle {
        #[context(borrow = str)]
        id: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Invalid label format '{label}', expected key=value [{location}]")]
    InvalidLabel {
        label: String,

        #[location]
        location: Location,
    },

    #[error("Failed to connect to server [{location}]")]
    ConnectPatch {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to update labels ({status}): {message} [{location}]")]
    UpdateFailed {
        status: reqwest::StatusCode,

        message: String,

        #[location]
        location: Location,
    },
}

/// Set labels on a quorum bundle.
pub async fn label_set(
    client: &ApiClient,
    id: String,
    labels: Vec<String>,
) -> Result<(), LabelSetError> {
    use LabelSetErrorCtx as Ctx;

    let config = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::ensure_authenticated())?;

    // Get current bundle to read existing labels
    let bundle: serde_json::Value = client
        .get_protected_json(
            &config.session_id,
            &format!("/api/quorum-bundles/{}", id),
            "Failed to fetch quorum bundle",
        )
        .await
        .with_context(Ctx::fetch_bundle(&id))?;

    let mut current_labels = bundle
        .get("labels")
        .and_then(|l| l.as_object().cloned())
        .unwrap_or_default();

    // Merge new labels
    for label in &labels {
        let (k, v) = label
            .split_once('=')
            .ok_or_else(|| LabelSetError::InvalidLabel {
                label: label.clone(),
                location: std::panic::Location::caller(),
            })?;
        current_labels.insert(k.to_string(), serde_json::Value::String(v.to_string()));
    }

    let body = serde_json::json!({ "labels": current_labels });

    let response = client
        .signed_request(
            &config.session_id,
            &["/api/quorum-bundles/", &id].concat(),
            reqwest::Method::PATCH,
            serde_json::to_vec(&body).with_context(Ctx::connect_patch())?,
        )
        .await
        .with_context(Ctx::connect_patch())?;

    if response.status().is_success() {
        output::success("Labels updated successfully");
    } else {
        let status = response.status();
        let error = client.api_error_message(response).await;
        return Err(LabelSetError::UpdateFailed {
            status,
            message: error,
            location: std::panic::Location::caller(),
        });
    }

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum LabelRemoveError {
    #[error("Failed to authenticate with Caution [{location}]")]
    EnsureAuthenticated {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to fetch quorum bundle {id} [{location}]")]
    FetchBundle {
        #[context(borrow = str)]
        id: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to connect to server [{location}]")]
    ConnectPatch {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to remove labels ({status}): {message} [{location}]")]
    RemoveFailed {
        status: reqwest::StatusCode,

        message: String,

        #[location]
        location: Location,
    },
}

/// Remove labels from a quorum bundle.
pub async fn label_remove(
    client: &ApiClient,
    id: String,
    keys: Vec<String>,
) -> Result<(), LabelRemoveError> {
    use LabelRemoveErrorCtx as Ctx;

    let config = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::ensure_authenticated())?;

    // Get current bundle to read existing labels
    let bundle: serde_json::Value = client
        .get_protected_json(
            &config.session_id,
            &format!("/api/quorum-bundles/{}", id),
            "Failed to fetch quorum bundle",
        )
        .await
        .with_context(Ctx::fetch_bundle(&id))?;

    let mut current_labels = bundle
        .get("labels")
        .and_then(|l| l.as_object().cloned())
        .unwrap_or_default();

    for key in &keys {
        current_labels.remove(key);
    }

    let body = serde_json::json!({ "labels": current_labels });

    let response = client
        .signed_request(
            &config.session_id,
            &["/api/quorum-bundles/", &id].concat(),
            reqwest::Method::PATCH,
            serde_json::to_vec(&body).with_context(Ctx::connect_patch())?,
        )
        .await
        .with_context(Ctx::connect_patch())?;

    if response.status().is_success() {
        output::success("Labels removed successfully");
    } else {
        let status = response.status();
        let error = client.api_error_message(response).await;
        return Err(LabelRemoveError::RemoveFailed {
            status,
            message: error,
            location: std::panic::Location::caller(),
        });
    }

    Ok(())
}

#[derive(Debug, thiserror::Error, CtxError)]
pub enum SendShardError {
    #[error("Failed to fetch app [{location}]")]
    FetchApp {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to fetch current app [{location}]")]
    GetCurrentApp {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("App has no public IP. Is the enclave running? [{location}]")]
    NoPublicIp {
        #[location]
        location: Location,
    },

    #[error("Failed to authenticate with Caution [{location}]")]
    EnsureAuthenticated {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to fetch quorum bundles from Caution [{location}]")]
    FetchBundles {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "No quorum bundle found locally or on Caution. Retrieve the saved bundle for this app, then retry with --bundle <PATH>. No share was sent [{location}]"
    )]
    NoBundleFound {
        #[location]
        location: Location,
    },

    #[error("Your organization has multiple bundles. Please specify -d or --bundle [{location}]")]
    MultipleBundles {
        #[location]
        location: Location,
    },

    #[error("Bundle has no data field [{location}]")]
    MissingBundleData {
        #[location]
        location: Location,
    },

    #[error("Failed to create .caution/secrets/ [{location}]")]
    CreateSecretsDir {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to write bundle to {path} [{location}]")]
    WriteBundle {
        #[context(borrow = Path)]
        path: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Bundle file not found: {bundle_file} [{location}]")]
    BundleMissing {
        bundle_file: PathBuf,

        #[location]
        location: Location,
    },

    #[error(
        "Destination trust file not found: {}. Complete {} from the intended app checkout before retrying. No share was sent [{location}]",
        .path.display(), verify_command(.path)
    )]
    ReadTrustedHashes {
        #[context(borrow = Path)]
        path: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to read destination trust file {}. Check the path and file permissions. No share was sent [{location}]", .path.display())]
    UnreadableTrustedHashes {
        #[context(borrow = Path)]
        path: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Malformed destination trust file {}. Complete {} from the intended app checkout before retrying. No share was sent [{location}]", .trust_path.display(), verify_command(.trust_path))]
    ParseTrustedHashes {
        #[context(borrow = Path)]
        trust_path: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Destination trust file {} is missing a string pcr{pcr} value. Complete {} from the intended app checkout before retrying. No share was sent [{location}]", .trust_path.display(), verify_command(.trust_path))]
    MissingPcr {
        pcr: u8,

        trust_path: PathBuf,

        #[location]
        location: Location,
    },

    #[error("Destination trust file {} contains invalid pcr{pcr} hex. Complete {} from the intended app checkout before retrying. No share was sent [{location}]", .trust_path.display(), verify_command(.trust_path))]
    InvalidPcrHex {
        pcr: u8,

        #[context(borrow = Path)]
        trust_path: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to read bundle file: {bundle_file} [{location}]")]
    ReadBundleFile {
        #[context(borrow = Path)]
        bundle_file: PathBuf,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error(
        "Failed to parse or verify the quorum bundle, not the destination app. No share was sent [{location}]"
    )]
    ParseBundle {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Unable to select share holder [{location}]")]
    SelectHolder {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error(
        "Could not obtain destination attestation from {address}. Destination may still be starting. No share was sent. Wait a few seconds and retry. [{location}]"
    )]
    DestinationUnavailable {
        address: std::net::SocketAddr,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error(
        "Could not obtain destination attestation from {address}. No share was sent; check that the app is awaiting quorum shares and port 49504 is reachable (30-second connection/response timeout) [{location}]"
    )]
    DestinationAttestation {
        address: std::net::SocketAddr,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("Destination attestation verification failed at {address} against {}. No share was sent [{location}]", .trust_path.display())]
    DestinationVerification {
        address: std::net::SocketAddr,
        #[context(borrow = Path)]
        trust_path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("Destination PCR mismatch ({pcr}) at {address}: the app does not match {}. No share was sent. If you intended to change the deployment, complete {} from the intended app checkout before retrying. --recryptor-pcr-policy verifies the key service, not this app [{location}]", .trust_path.display(), verify_command(.trust_path))]
    DestinationPcrMismatch {
        address: std::net::SocketAddr,
        pcr: String,
        #[context(borrow = Path)]
        trust_path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error(
        "Connection closed during quorum unlocking; share acceptance was not confirmed. The application may already be unlocked; check its status before retrying [{location}]"
    )]
    ConnectionClosed {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("Invalid address: {address} [{location}]")]
    InvalidAddress {
        #[context(borrow = str)]
        address: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Failed to send shard to enclave at {address} [{location}]")]
    SendShard {
        #[context(borrow = str)]
        address: String,

        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Shard rejected by enclave: {reason} [{location}]")]
    ShardRejected {
        reason: String,

        #[location]
        location: Location,
    },

    #[error("Failed to fetch the deployment [{location}]")]
    FetchDeployment {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("Cannot release to the app's address [{location}]")]
    BareTarget {
        #[location]
        location: Location,

        #[source]
        source: BoxError,
    },

    #[error("deployment {deployment_id} has no reachable endpoint (status: {status}) [{location}]")]
    NoDeploymentEndpoint {
        deployment_id: String,
        status: String,

        #[location]
        location: Location,
    },

    #[error("cannot select the bundle for deployment {deployment_id}: {selection} [{location}]")]
    DeploymentBundle {
        deployment_id: String,
        selection: BundleSelection,

        #[location]
        location: Location,
    },
}

/// The canonical bundle hash the API records for deployments
/// (`cryptographic_bundles::canonical_hash`).
pub(crate) fn bundle_text_hash(text: &str) -> Option<String> {
    use keymaker_models::generate_quorum::GenerateQuorumResponse;
    let data: serde_json::Value = serde_json::from_str(text).ok()?;
    if data.get("format").is_some() {
        let bundle: locksmith::legacy::ImportedV0 = serde_json::from_value(data).ok()?;
        return bundle.content_hash().ok();
    }
    let response: GenerateQuorumResponse = serde_json::from_str(text).ok()?;
    unverified_content_hash(&response.data)
}

// For display and deployment selection only. This does not establish trust.
pub(crate) fn unverified_content_hash(
    bundle: &keymaker_models::generate_quorum::GenerateQuorumBundle,
) -> Option<String> {
    use keymaker_models::generate_quorum::{
        GenerateQuorumBundle, deterministic_bundle_hash, deterministic_bundle_hash_v2,
    };
    match bundle {
        GenerateQuorumBundle::V1(_) => deterministic_bundle_hash(bundle).ok().map(hex::encode),
        GenerateQuorumBundle::V2(v2) => Some(hex::encode(deterministic_bundle_hash_v2(v2))),
    }
}

// Keep duplicate fields intact until the selected envelope reaches its strict loader.
#[derive(serde::Deserialize)]
pub(crate) struct OrganizationBundle {
    bundle_hash: Option<String>,
    data: Option<Box<serde_json::value::RawValue>>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum ReleaseBundle {
    Explicit,
    Local,
    Org(String),
}

// No `#[source]` variant, so no `CtxError`: built directly, like `FetchDeploymentError::InvalidId`.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BundleSelection {
    #[error(
        "--bundle hashes to {found:?}, but the deployment was built with bundle {recorded} [{location}]"
    )]
    Mismatch {
        recorded: String,
        found: Option<String>,
        location: Location,
    },
    #[error(
        "downloaded bundle is invalid or does not match the deployment's bundle {recorded} [{location}]"
    )]
    DownloadMismatch {
        recorded: String,
        location: Location,
    },
    #[error("the deployment's source has no quorum bundle; pass --bundle [{location}]")]
    NotRecorded { location: Location },
    #[error(
        "no local or organization bundle matches the deployment's bundle {recorded} [{location}]"
    )]
    NotFound {
        recorded: String,
        location: Location,
    },
}

/// Bundle selection for `send-shard -d`. `explicit` and `local` carry each
/// bundle's canonical hash (`None`: unparseable). Only the bundle recorded at
/// the deployment's commit qualifies, never the organization's first bundle.
pub(crate) fn select_deployment_bundle(
    recorded: Option<&str>,
    explicit: Option<Option<&str>>,
    local: Option<Option<&str>>,
    org: &[OrganizationBundle],
) -> Result<ReleaseBundle, BundleSelection> {
    match (recorded, explicit) {
        (Some(recorded), Some(found)) if found != Some(recorded) => {
            Err(BundleSelection::Mismatch {
                recorded: recorded.to_string(),
                found: found.map(str::to_string),
                location: std::panic::Location::caller(),
            })
        }
        (_, Some(_)) => Ok(ReleaseBundle::Explicit),
        (None, None) => Err(BundleSelection::NotRecorded {
            location: std::panic::Location::caller(),
        }),
        (Some(recorded), None) => {
            if local == Some(Some(recorded)) {
                return Ok(ReleaseBundle::Local);
            }
            let row = org
                .iter()
                .find(|row| row.bundle_hash.as_deref() == Some(recorded))
                .ok_or_else(|| BundleSelection::NotFound {
                    recorded: recorded.to_string(),
                    location: std::panic::Location::caller(),
                })?;
            let data = row
                .data
                .as_deref()
                .filter(|data| bundle_text_hash(data.get()).as_deref() == Some(recorded))
                .ok_or_else(|| BundleSelection::DownloadMismatch {
                    recorded: recorded.to_string(),
                    location: std::panic::Location::caller(),
                })?;
            Ok(ReleaseBundle::Org(data.get().to_owned()))
        }
    }
}

/// The release destination, resolved once and held for the whole release.
pub(crate) struct ReleaseTarget {
    pub(crate) app_info: crate::App,
    pub(crate) public_ip: String,
    pub(crate) trust_path: PathBuf,
    pub(crate) deployment: Option<crate::apps::crud::DeploymentView>,
}

fn io_error_kinds<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> impl Iterator<Item = std::io::ErrorKind> + 'a {
    std::iter::successors(Some(error), |&e| e.source())
        .filter_map(|e| e.downcast_ref::<std::io::Error>().map(std::io::Error::kind))
}

fn connection_closed(kind: std::io::ErrorKind) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        kind,
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe
    )
}

fn transient_preflight_io(error: &(dyn std::error::Error + 'static)) -> bool {
    use std::io::ErrorKind::*;
    io_error_kinds(error)
        .any(|kind| connection_closed(kind) || matches!(kind, ConnectionRefused | TimedOut))
}

fn release_error(address: String, source: BoxError) -> SendShardError {
    if io_error_kinds(source.as_ref()).any(connection_closed) {
        SendShardError::ConnectionClosed {
            location: std::panic::Location::caller(),
            source,
        }
    } else {
        SendShardError::SendShard {
            address,
            location: std::panic::Location::caller(),
            source,
        }
    }
}

/// What to tell the user about the transport that carried an accepted share. Only a receiver built
/// before X-Wing gets a notice; the share still went through, over classical X25519.
fn transport_notice(transport: locksmith::transport::Transport) -> Option<&'static str> {
    use locksmith::transport::Transport;
    match transport {
        Transport::XWing => None,
        Transport::LegacyX25519 => Some(
            "warning: this receiver predates X-Wing; the share was sent over classical X25519. \
             Redeploy the application to get post-quantum transport.",
        ),
    }
}

/// The `-v` line naming the transport of an accepted share, so a holder can confirm X-Wing instead
/// of inferring it from a missing warning (an older CLI prints no warning either).
fn transport_label(transport: locksmith::transport::Transport) -> String {
    use locksmith::transport::{SUITE, Transport};
    match transport {
        Transport::XWing => format!("transport: X-Wing ({SUITE})"),
        Transport::LegacyX25519 => "transport: legacy X25519".to_owned(),
    }
}

fn share_acceptance_message(remaining: u8) -> String {
    match remaining {
        0 => "Quorum reconstructed successfully.".to_owned(),
        1 => "Share accepted. 1 more share required.".to_owned(),
        n => format!("Share accepted. {n} more shares required."),
    }
}

/// The deployment ID when `trust_path` is a per-deployment trust file
/// (`.caution/deployments/<id>/trusted_hashes.json`); `None` for the app-level file.
fn deployment_of_trust_path(trust_path: &Path) -> Option<&str> {
    let dir = trust_path.parent()?;
    (dir.parent()?.file_name()? == "deployments")
        .then(|| dir.file_name()?.to_str())
        .flatten()
}

/// The `verify` command that writes `trust_path`; bare `verify` cannot fix `-d`.
fn verify_command(trust_path: &Path) -> String {
    match deployment_of_trust_path(trust_path) {
        Some(id) => format!("`caution verify -d {id}`"),
        None => "`caution verify`".to_string(),
    }
}

fn verify_destination_attestation(
    address: std::net::SocketAddr,
    attestation: Vec<u8>,
    pcrs: std::collections::HashMap<u8, Vec<u8>>,
    nonce: &[u8],
    now: std::time::Duration,
    trust_path: &Path,
) -> Result<(), SendShardError> {
    use bootproof_sdk::format::{Error, VerifiableSignedAttestationFormat, nitro::Nitro};
    // Use the same live verifier as the external-PGP transport. The real release
    // still verifies its own fresh nonce and destination key on its own connection.
    Nitro::new(attestation, pcrs)
        .and_then(|proof| proof.verify(now, &nonce))
        .map(|_| ())
        .map_err(|source| match &source {
            Error::InvalidAAD(pcr) if matches!(pcr.as_ref(), "pcr 0" | "pcr 1" | "pcr 2") => {
                SendShardError::DestinationPcrMismatch {
                    address,
                    pcr: pcr.to_string(),
                    trust_path: trust_path.to_path_buf(),
                    location: std::panic::Location::caller(),
                    source: Box::new(source),
                }
            }
            _ => SendShardError::DestinationVerification {
                address,
                trust_path: trust_path.to_path_buf(),
                location: std::panic::Location::caller(),
                source: Box::new(source),
            },
        })
}

async fn preflight_destination(
    address: std::net::SocketAddr,
    pcrs: &std::collections::HashMap<u8, Vec<u8>>,
    trust_path: &Path,
) -> Result<(), SendShardError> {
    use SendShardErrorCtx as Ctx;
    use tokio::time::{Duration, Instant, sleep_until, timeout_at};

    // Only this read-only exchange is safe to repeat. Verification and the
    // holder's separate release connection must never be replayed here.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut backoff = Duration::from_millis(250);
    let (nonce, destination) = loop {
        let nonce = locksmith::release::random_nonce();
        let result = timeout_at(
            deadline,
            locksmith::release::crypto::Destination::connect(address, nonce.clone()),
        )
        .await
        .with_context(Ctx::destination_unavailable(address))?;
        let source = match result {
            Ok(destination) => break (nonce, destination),
            Err(source) if transient_preflight_io(&source) => source,
            Err(source) => return Err(source).with_context(Ctx::destination_attestation(address)),
        };

        // Preserve the last transport cause if another attempt won't fit.
        let next = Instant::now() + backoff;
        if next < deadline {
            sleep_until(next).await;
            if Instant::now() < deadline {
                backoff = (backoff * 2).min(Duration::from_secs(2));
                continue;
            }
        }
        return Err(source).with_context(Ctx::destination_unavailable(address));
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .with_context(Ctx::destination_verification(address, trust_path))?;
    verify_destination_attestation(
        address,
        destination.attestation,
        pcrs.clone(),
        nonce.as_bytes(),
        now,
        trust_path,
    )
}

fn local_quorum_bundle(root: &Path) -> Option<PathBuf> {
    [
        ".caution/quorum-bundle.json",
        ".caution/secrets/bundle.json",
    ]
    .into_iter()
    .map(|path| root.join(path))
    .find(|path| path.exists())
}

/// Send a shard to a running enclave's locksmith daemon.
pub async fn send_shard(
    client: &ApiClient,
    app: Option<String>,
    deployment: Option<String>,
    bundle_path: Option<PathBuf>,
    private_keyring: Option<PathBuf>,
    release_options: crate::share_release::Options,
) -> Result<(), SendShardError> {
    use SendShardErrorCtx as Ctx;

    // Resolve the destination: one exact deployment, or the app's address
    let target = match deployment.as_deref() {
        Some(selector) => {
            let deployment =
                crate::apps::crud::fetch_deployment(client, app.clone(), selector, false)
                    .await
                    .with_context(Ctx::fetch_deployment())?;
            // The current endpoint: the EIP once live, else the instance's own IP.
            let public_ip = deployment.public_ip.clone().ok_or_else(|| {
                SendShardError::NoDeploymentEndpoint {
                    deployment_id: deployment.id.clone(),
                    status: deployment.status.clone(),
                    location: std::panic::Location::caller(),
                }
            })?;
            let app_info = client
                .fetch_app(&deployment.app_id)
                .await
                .with_context(Ctx::fetch_app())?;
            ReleaseTarget {
                app_info,
                public_ip,
                // `fetch_deployment` canonicalized the ID it was asked for.
                trust_path: crate::verify::trusted_hashes_path(Some(&deployment.id)),
                deployment: Some(deployment),
            }
        }
        None => {
            let app_info = match app {
                Some(id) => client.fetch_app(&id).await.with_context(Ctx::fetch_app())?,
                None => client
                    .get_current_app()
                    .await
                    .with_context(Ctx::get_current_app())?,
            };
            crate::apps::crud::ensure_bare_target(client, &app_info)
                .await
                .with_context(Ctx::bare_target())?;
            let public_ip =
                app_info
                    .public_ip
                    .clone()
                    .ok_or_else(|| SendShardError::NoPublicIp {
                        location: std::panic::Location::caller(),
                    })?;
            ReleaseTarget {
                app_info,
                public_ip,
                trust_path: crate::verify::trusted_hashes_path(None),
                deployment: None,
            }
        }
    };

    // Keep downloaded bundles in memory until proof and pin checks have passed.
    let mut save_download = false;
    let bundle_text = match &target.deployment {
        None => {
            if let Some(bundle_file) = bundle_path.or_else(|| local_quorum_bundle(Path::new("."))) {
                if !bundle_file.exists() {
                    return Err(SendShardError::BundleMissing {
                        bundle_file,
                        location: std::panic::Location::caller(),
                    });
                }
                fs::read_to_string(&bundle_file)
                    .with_context(Ctx::read_bundle_file(&bundle_file))?
            } else {
                // Try to pull from Caution API
                output::status("No local bundle found, checking Caution...");
                let config = client
                    .ensure_authenticated()
                    .await
                    .with_context(Ctx::ensure_authenticated())?;

                let bundles: Vec<OrganizationBundle> = client
                    .get_protected_json(
                        &config.session_id,
                        "/api/quorum-bundles",
                        "Failed to fetch quorum bundles from Caution",
                    )
                    .await
                    .with_context(Ctx::fetch_bundles())?;

                let bundle = match bundles.as_slice() {
                    [] => {
                        return Err(SendShardError::NoBundleFound {
                            location: std::panic::Location::caller(),
                        });
                    }
                    [bundle] => bundle,
                    _ => {
                        return Err(SendShardError::MultipleBundles {
                            location: std::panic::Location::caller(),
                        });
                    }
                };
                let bundle_data =
                    bundle
                        .data
                        .as_deref()
                        .ok_or_else(|| SendShardError::MissingBundleData {
                            location: std::panic::Location::caller(),
                        })?;

                save_download = true;
                bundle_data.get().to_owned()
            }
        }
        Some(deployment) => {
            let read =
                |path: &Path| fs::read_to_string(path).with_context(Ctx::read_bundle_file(path));
            let explicit = bundle_path.as_deref().map(read).transpose()?;
            let local_path = local_quorum_bundle(Path::new("."));
            let local = local_path.as_deref().map(read).transpose()?;
            let local_matches = local.as_deref().and_then(bundle_text_hash).is_some()
                && local.as_deref().and_then(bundle_text_hash) == deployment.bundle_hash;
            // The organization's bundles are fetched only when no local file matches.
            let org: Vec<OrganizationBundle> = match (&deployment.bundle_hash, &explicit) {
                (Some(_), None) if !local_matches => {
                    let config = client
                        .ensure_authenticated()
                        .await
                        .with_context(Ctx::ensure_authenticated())?;
                    client
                        .get_protected_json(
                            &config.session_id,
                            "/api/quorum-bundles",
                            "Failed to fetch quorum bundles from Caution",
                        )
                        .await
                        .with_context(Ctx::fetch_bundles())?
                }
                _ => Vec::new(),
            };
            let explicit_hash = explicit.as_deref().map(bundle_text_hash);
            let local_hash = local.as_deref().map(bundle_text_hash);
            let selected = select_deployment_bundle(
                deployment.bundle_hash.as_deref(),
                explicit_hash.as_ref().map(Option::as_deref),
                local_hash.as_ref().map(Option::as_deref),
                &org,
            )
            .map_err(|selection| SendShardError::DeploymentBundle {
                deployment_id: deployment.id.clone(),
                selection,
                location: std::panic::Location::caller(),
            })?;
            match selected {
                // Returned only when that text exists.
                ReleaseBundle::Explicit => explicit.unwrap_or_default(),
                ReleaseBundle::Local => local.unwrap_or_default(),
                // Kept in memory: a deployment release never overwrites local files.
                ReleaseBundle::Org(data) => data,
            }
        }
    };

    // Load trusted hashes from a prior `caution verify`
    let hashes_path = &target.trust_path;
    let hashes_text = match fs::read_to_string(hashes_path) {
        Ok(text) => text,
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Err(source).with_context(Ctx::read_trusted_hashes(hashes_path));
        }
        Err(source) => {
            return Err(source).with_context(Ctx::unreadable_trusted_hashes(hashes_path));
        }
    };
    let hashes: serde_json::Value =
        serde_json::from_str(&hashes_text).with_context(Ctx::parse_trusted_hashes(hashes_path))?;

    let pcrs = std::collections::HashMap::from([
        (
            0u8,
            hex::decode(
                hashes["pcr0"]
                    .as_str()
                    .ok_or_else(|| SendShardError::MissingPcr {
                        pcr: 0,
                        trust_path: hashes_path.to_path_buf(),
                        location: std::panic::Location::caller(),
                    })?,
            )
            .with_context(Ctx::invalid_pcr_hex(0, hashes_path))?,
        ),
        (
            1u8,
            hex::decode(
                hashes["pcr1"]
                    .as_str()
                    .ok_or_else(|| SendShardError::MissingPcr {
                        pcr: 1,
                        trust_path: hashes_path.to_path_buf(),
                        location: std::panic::Location::caller(),
                    })?,
            )
            .with_context(Ctx::invalid_pcr_hex(1, hashes_path))?,
        ),
        (
            2u8,
            hex::decode(
                hashes["pcr2"]
                    .as_str()
                    .ok_or_else(|| SendShardError::MissingPcr {
                        pcr: 2,
                        trust_path: hashes_path.to_path_buf(),
                        location: std::panic::Location::caller(),
                    })?,
            )
            .with_context(Ctx::invalid_pcr_hex(2, hashes_path))?,
        ),
    ]);

    output::status(format!(
        "Loaded destination policy from {}",
        hashes_path.display()
    ));
    if let Some(verified_at) = hashes["verified_at"].as_str() {
        output::verbose(
            client.verbose,
            format!(
                "Recorded verification time: {} (stored metadata)",
                crate::share_release::terminal_label(verified_at)
            ),
        );
    }
    output::verbose(
        client.verbose,
        format!(
            "Destination PCR policy: {:?}",
            pcrs.iter()
                .map(|(i, value)| (*i, hex::encode(value)))
                .collect::<std::collections::BTreeMap<_, _>>()
        ),
    );

    // Parse the quorum bundle
    if !locksmith::legacy::is_imported_json(&bundle_text).with_context(Ctx::parse_bundle())? {
        crate::service_trust::ensure_keymaker(client, None)
            .await
            .with_context(Ctx::parse_bundle())?;
    }
    let (bundle, generation_time) = crate::quorum_legacy::load(
        &bundle_text,
        release_options.allow_legacy,
        None,
        Some(client),
    )
    .with_context(Ctx::parse_bundle())?;
    if save_download {
        let secrets_dir = PathBuf::from(".caution/secrets");
        fs::create_dir_all(&secrets_dir).with_context(Ctx::create_secrets_dir())?;
        let path = secrets_dir.join("bundle.json");
        fs::write(&path, &bundle_text).with_context(Ctx::write_bundle(&path))?;
        output::status(format!("Bundle saved to {}", path.display()));
    }
    let proof: serde_json::Value =
        serde_json::from_str(&bundle_text).with_context(Ctx::parse_bundle())?;
    let names = crate::share_release::holder_names(client, &proof).await;
    let view = bundle.recovery();
    if view.legacy {
        output::status(format!(
            "Legacy V0 — no Keymaker generation proof (--allow-legacy accepted)\nContent hash: {}",
            bundle.content_hash().with_context(Ctx::parse_bundle())?
        ));
    }
    let keys = view.keyring;
    let address_str = format!("{}:49504", target.public_ip);
    let address: std::net::SocketAddr = address_str
        .parse()
        .with_context(Ctx::invalid_address(&address_str))?;

    let select_holder = || {
        crate::share_release::select_holder(
            keys,
            release_options.holder.as_deref(),
            private_keyring.as_deref(),
            &names,
        )
        .with_context(Ctx::select_holder())
    };
    // Preserve useful offline input errors in scripts, but never prompt before
    // checking the destination. Neither branch accesses a smartcard or passkey.
    let selected = if std::io::stdin().is_terminal() {
        None
    } else {
        Some(select_holder()?)
    };
    output::status(format!(
        "Checking destination attestation at {address} against {}…",
        hashes_path.display()
    ));
    preflight_destination(address, &pcrs, hashes_path).await?;
    output::status(
        "Destination attestation verified. Release will verify a fresh connection again.",
    );
    let (holder, webauthn) = match selected {
        Some(holder) => holder,
        None => select_holder()?,
    };
    let holder_display = crate::share_release::holder_label(keys, &holder, webauthn, &names);
    output::verbose(client.verbose, format!("Holder certificate: {holder}"));

    let latest = bundle.recovery();
    let summary = crate::share_release::ReleaseSummary {
        application_id: target.app_info.id.clone(),
        application_name: target.app_info.resource_name,
        holder: holder_display,
        address,
        threshold: latest.threshold,
        holders: latest.max,
        method: match (webauthn, client.qr, private_keyring.is_some()) {
            (true, true, _) => "Browser passkey",
            (true, false, _) => "Native passkey",
            (false, _, true) => "Private-key file",
            (false, _, false) => "OpenPGP smartcard",
        },
        deployment: target
            .deployment
            .as_ref()
            .map(|d| crate::share_release::ReleaseDeployment {
                id: d.id.clone(),
                commit_sha: d.commit_sha.clone(),
            }),
    };
    output::verbose(
        client.verbose,
        format!(
            "Application ID: {}; bundle identity: {}",
            crate::share_release::terminal_label(&target.app_info.id),
            bundle
                .bundle_id()
                .map(hex::encode)
                .unwrap_or_else(|| "Legacy V0".into())
        ),
    );
    let status: Result<_, BoxError> = if webauthn {
        let proof = serde_json::from_str(&bundle_text).with_context(Ctx::parse_bundle())?;
        let measurements = pcrs.iter().map(|(&i, v)| (i, hex::encode(v))).collect();
        crate::share_release::recover(
            client,
            &release_options,
            proof,
            holder,
            summary,
            measurements,
            generation_time,
        )
        .await
        .map(|sent| (sent.response, sent.transport))
        .map_err(|error| Box::new(error) as BoxError)
    } else {
        summary.print(None);
        output::status("Connecting to the destination for attestation and share submission…");
        locksmith::client::send_selected_shard(
            address,
            pcrs,
            &bundle,
            private_keyring,
            Some(holder),
        )
        .await
        .map(|sent| (sent.response, sent.transport))
        .map_err(|error| Box::new(error) as BoxError)
    };
    let (status, transport) = status.map_err(|source| release_error(address_str, source))?;

    match status {
        locksmith::models::SendSignedEncryptedShardResponse::Accepted { remaining } => {
            output::success(share_acceptance_message(remaining));
            output::verbose(client.verbose, transport_label(transport));
            if let Some(notice) = transport_notice(transport) {
                output::warning(notice);
            }
        }
        locksmith::models::SendSignedEncryptedShardResponse::Rejected { reason } => {
            return Err(SendShardError::ShardRejected {
                reason,
                location: std::panic::Location::caller(),
            });
        }
    }

    Ok(())
}

#[cfg(test)]
#[path = "secrets_value_tests.rs"]
mod value_tests;

#[cfg(test)]
mod tests {
    #[test]
    fn imported_bundle_allows_unchanged_expired_recipient_only_with_opt_in() {
        let public_key = include_str!("../tests/fixtures/expired-v0-recipient.asc");
        let recipient = load_recipient_cert(public_key).unwrap();
        assert!(
            recipient
                .with_policy(&super::OpenPgpPolicy::new(), None)
                .unwrap()
                .alive()
                .is_err()
        );
        assert!(encrypt_secret_value(&Recipient::V1(recipient.clone()), b"secret").is_err());
        assert!(encrypt_secret_value(&Recipient::ImportedV0(recipient), b"secret").is_ok());
        let work = tempdir().unwrap();
        let env = work.path().join(".env");
        let bundle = work.path().join("bundle.json");
        let output = work.path().join("secrets");
        let mut imported: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/imported-v0.json")).unwrap();
        imported["original"]["public_key"] = serde_json::json!(public_key);
        let original = serde_json::to_vec(&imported).unwrap();
        std::fs::write(&bundle, &original).unwrap();
        std::fs::write(&env, "SECRET=legacy-expired-recipient\n").unwrap();
        assert!(encrypt_env_file(&env, &bundle, &output, &[], false, None).is_err());
        assert_eq!(
            encrypt_env_file(&env, &bundle, &output, &[], true, None).unwrap(),
            1
        );
        assert_eq!(std::fs::read(bundle).unwrap(), original);
    }

    #[test]
    fn legacy_encryption_still_rejects_revoked_recipients() {
        let (cert, revocation) = CertBuilder::new()
            .add_userid("revoked recipient")
            .add_storage_encryption_subkey()
            .generate()
            .unwrap();
        let (revoked, _) = cert.insert_packets([revocation]).unwrap();
        assert!(encrypt_secret_value(&Recipient::ImportedV0(revoked), b"secret").is_err());
    }

    #[test]
    fn default_release_prefers_imported_output_and_preserves_raw_source() {
        let work = tempdir().unwrap();
        let source = work.path().join(".caution/secrets/bundle.json");
        let imported = work.path().join(".caution/quorum-bundle.json");
        std::fs::create_dir_all(source.parent().unwrap()).unwrap();
        assert!(super::local_quorum_bundle(work.path()).is_none());
        std::fs::write(&source, "raw V0").unwrap();
        assert_eq!(
            super::local_quorum_bundle(work.path()),
            Some(source.clone())
        );
        std::fs::write(
            &imported,
            include_str!("../tests/fixtures/imported-v0.json"),
        )
        .unwrap();
        let selected = super::local_quorum_bundle(work.path()).unwrap();
        assert_eq!(selected, imported);
        assert!(
            crate::quorum_legacy::load(
                &std::fs::read_to_string(selected).unwrap(),
                true,
                None,
                None
            )
            .is_ok()
        );
        assert_eq!(std::fs::read_to_string(source).unwrap(), "raw V0");
    }

    #[test]
    fn imported_bundle_encryption_requires_acceptance_and_preserves_recipient() {
        let work = tempdir().unwrap();
        let env = work.path().join(".env");
        let bundle = work.path().join("bundle.json");
        let output = work.path().join("secrets");
        let text = include_str!("../tests/fixtures/imported-v0.json");
        std::fs::write(&env, "SECRET=legacy-test\n").unwrap();
        std::fs::write(&bundle, text).unwrap();
        assert!(encrypt_env_file(&env, &bundle, &output, &[], false, None).is_err());
        assert!(!output.exists());
        assert_eq!(
            encrypt_env_file(&env, &bundle, &output, &[], true, None).unwrap(),
            1
        );
        let legacy: serde_json::Value = serde_json::from_str(text).unwrap();
        let (loaded, _) = crate::quorum_legacy::load(text, true, None, None).unwrap();
        let Recipient::ImportedV0(recipient) = Recipient::from_bundle(&loaded).unwrap() else {
            panic!("expected legacy recipient")
        };
        assert_eq!(
            recipient,
            load_recipient_cert(legacy["original"]["public_key"].as_str().unwrap()).unwrap()
        );
        assert!(output.join("SECRET.asc").exists());
    }

    #[test]
    fn destination_preflight_distinguishes_pcr_mismatch_from_invalid_evidence() {
        let proof = include_bytes!("../tests/data/aws-test.cbor").to_vec();
        let pcr01 = hex::decode("ef093e4c1fd13878956589833c0e396b935cdf5ae45c1cc595e1a19a6da5812850f0ef3e77df918cb2a86d88ddf9cc03").unwrap();
        let pcr2 = hex::decode("21b9efbc184807662e966d34f390821309eeac6802309798826296bf3e8bec7c10edb30948c90ba67310f7b964fc500a").unwrap();
        let pcrs = std::collections::HashMap::from([(0, pcr01.clone()), (1, pcr01), (2, pcr2)]);
        let nonce = hex::decode("d041b23bce8678bbc7c174bd8494c4f9759386eec963ec69bfd45c1452b10636")
            .unwrap();
        let now = std::time::Duration::from_millis(1766509563435);
        let address = "127.0.0.1:49504".parse().unwrap();
        let trust = std::path::Path::new(".caution/trusted_hashes.json");
        assert!(
            super::verify_destination_attestation(
                address,
                proof.clone(),
                pcrs.clone(),
                &nonce,
                now,
                trust
            )
            .is_ok()
        );
        for pcr in 0..=2 {
            let mut wrong = pcrs.clone();
            wrong.insert(pcr, vec![0xff; 48]);
            let error = super::verify_destination_attestation(
                address,
                proof.clone(),
                wrong,
                &nonce,
                now,
                trust,
            )
            .unwrap_err();
            assert!(
                matches!(&error, super::SendShardError::DestinationPcrMismatch { pcr: name, .. } if name == &format!("pcr {pcr}"))
            );
            let message = error.to_string();
            assert!(message.contains(".caution/trusted_hashes.json"));
            assert!(message.contains("No share was sent"));
            assert!(message.contains("caution verify"));
        }
        let deployment_trust = std::path::Path::new(
            ".caution/deployments/2b7d4f6e-8a40-4c3e-9f1a-5d6c7b8a9e01/trusted_hashes.json",
        );
        let mut wrong = pcrs.clone();
        wrong.insert(0, vec![0xff; 48]);
        let error = super::verify_destination_attestation(
            address,
            proof.clone(),
            wrong,
            &nonce,
            now,
            deployment_trust,
        )
        .unwrap_err();
        let message = error.to_string();
        assert!(
            message
                .contains("deployments/2b7d4f6e-8a40-4c3e-9f1a-5d6c7b8a9e01/trusted_hashes.json")
        );
        assert!(!message.contains(".caution/trusted_hashes.json"));
        assert!(
            message
                .contains("complete `caution verify -d 2b7d4f6e-8a40-4c3e-9f1a-5d6c7b8a9e01` from")
        );
        let wrong_nonce = super::verify_destination_attestation(
            address,
            proof,
            pcrs.clone(),
            &[1; 32],
            now,
            trust,
        )
        .unwrap_err();
        assert!(matches!(
            wrong_nonce,
            super::SendShardError::DestinationVerification { .. }
        ));
        let malformed =
            super::verify_destination_attestation(address, vec![0; 64], pcrs, &nonce, now, trust)
                .unwrap_err();
        assert!(matches!(
            malformed,
            super::SendShardError::DestinationVerification { .. }
        ));
    }

    #[test]
    fn missing_trust_hint_names_the_verify_that_writes_that_file() {
        let read = |path: &str| {
            super::SendShardError::ReadTrustedHashes {
                path: path.into(),
                location: std::panic::Location::caller(),
                source: Box::new(std::io::Error::from(std::io::ErrorKind::NotFound)),
            }
            .to_string()
        };
        assert!(read(".caution/trusted_hashes.json").starts_with(
            "Destination trust file not found: .caution/trusted_hashes.json. Complete `caution verify` from the intended app checkout before retrying. No share was sent ["
        ));
        let id = "2b7d4f6e-8a40-4c3e-9f1a-5d6c7b8a9e01";
        let message = read(&format!(".caution/deployments/{id}/trusted_hashes.json"));
        assert!(message.starts_with(&format!(
            "Destination trust file not found: .caution/deployments/{id}/trusted_hashes.json. Complete `caution verify -d {id}` from the intended app checkout before retrying. No share was sent ["
        )));
    }

    const STARTING: &str =
        "Destination may still be starting. No share was sent. Wait a few seconds and retry.";

    async fn receive_attestation_request(
        listener: &tokio::net::TcpListener,
    ) -> (tokio::net::TcpStream, String) {
        use sha2::{Digest, Sha256};
        use tokio::io::AsyncReadExt;
        let (mut stream, _) =
            tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept())
                .await
                .unwrap()
                .unwrap();
        let length = stream.read_u32().await.unwrap();
        assert!((32..=4096).contains(&length));
        let mut frame = vec![0; length as usize];
        stream.read_exact(&mut frame).await.unwrap();
        assert_eq!(&frame[..32], &Sha256::digest(&frame[32..])[..]);
        let request: locksmith::models::GeneratePublicKeyRequest =
            serde_json::from_slice(&frame[32..]).unwrap();
        assert_eq!(hex::decode(&request.nonce).unwrap().len(), 32);
        (stream, request.nonce)
    }

    #[test]
    fn destination_preflight_retries_only_transient_io() {
        use std::io::{Error, ErrorKind::*};
        for kind in [
            ConnectionRefused,
            ConnectionReset,
            ConnectionAborted,
            BrokenPipe,
            UnexpectedEof,
            TimedOut,
        ] {
            assert!(super::transient_preflight_io(&Error::from(kind)));
        }
        for kind in [InvalidData, PermissionDenied, Other] {
            let error = Error::new(kind, "connection refused: unexpected end of file");
            assert!(!super::transient_preflight_io(&error));
        }
    }

    #[test]
    fn malformed_trust_hints_name_the_path_and_matching_verify_command() {
        use super::SendShardError;

        for path in [
            std::path::Path::new(".caution/trusted_hashes.json"),
            std::path::Path::new(".caution/deployments/test-deployment/trusted_hashes.json"),
        ] {
            let errors = [
                SendShardError::ParseTrustedHashes {
                    trust_path: path.into(),
                    location: std::panic::Location::caller(),
                    source: Box::new(serde_json::from_str::<serde_json::Value>("{").unwrap_err()),
                },
                SendShardError::MissingPcr {
                    pcr: 1,
                    trust_path: path.into(),
                    location: std::panic::Location::caller(),
                },
                SendShardError::InvalidPcrHex {
                    pcr: 2,
                    trust_path: path.into(),
                    location: std::panic::Location::caller(),
                    source: Box::new(hex::decode("invalid").unwrap_err()),
                },
            ];
            for error in errors {
                let message = error.to_string();
                assert!(message.contains(&path.display().to_string()), "{message}");
                assert!(message.contains(&super::verify_command(path)), "{message}");
                assert!(message.contains("No share was sent"), "{message}");
            }
        }
    }

    #[test]
    fn bundle_failure_is_not_reported_as_destination_verification() {
        let message = super::SendShardError::ParseBundle {
            location: std::panic::Location::caller(),
            source: Box::new(std::io::Error::other("bundle verification failed")),
        }
        .to_string();
        assert!(message.contains("parse or verify the quorum bundle"));
        assert!(message.contains("not the destination app"));
        assert!(!message.contains("caution verify"));
    }

    #[tokio::test]
    async fn destination_preflight_eof_is_not_ambiguous_share_acceptance() {
        use dterror::ResultExt;
        use std::error::Error;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let start = tokio::time::Instant::now();
        let receiver = tokio::spawn(async move {
            let (first, nonce) = receive_attestation_request(&listener).await;
            drop(first);
            let (_second, next_nonce) = receive_attestation_request(&listener).await;
            assert_ne!(nonce, next_nonce);
            // Leave less than one backoff before EOF, so this is the last attempt.
            tokio::time::pause();
            tokio::time::advance(std::time::Duration::from_millis(29_750) - start.elapsed()).await;
            tokio::time::resume();
        });
        let error: crate::RunError = super::preflight_destination(
            address,
            &Default::default(),
            std::path::Path::new(".caution/trusted_hashes.json"),
        )
        .await
        .with_context(crate::RunErrorCtx::command_dispatch())
        .unwrap_err();
        assert!(matches!(error, crate::RunError::CommandDispatch { .. }));
        let preflight = error.source().unwrap();
        assert!(preflight.to_string().contains(STARTING), "{preflight}");
        assert!(!preflight.to_string().contains("check its status"));
        let cause = preflight.source().unwrap();
        assert!(cause.is::<locksmith::release::Error>());
        assert_eq!(
            super::io_error_kinds(cause).next(),
            Some(std::io::ErrorKind::UnexpectedEof)
        );
        receiver.await.unwrap();
    }

    #[tokio::test]
    async fn destination_preflight_retries_share_one_deadline() {
        use std::error::Error;
        use tokio::time::{Duration, Instant};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let start = Instant::now();
        let receiver = tokio::spawn(async move {
            let (first, _) = receive_attestation_request(&listener).await;
            // Only pause once connected. Tokio auto-advances past pending socket I/O.
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(20)).await;
            tokio::time::resume();
            drop(first);
            let (_second, _) = receive_attestation_request(&listener).await;
            tokio::time::pause();
            std::future::pending::<()>().await;
        });
        let error = super::preflight_destination(
            address,
            &Default::default(),
            std::path::Path::new(".caution/trusted_hashes.json"),
        )
        .await
        .unwrap_err();
        receiver.abort();
        assert!(error.to_string().contains(STARTING), "{error}");
        assert!(error.source().unwrap().is::<tokio::time::error::Elapsed>());
        assert_eq!(start.elapsed().as_secs(), 30);
    }

    #[tokio::test]
    async fn destination_preflight_stops_on_malformed_reply_or_invalid_evidence() {
        use sha2::{Digest, Sha256};
        use tokio::io::AsyncWriteExt;
        for (payload, decoded) in [
            ("unexpected end of file", false),
            (r#"{"attestation":[0]}"#, true),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let receiver = tokio::spawn(async move {
                if decoded {
                    // A fresh connection after startup reaches verification exactly once.
                    drop(receive_attestation_request(&listener).await);
                }
                let (mut stream, _) = receive_attestation_request(&listener).await;
                stream.write_u32(32 + payload.len() as u32).await.unwrap();
                stream.write_all(&Sha256::digest(payload)).await.unwrap();
                stream.write_all(payload.as_bytes()).await.unwrap();
                // Shut down the listener so a retry would fail with connection refused.
            });
            let error = super::preflight_destination(
                address,
                &Default::default(),
                std::path::Path::new(".caution/trusted_hashes.json"),
            )
            .await
            .unwrap_err();
            receiver.await.unwrap();
            assert!(!error.to_string().contains(STARTING));
            assert!(match error {
                super::SendShardError::DestinationVerification { .. } => decoded,
                super::SendShardError::DestinationAttestation { .. } => !decoded,
                _ => false,
            });
        }
    }

    #[test]
    fn share_results_distinguish_acceptance_from_reconstruction() {
        assert_eq!(
            super::share_acceptance_message(0),
            "Quorum reconstructed successfully."
        );
        assert_eq!(
            super::share_acceptance_message(1),
            "Share accepted. 1 more share required."
        );
        assert_eq!(
            super::share_acceptance_message(2),
            "Share accepted. 2 more shares required."
        );
        let io = std::io::Error::other("unexpected end of file");
        assert!(
            !super::io_error_kinds(&io).any(super::connection_closed),
            "do not classify errors by their text"
        );
        let selected = super::SendShardError::SelectHolder {
            location: std::panic::Location::caller(),
            source: Box::new(io),
        };
        assert!(
            selected
                .to_string()
                .contains("Unable to select share holder")
        );
        assert!(!selected.to_string().contains("parse bundle"));
    }

    #[tokio::test]
    async fn destination_eof_is_detected_through_real_locksmith_error_chain() {
        use keymaker_models::generate_quorum::v1;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let receiver = tokio::spawn(async move {
            tokio::time::timeout(
                std::time::Duration::from_secs(10),
                receive_attestation_request(&listener),
            )
            .await
            .unwrap();
            // Close after the client's attestation request, before any share is sent.
        });
        // Locksmith decrypts the share before connecting, so the bundle and key must be real.
        use keyfork_shard::{Format, openpgp::OpenPGP};
        let (holder, _) = CertBuilder::new()
            .set_creation_time(std::time::SystemTime::now() - std::time::Duration::from_secs(120))
            .add_userid("destination eof holder")
            .add_signing_subkey()
            .add_storage_encryption_subkey()
            .generate()
            .unwrap();
        let mut shardfile = Vec::new();
        OpenPGP
            .shard_and_encrypt(
                1,
                1,
                &[7; 32],
                std::slice::from_ref(&holder),
                &mut shardfile,
            )
            .unwrap();
        let bundle = v1::GenerateQuorumResponse {
            bundle_id: [0; 16],
            label: Default::default(),
            keyring: vec![v1::Key::OpenPGP {
                cert: String::from_utf8(holder.armored().to_vec().unwrap()).unwrap(),
            }],
            threshold: 1,
            max: 1,
            shardfile: String::from_utf8(shardfile).unwrap(),
            public_key: String::new(),
        };
        let work = tempdir().unwrap();
        let private_key = work.path().join("holder.asc");
        std::fs::write(&private_key, holder.as_tsk().armored().to_vec().unwrap()).unwrap();
        let error = locksmith::client::send_selected_shard(
            address,
            Default::default(),
            &bundle,
            Some(private_key),
            None,
        )
        .await
        .unwrap_err();
        let error = super::release_error(address.to_string(), Box::new(error));
        assert!(matches!(
            error,
            super::SendShardError::ConnectionClosed { .. }
        ));
        let warning = error.to_string();
        assert!(warning.contains("check its status before retrying"));
        assert!(!warning.contains("No share was sent"));
        receiver.await.unwrap();
    }

    use super::openpgp;
    use super::{
        Recipient, encrypt_env_file, encrypt_secret_value, keymaker_cert_eligibility,
        load_recipient_cert, parse_env_assignments, resolve_quorum_parameters,
    };
    use openpgp::cert::prelude::*;
    use openpgp::serialize::SerializeInto;
    use tempfile::tempdir;

    fn test_public_key() -> String {
        let (cert, _revocation) = CertBuilder::new()
            .add_userid("test@example.org")
            .add_storage_encryption_subkey()
            .generate()
            .unwrap();

        String::from_utf8(cert.armored().to_vec().unwrap()).unwrap()
    }

    #[test]
    fn parse_env_assignments_supports_export_and_matching_quotes() {
        let assignments = parse_env_assignments(
            "\
# comment\n\
export FOO=\"bar\"\n\
BAR='baz'\n\
EMPTY=\n\
INLINE=\"value # preserved\"\n\
BAD-KEY=no\n\
SPACED =no\n\
PADDED = \" spaced \" \n\
ESCAPED=\"say \\\"hi\\\"\"\n\
COMMENTED=\"bar\" # trailing comment\n\
export MISSING_EQUALS\n",
        );

        let pairs: Vec<_> = assignments
            .iter()
            .map(|assignment| (assignment.key.as_str(), assignment.value.as_str()))
            .collect();

        assert_eq!(
            pairs,
            vec![
                ("FOO", "bar"),
                ("BAR", "baz"),
                ("EMPTY", ""),
                ("INLINE", "value # preserved"),
                ("SPACED", "no"),
                ("PADDED", " spaced "),
                ("ESCAPED", "say \"hi\""),
                ("COMMENTED", "bar"),
            ]
        );
    }

    #[test]
    fn encrypt_secret_value_outputs_armored_pgp_message() {
        let public_key = test_public_key();
        let recipient = load_recipient_cert(&public_key).unwrap();
        let encrypted = encrypt_secret_value(&Recipient::V1(recipient), b"super-secret").unwrap();

        assert!(encrypted.starts_with("-----BEGIN PGP MESSAGE-----"));
        assert!(encrypted.contains("-----END PGP MESSAGE-----"));
    }

    #[test]
    fn encrypt_env_file_distinguishes_missing_and_unreadable_inputs() {
        use super::EncryptEnvFileError;

        let work = tempdir().unwrap();
        let env = work.path().join("custom.env");
        let bundle = work.path().join("custom-bundle.json");
        let output = work.path().join("secrets");
        let encrypt = || encrypt_env_file(&env, &bundle, &output, &[], false, None);

        let missing_env = encrypt().unwrap_err();
        assert!(matches!(
            missing_env,
            EncryptEnvFileError::MissingEnvFile { .. }
        ));
        assert!(
            missing_env
                .to_string()
                .contains("caution secret encrypt --env-file /path/to/secrets")
        );
        assert!(missing_env.to_string().contains(&env.display().to_string()));

        std::fs::write(&env, "TOKEN=value\n").unwrap();
        let missing_bundle = encrypt().unwrap_err();
        assert!(matches!(
            missing_bundle,
            EncryptEnvFileError::MissingBundleFile { .. }
        ));
        assert!(missing_bundle.to_string().contains("--bundle <PATH>"));
        assert!(missing_bundle.to_string().contains("caution secret init"));
        assert!(
            missing_bundle
                .to_string()
                .contains(&bundle.display().to_string())
        );

        std::fs::create_dir(&bundle).unwrap();
        assert!(matches!(
            encrypt().unwrap_err(),
            EncryptEnvFileError::ReadBundleFile { .. }
        ));
        std::fs::remove_dir(&bundle).unwrap();
        std::fs::write(&bundle, [0xff]).unwrap();
        assert!(matches!(
            encrypt().unwrap_err(),
            EncryptEnvFileError::ReadBundleFile { .. }
        ));

        std::fs::remove_file(&env).unwrap();
        std::fs::create_dir(&env).unwrap();
        assert!(matches!(
            encrypt().unwrap_err(),
            EncryptEnvFileError::ReadEnvFile { .. }
        ));
        std::fs::remove_dir(&env).unwrap();
        std::fs::write(&env, [0xff]).unwrap();
        assert!(matches!(
            encrypt().unwrap_err(),
            EncryptEnvFileError::ReadEnvFile { .. }
        ));
        assert!(!output.exists());
    }

    #[test]
    fn encrypt_env_file_rejects_unverified_bundle() {
        let work_dir = tempdir().unwrap();
        let caution_dir = work_dir.path().join(".caution");
        let env_file = work_dir.path().join(".env");
        let bundle_file = caution_dir.join("quorum-bundle.json");
        let secrets_dir = caution_dir.join("secrets");

        std::fs::create_dir_all(&caution_dir).unwrap();
        std::fs::write(
            &env_file,
            "\
FOO=bar\n\
EMPTY=\n\
export QUOTED=\"baz\"\n\
UNREQUESTED=nope\n",
        )
        .unwrap();

        std::fs::write(&bundle_file, r#"{"data":{},"necroproof":[]}"#).unwrap();
        assert!(
            encrypt_env_file(
                &env_file,
                &bundle_file,
                &secrets_dir,
                &["FOO".to_string(), "QUOTED".to_string()],
                false,
                None,
            )
            .is_err()
        );
        assert!(!secrets_dir.join("FOO.asc").exists());
    }

    #[test]
    fn resolve_quorum_parameters_infers_max_from_keyring() {
        assert_eq!(resolve_quorum_parameters(None, None, 10).unwrap(), (1, 10));
    }

    #[test]
    fn resolve_quorum_parameters_enforces_keymaker_holder_limit() {
        assert!(resolve_quorum_parameters(None, None, 0).is_err());
        assert_eq!(
            resolve_quorum_parameters(Some(254), None, 254).unwrap(),
            (254, 254)
        );
        for count in [255, 256] {
            let error = resolve_quorum_parameters(None, None, count).unwrap_err();
            assert!(matches!(
                error,
                super::ResolveQuorumParametersError::TooManyCerts { .. }
            ));
            assert!(error.to_string().contains("more than 254"));
        }
        assert!(resolve_quorum_parameters(Some(255), Some(255), 255).is_err());
    }

    #[test]
    fn resolve_quorum_parameters_rejects_mismatched_max() {
        let err = resolve_quorum_parameters(Some(2), Some(4), 10).unwrap_err();

        assert!(
            err.to_string().contains("--max (4) must match"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resolve_quorum_parameters_rejects_threshold_above_max() {
        let err = resolve_quorum_parameters(Some(11), Some(10), 10).unwrap_err();

        assert!(
            err.to_string()
                .contains("--threshold must be between 1 and --max"),
            "unexpected error: {err}"
        );
    }

    fn cert_armor(builder: CertBuilder) -> String {
        let (cert, _revocation) = builder.generate().unwrap();
        String::from_utf8(cert.armored().to_vec().unwrap()).unwrap()
    }

    // A3: a cert carrying all three subkeys is Keymaker-eligible.
    #[test]
    fn cert_eligibility_accepts_full_cert() {
        let keyring = cert_armor(
            CertBuilder::new()
                .add_userid("alice@example.org")
                .add_signing_subkey()
                .add_authentication_subkey()
                .add_storage_encryption_subkey(),
        );

        let certs = keymaker_cert_eligibility(&keyring).unwrap();
        assert_eq!(certs.len(), 1);
        assert!(certs[0].is_eligible());
    }

    // A3: a default-style cert without an authentication subkey is ineligible.
    #[test]
    fn cert_eligibility_rejects_missing_authentication_subkey() {
        let keyring = cert_armor(
            CertBuilder::new()
                .add_userid("bob@example.org")
                .add_signing_subkey()
                .add_storage_encryption_subkey(),
        );

        let certs = keymaker_cert_eligibility(&keyring).unwrap();
        assert_eq!(certs.len(), 1);
        assert!(!certs[0].is_eligible());
    }
}

#[cfg(test)]
#[path = "send_shard_tests.rs"]
mod send_shard_tests;
