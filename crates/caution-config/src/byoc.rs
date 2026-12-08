//! Version metadata for provisioner credential handoffs.
//!
//! Legacy handoffs omit `schema_version` and are version 1. Metadata can be
//! deserialized directly from a borrowed [`serde_json::Value`] without copying
//! the credential fields. Unknown fields remain available to the caller.

use serde::{Deserialize, Deserializer, Serialize};

const INVALID_SCHEMA_VERSION: &str =
    "unsupported credential handoff schema_version: expected integer 1";

/// A supported numeric credential handoff version.
///
/// Only integer `1` is supported. Explicit nulls, other types, and unsupported
/// integers are rejected with a fixed message that never includes input values.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct HandoffVersion(u8);

impl HandoffVersion {
    /// The legacy provisioner credential format, also used when the field is absent.
    pub const V1: Self = Self(1);
}

impl Default for HandoffVersion {
    fn default() -> Self {
        Self::V1
    }
}

impl<'de> Deserialize<'de> for HandoffVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let version = u64::deserialize(deserializer)
            .map_err(|_| serde::de::Error::custom(INVALID_SCHEMA_VERSION))?;
        match version {
            1 => Ok(Self::V1),
            _ => Err(serde::de::Error::custom(INVALID_SCHEMA_VERSION)),
        }
    }
}

/// Non-secret metadata that can be checked before importing credential fields.
///
/// Use `HandoffMetadata::deserialize(&value)` with [`serde::Deserialize`] in
/// scope to validate an existing JSON value without cloning its credentials.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize)]
pub struct HandoffMetadata {
    /// Omitted versions retain compatibility with legacy version 1 handoffs.
    #[serde(default)]
    pub schema_version: HandoffVersion,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_and_explicit_v1_metadata_accept_borrowed_credentials() {
        for value in [
            json!({"aws_secret_access_key": "secret"}),
            json!({"schema_version": 1, "aws_secret_access_key": "secret"}),
        ] {
            let metadata = HandoffMetadata::deserialize(&value).unwrap();
            assert_eq!(metadata.schema_version, HandoffVersion::V1);
            assert_eq!(value["aws_secret_access_key"], "secret");
            assert!(!format!("{metadata:?}").contains("secret"));
        }
        assert_eq!(serde_json::to_value(HandoffVersion::V1).unwrap(), 1);
        assert_eq!(HandoffVersion::default(), HandoffVersion::V1);
    }

    #[test]
    fn explicit_invalid_versions_have_fixed_redacted_errors() {
        for version in [
            json!(null),
            json!("secret-schema-value"),
            json!(true),
            json!(false),
            json!(0),
            json!(2),
            json!(-1),
            json!(1.0),
            json!(["secret-schema-value"]),
            json!({"secret-schema-value": "secret-schema-value"}),
        ] {
            let value = json!({
                "schema_version": version,
                "aws_secret_access_key": "secret-key-value"
            });
            let error = HandoffMetadata::deserialize(&value).unwrap_err();
            assert_eq!(error.to_string(), INVALID_SCHEMA_VERSION);
            assert!(!format!("{error:?}").contains("secret"));
        }
    }

    #[test]
    fn direct_version_deserialization_rejects_non_integer_json_tokens() {
        for input in ["null", "\"secret\"", "true", "0", "2", "-1", "1.0", "1e0"] {
            let error = serde_json::from_str::<HandoffVersion>(input).unwrap_err();
            assert!(error.to_string().starts_with(INVALID_SCHEMA_VERSION));
            assert!(!format!("{error:?}").contains("secret"));
        }
    }
}
