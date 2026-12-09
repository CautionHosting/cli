// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use std::collections::BTreeSet;

use dterror::ResultExt;
use serde::{Deserialize, Serialize};

use crate::{ConfigurationFile, E2eMode, PortSpec, Provider, validate_aws_id};

/// Opt-in AWS private ingress. Security groups remain customer-owned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateIngressConfig {
    /// Existing EKS/client security groups allowed to reach the private listener.
    pub allowed_security_group_ids: Vec<String>,
    /// Existing CLI/CI security groups allowed to verify deployment candidates.
    pub verifier_security_group_ids: Vec<String>,
}

/// Per-role bound that leaves room for the generated management ingress rules.
pub const MAX_PRIVATE_INGRESS_SECURITY_GROUPS: usize = 10;

/// A private configuration is rejected rather than silently exposing extra listeners.
#[non_exhaustive]
#[derive(Debug, thiserror::Error, dterror::CtxError)]
pub enum PrivateIngressError {
    #[error("invalid private ingress: {reason} [{location}]")]
    Invalid {
        reason: &'static str,
        location: dterror::Location,
    },
    #[error("invalid AWS security group in private_ingress.{field} [{location}]")]
    SecurityGroup {
        field: &'static str,
        #[location]
        location: dterror::Location,
        #[source]
        source: dterror::BoxError,
    },
}

#[tracing::instrument(skip_all, err)]
pub(crate) fn validate(config: &ConfigurationFile) -> Result<(), PrivateIngressError> {
    use PrivateIngressErrorCtx as Ctx;

    let Some(Provider::Aws(aws)) = config.caution.as_ref().and_then(|c| c.provider.as_ref()) else {
        return Ok(());
    };
    let Some(private) = &aws.private_ingress else {
        return Ok(());
    };
    let invalid = |reason| PrivateIngressError::Invalid {
        reason,
        location: std::panic::Location::caller(),
    };
    if aws.vpc_id.is_none() || aws.subnet_ids.as_ref().is_none_or(Vec::is_empty) {
        return Err(invalid(
            "explicit existing vpc_id and nonempty subnet_ids are required",
        ));
    }
    if aws.security_group_id.is_some() {
        return Err(invalid("security_group_id override is not supported"));
    }
    for (field, groups) in [
        (
            "allowed_security_group_ids",
            &private.allowed_security_group_ids,
        ),
        (
            "verifier_security_group_ids",
            &private.verifier_security_group_ids,
        ),
    ] {
        if groups.is_empty() || groups.len() > MAX_PRIVATE_INGRESS_SECURITY_GROUPS {
            return Err(invalid(
                "each security group list must contain between 1 and 10 IDs",
            ));
        }
        let mut seen = BTreeSet::new();
        for id in groups {
            validate_aws_id("sg", id).with_context(Ctx::security_group(field))?;
            if !seen.insert(id) {
                return Err(invalid(
                    "duplicate security group IDs are not allowed within a list",
                ));
            }
        }
    }
    let Some(enclaves) = config
        .enclave
        .as_ref()
        .filter(|enclaves| !enclaves.is_empty())
    else {
        return Err(invalid(
            "an HTTP enclave using STEVE encryption is required",
        ));
    };
    for enclave in enclaves.values() {
        let network = enclave
            .network
            .as_ref()
            .ok_or_else(|| invalid("HTTP with STEVE encryption is required"))?;
        let http = network
            .http
            .as_ref()
            .ok_or_else(|| invalid("HTTP with STEVE encryption is required"))?;
        let e2e = http
            .e2e_encryption
            .as_ref()
            .ok_or_else(|| invalid("HTTP with STEVE encryption is required"))?;
        if e2e.effective_mode() != Some(E2eMode::Steve) {
            return Err(invalid("STEVE encryption is required"));
        }
        if http.domain.is_some() {
            return Err(invalid(
                "http.domain is not supported for private STEVE ingress",
            ));
        }
        if e2e.allow_plaintext_fallback() {
            return Err(invalid("allow_plaintext_fallback must not be true"));
        }
        for rule in &network.ingress {
            let only_http = match rule.port_spec {
                Some(PortSpec::Exact { port }) => port == http.port,
                Some(PortSpec::FromTo {
                    start_port,
                    end_port,
                }) => start_port == http.port && end_port == http.port,
                None => false,
            };
            if !only_http {
                return Err(invalid(
                    "raw network ingress is not supported; only the HTTP upstream port may be declared",
                ));
            }
        }
    }
    Ok(())
}
