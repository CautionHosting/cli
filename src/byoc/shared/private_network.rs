// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use super::*;

/// Customer-owned immutable placement. Subnet ordering is part of the contract.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct PrivateNetwork {
    pub(super) vpc_id: String,
    pub(super) subnet_ids: Vec<String>,
}

impl PrivateNetwork {
    pub(super) fn validate(&self) -> Result<(), SharedInitError> {
        let valid_id = |id: &str, prefix: &str| {
            id.strip_prefix(prefix).is_some_and(|suffix| {
                matches!(suffix.len(), 8 | 17)
                    && suffix
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        };
        let unique: std::collections::BTreeSet<_> = self.subnet_ids.iter().collect();
        if !valid_id(&self.vpc_id, "vpc-")
            || self.subnet_ids.is_empty()
            || self.subnet_ids.len() > 16
            || unique.len() != self.subnet_ids.len()
            || !self.subnet_ids.iter().all(|id| valid_id(id, "subnet-"))
        {
            return Err(refused(
                "Private placement requires a valid VPC ID and 1–16 unique subnet IDs",
            ));
        }
        Ok(())
    }
}

/// Read immutable placement from the source checkout, never the build cache.
#[tracing::instrument(skip_all, err)]
pub(super) fn requested(
    source_directory: &Path,
    options: &ByocInitOptions,
) -> Result<(Option<PrivateNetwork>, Option<String>), SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    let hcl = match fs::read_to_string(source_directory.join("caution.hcl")) {
        Ok(hcl) => Some(hcl),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(Ctx::operation("read private placement configuration"));
        }
    };
    let config = hcl
        .as_deref()
        .map(caution_config::ConfigurationFile::from_str)
        .transpose();
    // Discovery must not impose private configuration validation on public init.
    // An explicit private request still reports the complete parse error.
    let config = match config {
        Ok(config) => config,
        Err(_) if !options.private_network => return Ok((None, None)),
        Err(error) => {
            return Err(error)
                .with_context(Ctx::operation("parse private placement configuration"));
        }
    };
    let aws = config
        .as_ref()
        .and_then(|config| config.caution.as_ref())
        .and_then(|caution| caution.provider.as_ref())
        .map(|provider| match provider {
            caution_config::Provider::Aws(aws) => aws,
        });
    let configured = aws.filter(|aws| aws.private_ingress.is_some());
    if !options.private_network && configured.is_none() {
        return Ok((None, None));
    }
    if configured.is_none() {
        return Err(refused(
            "Private onboarding requires an existing caution.hcl with private_ingress, explicit vpc_id and subnet_ids, and HTTP with STEVE encryption; private flags alone cannot generate this configuration",
        ));
    }
    let vpc_id = options.vpc.vpc_id.as_ref().or_else(|| configured.and_then(|aws| aws.vpc_id.as_ref()))
        .ok_or_else(|| refused("Private onboarding requires explicit vpc_id and subnet_ids in caution.hcl or --vpc-id and --subnet-ids"))?;
    let subnet_ids = options.vpc.subnet_ids.as_ref().or_else(|| configured.and_then(|aws| aws.subnet_ids.as_ref()))
        .ok_or_else(|| refused("Private onboarding requires explicit subnet_ids; automatic subnet discovery is not supported"))?;
    if configured.is_some_and(|aws| {
        aws.vpc_id.as_ref() != Some(vpc_id) || aws.subnet_ids.as_ref() != Some(subnet_ids)
    }) {
        return Err(refused(
            "Private network flags must exactly match caution.hcl placement",
        ));
    }
    let network = PrivateNetwork {
        vpc_id: vpc_id.clone(),
        subnet_ids: subnet_ids.clone(),
    };
    network.validate()?;
    Ok((Some(network), configured.map(|aws| aws.region.clone())))
}

#[tracing::instrument(skip_all, err)]
pub(super) fn require_match(
    expected: Option<&PrivateNetwork>,
    actual: Option<&PrivateNetwork>,
) -> Result<(), SharedInitError> {
    if let Some(network) = actual {
        network.validate()?;
    }
    if expected != actual {
        return Err(refused(
            "Private placement does not match the immutable environment or pending init. Existing public environments cannot be upgraded implicitly",
        ));
    }
    Ok(())
}

pub(super) fn bootstrap_image(local: bool) -> &'static str {
    if local {
        super::super::BYOC_PROVISIONER_LOCAL_IMAGE
    } else {
        BYOC_PROVISIONER_IMAGE
    }
}

/// Select compatible registered placement without upgrading a public identity.
/// New identities still need the verified-account bootstrap conflict guard.
#[tracing::instrument(skip_all, err)]
pub(super) fn select(
    environments: &[Environment],
    organization_id: Uuid,
    selected: Option<Uuid>,
    region: Option<&str>,
    private: Option<&PrivateNetwork>,
) -> Result<Option<Environment>, SharedInitError> {
    if private.is_some()
        && selected.is_some_and(|id| {
            !id.is_nil() && environments.iter().all(|environment| environment.id != id)
        })
    {
        return Ok(None);
    }
    let eligible: Vec<_> = environments
        .iter()
        .filter(|environment| {
            selected.is_some()
                || private.is_none()
                || environment.private_network.as_ref() == private
        })
        .cloned()
        .collect();
    let environment = select_environment(&eligible, organization_id, selected, region)?;
    if private.is_some()
        && let Some(environment) = environment
    {
        require_match(private, environment.private_network.as_ref())?;
    }
    Ok(environment.cloned())
}

#[tracing::instrument(skip_all)]
pub(super) fn bootstrap_placement(command: &mut Command, network: Option<&PrivateNetwork>) {
    if let Some(network) = network {
        command
            .arg("--env")
            .arg(format!("VPC_ID={}", network.vpc_id))
            .arg("--env")
            .arg(format!("SUBNET_IDS={}", network.subnet_ids.join(",")));
    }
}

/// Match the API's non-revoked organization/account/region uniqueness rule before
/// invoking the container that creates IAM and bucket resources.
#[tracing::instrument(skip_all, err)]
pub(super) fn bootstrap_if_available<T>(
    environments: &[Environment],
    pending: &PendingInit,
    verify_account: impl FnOnce() -> Result<String, SharedInitError>,
    bootstrap: impl FnOnce() -> Result<T, SharedInitError>,
) -> Result<T, SharedInitError> {
    if pending.request.private_network.is_some() {
        let account = verify_account()?;
        if account.len() != 12 || !account.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(refused(
                "AWS STS did not return a valid bootstrap account ID",
            ));
        }
        if environments.iter().any(|environment| {
            environment.organization_id == pending.organization_id
                && environment.account_id == account
                && environment.region == pending.region
                && environment.state != "revoked"
                && environment.id != pending.request.environment_id
        }) {
            return Err(refused(
                "Private bootstrap conflicts with an existing BYOC environment in this AWS account and region. An owner must retire the existing environment before retrying, or start a new init in another account/region. No bootstrap container was invoked; saved request IDs were retained",
            ));
        }
    }
    bootstrap()
}

#[tracing::instrument(skip_all)]
pub(super) fn identity_command(
    access_key: &str,
    secret_key: &str,
    token: Option<&str>,
    region: &str,
) -> Command {
    let mut command = Command::new("aws");
    command
        .args([
            "sts",
            "get-caller-identity",
            "--region",
            region,
            "--output",
            "json",
        ])
        .env("AWS_ACCESS_KEY_ID", access_key)
        .env("AWS_SECRET_ACCESS_KEY", secret_key)
        .env("AWS_PAGER", "")
        .env_remove("AWS_PROFILE")
        .env_remove("AWS_DEFAULT_PROFILE")
        .env_remove("AWS_SECURITY_TOKEN")
        .env_remove("AWS_SESSION_TOKEN");
    if let Some(token) = token {
        command.env("AWS_SESSION_TOKEN", token);
    }
    command
}

#[tracing::instrument(skip_all, err)]
pub(super) fn verified_bootstrap_account(
    access_key: &str,
    secret_key: &str,
    token: Option<&str>,
    region: &str,
) -> Result<String, SharedInitError> {
    use SharedInitErrorCtx as Ctx;
    let result = identity_command(access_key, secret_key, token, region)
        .output()
        .with_context(Ctx::operation(
            "verify private bootstrap account with AWS CLI STS",
        ))?;
    if !result.status.success() {
        return Err(refused(
            "AWS STS could not verify the private bootstrap credentials; no bootstrap container was invoked",
        ));
    }
    #[derive(Deserialize)]
    struct Identity {
        #[serde(rename = "Account")]
        account: String,
    }
    let identity: Identity = serde_json::from_slice(&result.stdout)
        .map_err(|_| refused("AWS STS returned invalid bootstrap identity metadata"))?;
    Ok(identity.account)
}
