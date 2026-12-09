// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

use dterror::{BoxError, CtxError, Location, ResultExt};

use super::DeploymentView;
use crate::{ApiClient, output};

#[derive(Debug, thiserror::Error, CtxError)]
pub(super) enum VerifyPrivateCandidateError {
    #[error("private candidate source/attestation/transport verification failed [{location}]")]
    Verification {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

/// This result-bearing gate never calls the partial-success public wrapper.
/// `--yes` and user/passkey versus org-token authorization cannot bypass it.
#[tracing::instrument(skip_all, err)]
pub(super) async fn verify(
    client: &ApiClient,
    deployment: &DeploymentView,
) -> Result<(), VerifyPrivateCandidateError> {
    use VerifyPrivateCandidateErrorCtx as Ctx;
    output::status(format!(
        "Verifying private candidate {} before promotion (numeric private IP, health, selected STEVE source, and fresh Nitro/PCRs).",
        deployment.id
    ));
    crate::verify::verify_private_deployment(client, deployment, false)
        .await
        .with_context(Ctx::verification())
}
