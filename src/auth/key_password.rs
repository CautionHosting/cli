// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Per-action account-password step-up for signed SSH/PGP key mutations.
//! Passwords are transport headers, never part of signing ceremonies or retries.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use dterror::{BoxError, CtxError, Location, ResultExt};
use reqwest::{Method, StatusCode, header::HeaderValue};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::ApiClient;

use super::password;

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum KeyPasswordError {
    #[error("Unable to check account password requirements. Nothing was changed [{location}]")]
    Status {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error(
        "Unable to check account password requirements (HTTP {status}). Sign in again if your session expired. Nothing was changed [{location}]"
    )]
    StatusRejected {
        status: StatusCode,
        #[location]
        location: Location,
    },
    #[error("A live user session is required to manage account keys. Sign in again [{location}]")]
    MissingSession {
        #[location]
        location: Location,
    },
    #[error("Account password confirmation failed. Nothing was changed [{location}]")]
    Input {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error("Refusing an account key endpoint that normalizes to another action [{location}]")]
    InvalidEndpoint {
        #[location]
        location: Location,
    },
    #[error("Unable to prepare account key request [{location}]")]
    Client {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error(
        "Account key mutation rejected (HTTP {status}). {message} Start the command again for a fresh signature [{location}]"
    )]
    MutationRejected {
        status: StatusCode,
        message: &'static str,
        #[location]
        location: Location,
    },
}

/// Deliberately narrow: read-only key operations and unrelated signed actions
/// must never query password status or collect an account password.
fn protected_key_mutation(method: &Method, path: &str) -> bool {
    let path = path.strip_prefix("/api/").map_or(path, |p| p);
    let path = path.strip_prefix('/').unwrap_or(path);
    match *method {
        Method::POST => matches!(path, "ssh-keys" | "pgp-keys"),
        Method::DELETE => ["ssh-keys/", "pgp-keys/"].iter().any(|prefix| {
            path.strip_prefix(prefix)
                .is_some_and(|fingerprint| !fingerprint.is_empty() && !fingerprint.contains('/'))
        }),
        _ => false,
    }
}

/// One request's transport. It is neither cached on ApiClient nor cloned into
/// the challenge. No Debug implementation may expose the encoded password.
pub(crate) struct PreparedMutation {
    client: reqwest::Client,
    endpoint: String,
    password: Option<HeaderValue>,
}

impl PreparedMutation {
    pub(crate) fn request(&self, method: Method) -> reqwest::RequestBuilder {
        let request = self.client.request(method, &self.endpoint);
        match &self.password {
            Some(password) => request.header("X-Account-Password", password),
            None => request,
        }
    }

    /// Do not render a password-bearing request's arbitrary response body in
    /// diagnostics. A rejected one-time signature is never replayed.
    pub(crate) async fn finish(
        &self,
        response: reqwest::Response,
    ) -> Result<reqwest::Response, KeyPasswordError> {
        if self.password.is_none() || response.status().is_success() {
            return Ok(response);
        }
        let status = response.status();
        let message = match response
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|body| {
                body.get("error")
                    .and_then(|code| code.as_str())
                    .map(str::to_owned)
            })
            .as_deref()
        {
            Some("password_required") => "The account now requires a password.",
            Some("password_invalid") => "The account password is incorrect.",
            Some("password_backoff") => "Too many password attempts. Wait before trying again.",
            Some("password_unavailable") => "Password verification is temporarily unavailable.",
            _ => "The operation was not accepted. Check your session and account password.",
        };
        Err(KeyPasswordError::MutationRejected {
            status,
            message,
            location: std::panic::Location::caller(),
        })
    }
}

#[derive(Deserialize)]
struct PasswordStatus {
    enabled: bool,
}

/// Preflight using the current live session, then collect hidden input before
/// either native or QR signing starts. Only a missing endpoint (404) permits
/// the old-gateway fallback. Authentication and malformed responses fail closed.
pub(crate) async fn prepare(
    client: &ApiClient,
    session_id: &str,
    method: &Method,
    path: &str,
) -> Result<Option<PreparedMutation>, KeyPasswordError> {
    prepare_with(
        client,
        session_id,
        method,
        path,
        password::mutation_password,
    )
    .await
}

async fn prepare_with<F, Fut>(
    client: &ApiClient,
    session_id: &str,
    method: &Method,
    path: &str,
    read: F,
) -> Result<Option<PreparedMutation>, KeyPasswordError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Zeroizing<String>, password::PasswordError>>,
{
    use KeyPasswordErrorCtx as Ctx;
    if client.access_token().is_some() || !protected_key_mutation(method, path) {
        return Ok(None);
    }
    if session_id.is_empty() {
        return Err(KeyPasswordError::MissingSession {
            location: std::panic::Location::caller(),
        });
    }
    // Validate the effective URL too. An arbitrary SSH fingerprint such as
    // '..' must not normalize a password-bearing key DELETE into another route.
    let endpoint = format!("{}{}", client.base_url, path);
    let endpoint_url = reqwest::Url::parse(&endpoint).with_context(Ctx::client())?;
    let base_url = reqwest::Url::parse(&client.base_url).with_context(Ctx::client())?;
    if endpoint_url
        .path()
        .strip_prefix(base_url.path().trim_end_matches('/'))
        != Some(path)
    {
        return Err(KeyPasswordError::InvalidEndpoint {
            location: std::panic::Location::caller(),
        });
    }
    // A separate transport avoids changing redirects/retry behavior for other
    // commands. Never use default secret headers or automatic request replay.
    let transport = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .referer(false)
        .connect_timeout(std::time::Duration::from_secs(30))
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .with_context(Ctx::client())?;
    let response = transport
        .get(format!("{}/password/status", client.base_url))
        .header("X-Session-ID", session_id)
        .send()
        .await
        .with_context(Ctx::status())?;
    let enabled = if response.status() == StatusCode::NOT_FOUND {
        false
    } else {
        if !response.status().is_success() {
            return Err(KeyPasswordError::StatusRejected {
                status: response.status(),
                location: std::panic::Location::caller(),
            });
        }
        response
            .json::<PasswordStatus>()
            .await
            .with_context(Ctx::status())?
            .enabled
    };
    let password = if enabled {
        let password = read().await.with_context(Ctx::input())?;
        let encoded = Zeroizing::new(STANDARD.encode(password.as_bytes()));
        let mut value = HeaderValue::from_str(&encoded).with_context(Ctx::input())?;
        value.set_sensitive(true);
        Some(value)
    } else {
        None
    };
    Ok(Some(PreparedMutation {
        client: transport,
        endpoint,
        password,
    }))
}

#[cfg(test)]
#[path = "key_password_tests.rs"]
mod tests;
