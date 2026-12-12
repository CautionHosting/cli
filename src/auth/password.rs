// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Account-password input and one-time recovery-code presentation for native auth.
//! Secrets are never accepted as command arguments or written to the CLI config.

use std::io::{self, BufRead, IsTerminal, Write};

use dterror::{BoxError, CtxError, Location, ResultExt};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::cancellation::Cancellation;

#[derive(Debug, thiserror::Error, CtxError)]
pub(super) enum PasswordError {
    #[error(
        "Registration requires interactive stdin and stderr for hidden password entry and recovery codes [{location}]"
    )]
    NonInteractive {
        #[location]
        location: Location,
    },
    #[error(
        "Unsupported account-password protocol advertised by the gateway. Update the CLI or contact the service operator [{location}]"
    )]
    UnsupportedProtocol {
        #[location]
        location: Location,
    },
    #[error("failed to read account password [{location}]")]
    Input {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error("Account password must not be empty [{location}]")]
    Empty {
        #[location]
        location: Location,
    },
    #[error("Account password exceeds the 4096-byte input limit [{location}]")]
    TooLong {
        #[location]
        location: Location,
    },
    #[error("Account passwords do not match. Start registration again [{location}]")]
    Mismatch {
        #[location]
        location: Location,
    },
    #[error(
        "failed to present recovery codes. Your account was created. Keep your password and use the dashboard to regenerate recovery codes if needed [{location}]"
    )]
    RecoveryOutput {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error(
        "invalid recovery-code response. Your account was created. Use the dashboard to regenerate recovery codes [{location}]"
    )]
    InvalidCodes {
        #[location]
        location: Location,
    },
}

/// An explicit capability signal, never a per-account enrollment hint. Unknown
/// versions fail closed rather than sending passwords to a legacy gateway.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum PasswordFactor {
    Legacy,
    Password,
}

impl PasswordFactor {
    pub(super) fn from_headers(
        headers: &reqwest::header::HeaderMap,
    ) -> Result<Self, PasswordError> {
        let mut values = headers.get_all("x-caution-password-factor").iter();
        let value = values.next();
        if values.next().is_none() {
            match value {
                None => return Ok(Self::Legacy),
                Some(value) if value == "1" => return Ok(Self::Password),
                Some(_) => {}
            }
        }
        Err(PasswordError::UnsupportedProtocol {
            location: std::panic::Location::caller(),
        })
    }
}

fn interactive() -> bool {
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// Refuse redirected recovery output before creating an account or touching a key.
pub(super) fn registration_password() -> Result<Zeroizing<String>, PasswordError> {
    confirmed_password(interactive(), |label| {
        Cancellation::default().password(label)
    })
}

fn confirmed_password(
    interactive: bool,
    mut read: impl FnMut(&str) -> io::Result<String>,
) -> Result<Zeroizing<String>, PasswordError> {
    use PasswordErrorCtx as Ctx;
    if !interactive {
        return Err(PasswordError::NonInteractive {
            location: std::panic::Location::caller(),
        });
    }
    eprintln!(
        "Choose an account password (15-128 characters). This is separate from your security-key PIN."
    );
    let password = Zeroizing::new(read("Account password: ").with_context(Ctx::input())?);
    if password.is_empty() {
        return Err(PasswordError::Empty {
            location: std::panic::Location::caller(),
        });
    }
    if password.len() > 4096 {
        return Err(PasswordError::TooLong {
            location: std::panic::Location::caller(),
        });
    }
    let confirmation =
        Zeroizing::new(read("Confirm account password: ").with_context(Ctx::input())?);
    if *password != *confirmation {
        return Err(PasswordError::Mismatch {
            location: std::panic::Location::caller(),
        });
    }
    // The server is authoritative for normalization, length, and compromised-password policy.
    Ok(password)
}

/// Blank skips the independent password for accounts that have not enrolled.
/// Headless legacy logins remain unchanged and never wait for password input.
pub(super) fn login_password() -> Result<Option<Zeroizing<String>>, PasswordError> {
    optional_password(interactive(), |label| {
        Cancellation::default().password(label)
    })
}

fn optional_password(
    interactive: bool,
    mut read: impl FnMut(&str) -> io::Result<String>,
) -> Result<Option<Zeroizing<String>>, PasswordError> {
    if !interactive {
        return Ok(None);
    }
    let password = Zeroizing::new(
        read("Account password (not your key PIN, leave blank if not enrolled): ")
            .with_context(PasswordErrorCtx::input())?,
    );
    if password.is_empty() {
        Ok(None)
    } else {
        Ok(Some(password))
    }
}

/// Borrow secret input rather than copying it into a generic JSON value. Do not
/// derive Debug or log this request, including when verbose output is enabled.
#[derive(Serialize)]
pub(super) struct FinishRequest<'a> {
    #[serde(flatten)]
    pub(super) credential: &'a serde_json::Value,
    pub(super) session: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) password: Option<&'a str>,
}

/// Recovery codes deliberately have no Debug implementation and wipe on drop.
#[derive(Default, Deserialize)]
#[serde(transparent)]
pub(super) struct RecoveryCodes(Vec<String>);

impl Drop for RecoveryCodes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl RecoveryCodes {
    pub(super) fn present(&self, factor: PasswordFactor) -> Result<(), PasswordError> {
        if self.0.is_empty() {
            if factor == PasswordFactor::Password {
                return Err(PasswordError::InvalidCodes {
                    location: std::panic::Location::caller(),
                });
            }
            return Ok(());
        }
        if !interactive() {
            return Err(PasswordError::NonInteractive {
                location: std::panic::Location::caller(),
            });
        }
        self.present_to(&mut io::stderr().lock(), &mut io::stdin().lock())
    }

    fn present_to(
        &self,
        output: &mut impl Write,
        input: &mut impl BufRead,
    ) -> Result<(), PasswordError> {
        use PasswordErrorCtx as Ctx;
        // Prevent terminal-control injection or unbounded display from a malformed response.
        if self.0.is_empty()
            || self.0.len() > 100
            || self.0.iter().any(|code| {
                code.is_empty()
                    || code.len() > 128
                    || !code.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
        {
            return Err(PasswordError::InvalidCodes {
                location: std::panic::Location::caller(),
            });
        }
        writeln!(output, "\nRECOVERY CODES (shown only now)\nStore these in a password manager or another safe offline location.\nEach code can be used once, together with your passkey. Do not share them.")
            .with_context(Ctx::recovery_output())?;
        for code in &self.0 {
            writeln!(output, "  {code}").with_context(Ctx::recovery_output())?;
        }
        loop {
            write!(
                output,
                "Type 'saved' after securely saving your recovery codes: "
            )
            .with_context(Ctx::recovery_output())?;
            output.flush().with_context(Ctx::recovery_output())?;
            let mut acknowledgement = Zeroizing::new(String::new());
            if input
                .read_line(&mut acknowledgement)
                .with_context(Ctx::recovery_output())?
                == 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "recovery codes not acknowledged",
                ))
                .with_context(Ctx::recovery_output());
            }
            if acknowledgement.trim() == "saved" {
                return Ok(());
            }
        }
    }
}

/// Keep plain-text gateway errors intact, but give actionable instructions for
/// password failures. Finish challenges are single-use, so never retry them.
pub(super) fn finish_error(body: String) -> String {
    let parsed = serde_json::from_str::<serde_json::Value>(&body).ok();
    match parsed.as_ref().and_then(|value| value.get("error")).and_then(|value| value.as_str()) {
        Some("password_required") => "An account password is required. Run `caution login` interactively and enter your account password, not your security-key PIN.".into(),
        Some("password_invalid") => "Account password was not accepted. Run `caution login` again with the correct account password.".into(),
        Some("password_backoff") => "Account protection is temporarily limiting attempts. Wait before starting a new login.".into(),
        Some("password_unavailable") => "Password verification is temporarily unavailable. Try again later.".into(),
        Some("password_proof_required") => "Fresh verification is required. Start login again.".into(),
        Some("password_policy") => "Password does not meet account policy. Choose 15-128 characters and avoid common or compromised passwords, then register again.".into(),
        _ => body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_legacy_registration_may_omit_codes() {
        let codes = RecoveryCodes::default();
        codes.present(PasswordFactor::Legacy).unwrap();
        assert!(matches!(
            codes.present(PasswordFactor::Password),
            Err(PasswordError::InvalidCodes { .. })
        ));
    }

    #[test]
    fn negotiate_password_only_with_exact_supported_header() {
        use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
        let mut headers = HeaderMap::new();
        assert_eq!(
            PasswordFactor::from_headers(&headers).unwrap(),
            PasswordFactor::Legacy
        );
        headers.insert(
            HeaderName::from_bytes(b"x-caution-password-factor").unwrap(),
            HeaderValue::from_static("1"),
        );
        assert_eq!(
            PasswordFactor::from_headers(&headers).unwrap(),
            PasswordFactor::Password
        );
        for value in ["", "0", "2", "true", "1, 1", " 1"] {
            headers.insert(
                "x-caution-password-factor",
                HeaderValue::from_str(value).unwrap(),
            );
            assert!(matches!(
                PasswordFactor::from_headers(&headers),
                Err(PasswordError::UnsupportedProtocol { .. })
            ));
        }
        headers.insert("x-caution-password-factor", HeaderValue::from_static("1"));
        headers.append("x-caution-password-factor", HeaderValue::from_static("1"));
        assert!(matches!(
            PasswordFactor::from_headers(&headers),
            Err(PasswordError::UnsupportedProtocol { .. })
        ));
    }

    #[test]
    fn registration_requires_terminal_before_reading_secrets() {
        assert!(matches!(
            confirmed_password(false, |_| panic!("must not read redirected input")),
            Err(PasswordError::NonInteractive { .. })
        ));
    }

    #[test]
    fn confirmed_password_preserves_spaces_and_unicode() {
        let secret = "  café my independent password  ";
        let mut labels = Vec::new();
        let password = confirmed_password(true, |label| {
            labels.push(label.to_owned());
            Ok(secret.to_owned())
        })
        .unwrap();
        assert_eq!(password.as_str(), secret);
        assert_eq!(labels, ["Account password: ", "Confirm account password: "]);
    }

    #[test]
    fn registration_refuses_empty_oversized_and_mismatched_passwords() {
        assert!(matches!(
            confirmed_password(true, |_| Ok(String::new())),
            Err(PasswordError::Empty { .. })
        ));
        assert!(matches!(
            confirmed_password(true, |_| Ok("x".repeat(4097))),
            Err(PasswordError::TooLong { .. })
        ));
        let mut values = ["first secret", "different secret"].into_iter();
        let error = confirmed_password(true, |_| Ok(values.next().unwrap().into())).unwrap_err();
        assert!(matches!(error, PasswordError::Mismatch { .. }));
        assert!(!format!("{error:?} {error}").contains("first secret"));
        assert!(!format!("{error:?} {error}").contains("different secret"));
    }

    #[test]
    fn interrupted_or_closed_password_input_aborts() {
        for kind in [io::ErrorKind::Interrupted, io::ErrorKind::UnexpectedEof] {
            assert!(matches!(
                confirmed_password(true, |_| Err(io::Error::new(kind, "closed"))),
                Err(PasswordError::Input { .. })
            ));
            assert!(matches!(
                optional_password(true, |_| Err(io::Error::new(kind, "closed"))),
                Err(PasswordError::Input { .. })
            ));
        }
    }

    #[test]
    fn unenrolled_login_skips_password_without_changing_headless_flow() {
        assert!(
            optional_password(false, |_| panic!("must not prompt headless login"))
                .unwrap()
                .is_none()
        );
        assert!(
            optional_password(true, |_| Ok(String::new()))
                .unwrap()
                .is_none()
        );
        let password = optional_password(true, |_| Ok("  not a PIN  ".into()))
            .unwrap()
            .unwrap();
        assert_eq!(password.as_str(), "  not a PIN  ");
    }

    #[test]
    fn finish_wire_contract_flattens_credential_and_omits_absent_password() {
        let credential = serde_json::json!({"id": "credential", "type": "public-key", "response": {"signature": "assertion"}});
        for password in [None, Some("  café password  ")] {
            let body = serde_json::to_value(FinishRequest {
                credential: &credential,
                session: "ceremony",
                password,
            })
            .unwrap();
            assert_eq!(body["session"], "ceremony");
            assert_eq!(body["id"], "credential");
            assert_eq!(body["response"]["signature"], "assertion");
            assert!(body.get("credential").is_none());
            assert!(body.get("recovery_code").is_none());
            match password {
                Some(password) => assert_eq!(body["password"], password),
                None => assert!(body.get("password").is_none()),
            }
        }
    }

    #[test]
    fn registration_parses_recovery_codes_and_legacy_response() {
        for body in [
            r#"{"expires_at":"future","recovery_codes":["abcd-1234","efgh-5678"]}"#,
            r#"{"expires_at":"future"}"#,
        ] {
            let response: super::super::RegisterFinishResponse =
                serde_json::from_str(body).unwrap();
            assert_eq!(response.expires_at, "future");
            assert_eq!(
                response.recovery_codes.0.len(),
                if body.contains("recovery_codes") {
                    2
                } else {
                    0
                }
            );
        }
    }

    #[test]
    fn recovery_codes_require_explicit_saved_acknowledgement() {
        let codes = RecoveryCodes(vec!["abcd-1234".into(), "efgh-5678".into()]);
        let mut output = Vec::new();
        codes
            .present_to(&mut output, &mut io::Cursor::new(b"\ny\nsaved\n"))
            .unwrap();
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("abcd-1234").count(), 1);
        assert_eq!(output.matches("efgh-5678").count(), 1);
        assert_eq!(output.matches("Type 'saved'").count(), 3);
        assert!(output.contains("together with your passkey"));
    }

    #[test]
    fn recovery_eof_and_write_failure_are_not_success() {
        let codes = RecoveryCodes(vec!["abcd-1234".into()]);
        let error = codes
            .present_to(&mut Vec::new(), &mut io::Cursor::new(b""))
            .unwrap_err();
        assert!(matches!(error, PasswordError::RecoveryOutput { .. }));
        assert!(error.to_string().contains("account was created"));
        assert!(!format!("{error:?}").contains("abcd-1234"));
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert!(matches!(
            codes.present_to(&mut Broken, &mut io::Cursor::new(b"saved\n")),
            Err(PasswordError::RecoveryOutput { .. })
        ));
    }

    #[test]
    fn malformed_recovery_codes_are_never_written_to_terminal() {
        for value in [
            serde_json::json!(["\u{1b}[2J"]),
            serde_json::json!([""]),
            serde_json::json!(["x".repeat(129)]),
            serde_json::json!(vec!["abc"; 101]),
        ] {
            let codes: RecoveryCodes = serde_json::from_value(value).unwrap();
            let mut output = Vec::new();
            assert!(matches!(
                codes.present_to(&mut output, &mut io::Cursor::new(b"saved\n")),
                Err(PasswordError::InvalidCodes { .. })
            ));
            assert!(output.is_empty());
        }
    }

    #[test]
    fn password_errors_are_actionable_and_plain_text_errors_survive() {
        for (code, expected) in [
            ("password_required", "interactively"),
            ("password_invalid", "not accepted"),
            ("password_backoff", "Wait"),
            ("password_unavailable", "unavailable"),
            ("password_proof_required", "Fresh verification"),
            ("password_policy", "15-128"),
        ] {
            let error = finish_error(
                serde_json::json!({"error": code, "message": "server text"}).to_string(),
            );
            assert!(error.contains(expected), "{code}: {error}");
        }
        for body in [
            "This username is already taken.",
            "Challenge expired",
            "Too many requests",
            r#"{"error":"unknown"}"#,
        ] {
            assert_eq!(finish_error(body.into()), body);
        }
    }

    /// Invoked by tests/password_auth_pty.py to exercise the real no-echo input.
    #[test]
    #[ignore = "requires an isolated PTY"]
    fn terminal_driver() {
        let scenario = std::env::var("CAUTION_PASSWORD_AUTH_TEST").unwrap();
        let result = match scenario.as_str() {
            "recovery" => RecoveryCodes(vec!["ab12-34cd".into()]).present(PasswordFactor::Password),
            "login" => login_password()
                .map(|password| assert_eq!(password.unwrap().as_str(), "unique account phrase")),
            "legacy" => login_password().map(|password| assert!(password.is_none())),
            _ => registration_password()
                .map(|password| assert_eq!(password.as_str(), "unique account phrase")),
        };
        if result.is_err() {
            eprintln!("Password input refused; terminal restored");
            std::process::exit(1);
        }
        eprintln!("Password input accepted; terminal restored");
    }
}
