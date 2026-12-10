// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

//! Retrieve one persisted builder-log snapshot, not a runtime log stream.

use std::io::Write;
use std::time::Duration;

use clap::{Args, ValueEnum};
use dterror::{BoxError, CtxError, Location, ResultExt};
use serde::Deserialize;
use uuid::Uuid;

use crate::ApiClient;

/// The log source supported by this command. Runtime logs are not fetched here.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum LogType {
    Build,
}

#[derive(Args, Debug)]
pub(crate) struct Logs {
    #[arg(help = "App UUID")]
    app: Uuid,
    #[arg(long = "type", value_enum, help = "Log source (build snapshot)")]
    _log_type: LogType,
    #[arg(long, help = "Exact build attempt UUID (default: latest attempt)")]
    build: Option<Uuid>,
}

#[derive(Deserialize)]
struct BuildLogs {
    build_id: Uuid,
    commit_sha: String,
    status: String,
    availability: String,
    text: Option<String>,
    truncated: bool,
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum LogsError {
    #[error("authentication required for build logs [{location}]")]
    Auth {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error("failed to retrieve build logs [{location}]")]
    Request {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
    #[error("no matching build attempt found [{location}]")]
    NotFound {
        #[location]
        location: Location,
    },
    #[error("build logs request failed (HTTP {status}) [{location}]")]
    HttpStatus {
        status: u16,
        #[location]
        location: Location,
    },
    #[error("invalid build logs response [{location}]")]
    InvalidResponse {
        #[location]
        location: Location,
    },
    #[error("failed to write build logs [{location}]")]
    Output {
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

/// Fetch the latest attempt or an explicitly selected attempt using existing auth.
///
/// An unavailable log is still a successful retrieval. Never render an API error
/// body: it may contain internal builder details or terminal control sequences.
pub(crate) async fn run(client: &ApiClient, args: &Logs) -> Result<(), LogsError> {
    use LogsErrorCtx as Ctx;

    let config = client
        .ensure_authenticated()
        .await
        .with_context(Ctx::auth())?;
    let mut request = client
        .http_client()
        .get(format!(
            "{}/api/resources/{}/build-logs",
            client.api_base_url(),
            args.app
        ))
        .timeout(Duration::from_secs(30));
    if !config.session_id().is_empty() {
        request = request.header("X-Session-ID", config.session_id());
    }
    if let Some(build) = args.build {
        request = request.query(&[("build", build)]);
    }
    let response = request.send().await.with_context(Ctx::request())?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(LogsError::NotFound {
            location: std::panic::Location::caller(),
        });
    }
    if !status.is_success() {
        return Err(LogsError::HttpStatus {
            status: status.as_u16(),
            location: std::panic::Location::caller(),
        });
    }
    // Serde errors can quote attacker-controlled field values. Do not retain
    // that source in the user-facing error chain either.
    let logs: BuildLogs = response
        .json()
        .await
        .map_err(|_| LogsError::InvalidResponse {
            location: std::panic::Location::caller(),
        })?;
    if args.build.is_some_and(|expected| expected != logs.build_id) {
        return Err(LogsError::InvalidResponse {
            location: std::panic::Location::caller(),
        });
    }
    write_logs(
        &logs,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    )
    .with_context(Ctx::output())
}

fn write_logs(
    logs: &BuildLogs,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> std::io::Result<()> {
    writeln!(stderr, "Build: {}", logs.build_id)?;
    writeln!(stderr, "Commit: {}", terminal_safe(&logs.commit_sha, false))?;
    writeln!(stderr, "Status: {}", terminal_safe(&logs.status, false))?;
    writeln!(
        stderr,
        "Availability: {}",
        terminal_safe(&logs.availability, false)
    )?;
    if logs.truncated {
        writeln!(stderr, "Warning: build log snapshot is truncated.")?;
    }
    if let ("available", Some(text)) = (logs.availability.as_str(), &logs.text) {
        stdout.write_all(terminal_safe(text, true).as_bytes())?;
    }
    Ok(())
}

/// Preserve line-oriented log text while neutralizing terminal actions and
/// bidirectional formatting. Apply this to redirected output as well, so saved
/// logs remain safe to inspect later. Metadata must stay on a single line.
fn terminal_safe(value: &str, multiline: bool) -> String {
    let mut safe = String::with_capacity(value.len());
    for character in value.chars() {
        if (character.is_control() && !(multiline && matches!(character, '\n' | '\t')))
            || matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            safe.extend(character.escape_default());
        } else {
            safe.push(character);
        }
    }
    safe
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_controls_are_escaped_in_text_and_metadata() {
        let input = "hello\n\tworld\r\u{1b}]52;c;secret\u{7}\u{9b}2J\u{202e}bye\u{7f}";
        let safe = terminal_safe(input, true);
        assert!(safe.starts_with("hello\n\tworld\\r\\u{1b}]52;c;secret"));
        assert!(safe.contains("\\u{9b}2J\\u{202e}bye\\u{7f}"));
        assert!(
            !safe
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        );
        assert_eq!(terminal_safe("a\nb\tc", false), "a\\nb\\tc");
        assert_eq!(terminal_safe("日本語 🦀", true), "日本語 🦀");
    }

    #[test]
    fn metadata_and_truncation_are_separate_from_log_text() {
        let logs = BuildLogs {
            build_id: Uuid::nil(),
            commit_sha: "abc\nforged".into(),
            status: "failed".into(),
            availability: "available".into(),
            text: Some("compiler error\n".into()),
            truncated: true,
        };
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        write_logs(&logs, &mut stdout, &mut stderr).unwrap();
        assert_eq!(stdout, b"compiler error\n");
        let metadata = String::from_utf8(stderr).unwrap();
        assert!(metadata.contains("Commit: abc\\nforged\n"));
        assert!(metadata.contains("Status: failed\n"));
        assert!(metadata.contains("snapshot is truncated"));
        assert!(!metadata.contains("compiler error"));
    }
}
