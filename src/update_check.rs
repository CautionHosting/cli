// SPDX-FileCopyrightText: 2026 Caution SEZC
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial

// The `CtxError` derive generates a `{Error}Ctx` mirror type per error enum;
// the generated struct initializations trip `redundant_field_names`, and the
// lint cannot be placed on the generated items themselves.
#![allow(
    clippy::redundant_field_names,
    reason = "generated {Error}Ctx mirrors trip redundant_field_names"
)]

//! Best-effort check of this CLI's version against what the API advertises.
//!
//! The API publishes `cli.version` and `cli.min_version` in its public
//! `/.well-known/caution/build-inputs` document. Answers are cached for 24 hours
//! per API URL (failed attempts included), so an unreachable API costs at most one
//! 1s connect delay a day. Every failure is swallowed and only visible with
//! `--verbose`. The CLI is blocked only by a live answer: a cached minimum is
//! re-confirmed with a fetch first, and a failed fetch always continues.

use crate::output;
use chrono::{DateTime, Duration, Utc};
use dterror::{BoxError, CtxError, Location, ResultExt};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const SKIP_ENV_VAR: &str = "CAUTION_NO_UPDATE_CHECK";
// Connecting covers DNS, TCP and TLS, so an unreachable API costs about 1s. The
// total allows a cold build-inputs response (about 1.2s in production).
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
const TOTAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn recheck_interval() -> Duration {
    Duration::hours(24)
}

/// The cache identity of a platform URL: its origin. Credentials, path, query
/// and fragment in `--url` never reach the disk. URLs without a host have none.
fn cache_key(base_url: &str) -> Option<String> {
    let origin = reqwest::Url::parse(base_url).ok()?.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

/// One cache file per platform, so switching `--url` keeps each platform's cooldown.
fn cache_path(dir: &Path, base_url: &str) -> Option<PathBuf> {
    let digest = hex::encode(Sha256::digest(cache_key(base_url)?.as_bytes()));
    Some(dir.join(format!("update-check-{}.json", &digest[..16])))
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Advertised {
    pub version: Option<String>,
    pub min_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Cache {
    url: String,
    checked_at: DateTime<Utc>,
    version: Option<String>,
    min_version: Option<String>,
}

impl Cache {
    fn advertised(&self) -> Advertised {
        Advertised {
            version: self.version.clone(),
            min_version: self.min_version.clone(),
        }
    }
}

#[derive(Debug, PartialEq)]
pub(crate) enum Verdict {
    Current,
    UpdateAvailable { latest: Version },
    Unsupported { minimum: Version },
}

#[derive(Debug, thiserror::Error, CtxError)]
pub(crate) enum UpdateCheckError {
    /// Any failure getting the advertised versions: bad URL, client build,
    /// request, non-2xx status or undecodable body.
    #[error("failed to fetch advertised CLI version from '{url}' [{location}]")]
    Fetch {
        #[context(borrow = str)]
        url: String,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to read update-check cache '{path}' [{location}]")]
    CacheRead {
        #[context(borrow = Path)]
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },

    #[error("failed to write update-check cache '{path}' [{location}]")]
    CacheWrite {
        #[context(borrow = Path)]
        path: PathBuf,
        #[location]
        location: Location,
        #[source]
        source: BoxError,
    },
}

/// Unparseable or missing advertised values are ignored; a minimum above
/// `current` wins over a newer available version.
fn evaluate(current: &Version, advertised: &Advertised) -> Verdict {
    let parse = |value: &Option<String>| value.as_deref().and_then(|v| Version::parse(v).ok());
    if let Some(minimum) = parse(&advertised.min_version)
        && *current < minimum
    {
        return Verdict::Unsupported { minimum };
    }
    if let Some(latest) = parse(&advertised.version)
        && *current < latest
    {
        return Verdict::UpdateAvailable { latest };
    }
    Verdict::Current
}

/// Fresh means same API and checked within the interval. A `checked_at` in the
/// future (clock skew) is stale.
fn is_fresh(cache: &Cache, url: &str, now: DateTime<Utc>) -> bool {
    cache_key(url).is_some_and(|key| cache.url == key)
        && cache.checked_at <= now
        && cache.checked_at > now - recheck_interval()
}

/// The cache to persist after an attempt. A failed fetch records the attempt
/// with no values, so stale data can never keep a CLI blocked.
fn next_cache(url: &str, now: DateTime<Utc>, fetched: Option<Advertised>) -> Cache {
    let values = fetched.unwrap_or_default();
    Cache {
        url: cache_key(url).unwrap_or_default(),
        checked_at: now,
        version: values.version,
        min_version: values.min_version,
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unexpected HTTP status {status}")]
struct UnexpectedStatus {
    status: reqwest::StatusCode,
}

async fn fetch(base_url: &str) -> Result<Advertised, UpdateCheckError> {
    use UpdateCheckErrorCtx as Ctx;

    #[derive(Deserialize)]
    struct BuildInputs {
        cli: Option<Advertised>,
    }

    let mut url = reqwest::Url::parse(base_url).with_context(Ctx::fetch(base_url))?;
    url.set_path("/.well-known/caution/build-inputs");
    url.set_query(None);
    url.set_fragment(None);
    // A dedicated client never forwards account credentials or follows redirects.
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
        .user_agent(concat!("caution-cli/", env!("CAUTION_CLI_BUILD_ID")))
        .build()
        .with_context(Ctx::fetch(base_url))?;
    let response = http
        .get(url)
        .send()
        .await
        .with_context(Ctx::fetch(base_url))?;
    // Only a 2xx body is authoritative; with redirects off, a 3xx arrives here too.
    let status = response.status();
    if !status.is_success() {
        return Err(UnexpectedStatus { status }).with_context(Ctx::fetch(base_url));
    }
    let inputs: BuildInputs = response.json().await.with_context(Ctx::fetch(base_url))?;
    Ok(inputs.cli.unwrap_or_default())
}

fn load_cache(path: &Path) -> Result<Option<Cache>, UpdateCheckError> {
    use UpdateCheckErrorCtx as Ctx;

    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(Ctx::cache_read(path)),
    };
    serde_json::from_str(&contents)
        .map(Some)
        .with_context(Ctx::cache_read(path))
}

fn save_cache(path: &Path, cache: &Cache) -> Result<(), UpdateCheckError> {
    use UpdateCheckErrorCtx as Ctx;
    use std::io::Write;

    let contents = serde_json::to_vec_pretty(cache).with_context(Ctx::cache_write(path))?;
    // Write a private (0600 on unix) temp file and rename it into place: readers
    // never see a partial file, and an older world-readable cache is replaced.
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir).with_context(Ctx::cache_write(path))?;
    file.write_all(&contents)
        .with_context(Ctx::cache_write(path))?;
    file.persist(path)
        .map_err(|e| e.error)
        .with_context(Ctx::cache_write(path))?;
    Ok(())
}

async fn check_with(
    base_url: &str,
    cache_path: Option<&Path>,
    now: DateTime<Utc>,
    verbose: bool,
) -> Verdict {
    let current = Version::parse(env!("CARGO_PKG_VERSION"))
        .expect("CARGO_PKG_VERSION should be valid semver");
    check_with_current(&current, base_url, cache_path, now, verbose).await
}

async fn check_with_current(
    current: &Version,
    base_url: &str,
    cache_path: Option<&Path>,
    now: DateTime<Utc>,
    verbose: bool,
) -> Verdict {
    let log = |e: UpdateCheckError| output::verbose(verbose, format!("Update check: {e}"));

    let fresh = cache_path
        .and_then(|path| {
            load_cache(path).unwrap_or_else(|e| {
                log(e);
                None
            })
        })
        .filter(|cache| is_fresh(cache, base_url, now));
    // A cache may answer "current" or "update available", but never "blocked":
    // a cached minimum is re-confirmed live so a reverted minimum stops blocking.
    if let Some(cache) = &fresh {
        let verdict = evaluate(current, &cache.advertised());
        if !matches!(verdict, Verdict::Unsupported { .. }) {
            return verdict;
        }
    }

    let fetched = match fetch(base_url).await {
        Ok(advertised) => Some(advertised),
        Err(e) => {
            log(e);
            None
        }
    };
    let cache = next_cache(base_url, now, fetched);
    if let Some(path) = cache_path
        && let Err(e) = save_cache(path, &cache)
    {
        log(e);
    }
    evaluate(current, &cache.advertised())
}

fn update_check_disabled(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some_and(|value| !value.is_empty())
}

pub(crate) async fn check(base_url: &str, verbose: bool) -> Verdict {
    if update_check_disabled(std::env::var_os(SKIP_ENV_VAR).as_deref()) {
        return Verdict::Current;
    }
    let cache_path = match crate::config_dir() {
        Ok(dir) => cache_path(&dir, base_url),
        Err(e) => {
            output::verbose(verbose, format!("Update check: {e}"));
            None
        }
    };
    check_with(base_url, cache_path.as_deref(), Utc::now(), verbose).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn adv(version: Option<&str>, min: Option<&str>) -> Advertised {
        Advertised {
            version: version.map(str::to_string),
            min_version: min.map(str::to_string),
        }
    }

    #[test]
    fn opt_out_accepts_any_nonempty_value() {
        use std::ffi::OsStr;

        assert!(!update_check_disabled(None));
        assert!(!update_check_disabled(Some(OsStr::new(""))));
        assert!(update_check_disabled(Some(OsStr::new("1"))));
        assert!(update_check_disabled(Some(OsStr::new("0"))));
    }

    fn cache(
        url: &str,
        checked_at: DateTime<Utc>,
        version: Option<&str>,
        min: Option<&str>,
    ) -> Cache {
        Cache {
            url: cache_key(url).unwrap_or_default(),
            checked_at,
            version: version.map(str::to_string),
            min_version: min.map(str::to_string),
        }
    }

    #[test]
    fn evaluate_flags_update_when_behind() {
        assert_eq!(
            evaluate(&v("0.2.0"), &adv(Some("0.3.0"), Some("0.1.0"))),
            Verdict::UpdateAvailable { latest: v("0.3.0") }
        );
    }

    #[test]
    fn evaluate_is_current_when_equal_or_ahead() {
        assert_eq!(
            evaluate(&v("0.2.0"), &adv(Some("0.2.0"), None)),
            Verdict::Current
        );
        assert_eq!(
            evaluate(&v("0.2.0"), &adv(Some("0.1.5"), None)),
            Verdict::Current
        );
    }

    #[test]
    fn evaluate_blocks_below_minimum_over_update() {
        assert_eq!(
            evaluate(&v("0.1.0"), &adv(Some("0.3.0"), Some("0.2.0"))),
            Verdict::Unsupported {
                minimum: v("0.2.0")
            }
        );
    }

    #[test]
    fn evaluate_ignores_missing_or_garbage() {
        for advertised in [
            adv(None, None),
            adv(Some(""), Some("latest")),
            adv(Some("v1.2"), Some("1.2")),
        ] {
            assert_eq!(evaluate(&v("0.1.0"), &advertised), Verdict::Current);
        }
    }

    #[test]
    fn is_fresh_rules() {
        let now = Utc::now();
        let url = "https://a.example";
        assert!(is_fresh(
            &cache(url, now - Duration::hours(23), None, None),
            url,
            now
        ));
        assert!(!is_fresh(
            &cache(url, now - Duration::hours(25), None, None),
            url,
            now
        ));
        assert!(!is_fresh(
            &cache("https://b.example", now - Duration::hours(1), None, None),
            url,
            now
        ));
        assert!(!is_fresh(
            &cache(url, now + Duration::hours(1), None, None),
            url,
            now
        ));
    }

    #[test]
    fn next_cache_rules() {
        let now = Utc::now();
        let url = "https://a.example";

        let got = next_cache(url, now, Some(adv(Some("0.5.0"), None)));
        assert_eq!(got, cache(url, now, Some("0.5.0"), None));

        // A failed fetch records the attempt with no values.
        assert_eq!(next_cache(url, now, None), cache(url, now, None, None));
    }

    #[test]
    fn cache_roundtrip_and_missing_and_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("update-check.json");
        assert_eq!(load_cache(&path).unwrap(), None);

        let saved = cache(
            "https://a.example",
            Utc::now(),
            Some("0.3.0"),
            Some("0.1.0"),
        );
        save_cache(&path, &saved).unwrap();
        assert_eq!(load_cache(&path).unwrap(), Some(saved));

        std::fs::write(&path, "not json").unwrap();
        assert!(matches!(
            load_cache(&path),
            Err(UpdateCheckError::CacheRead { .. })
        ));
    }

    fn response(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// One-shot mock: answers a single request, returning the raw request text.
    async fn serve(reply: String) -> (String, tokio::task::JoinHandle<String>) {
        serve_after(std::time::Duration::ZERO, reply).await
    }

    async fn serve_after(
        delay: std::time::Duration,
        reply: String,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            let size = stream.read(&mut buf).await.unwrap();
            tokio::time::sleep(delay).await;
            let _ = stream.write_all(reply.as_bytes()).await;
            String::from_utf8_lossy(&buf[..size]).into_owned()
        });
        (format!("http://{address}"), task)
    }

    #[tokio::test]
    async fn fetch_reads_cli_field() {
        let body = r#"{"platform":{"commit":"x"},"cli":{"version":"9.9.9","min_version":"0.1.0"}}"#;
        let (url, server) = serve(response("200 OK", body)).await;
        let got = fetch(&url).await.unwrap();
        assert_eq!(got, adv(Some("9.9.9"), Some("0.1.0")));
        let request = server.await.unwrap();
        let lower = request.to_ascii_lowercase();
        assert!(request.starts_with("GET /.well-known/caution/build-inputs "));
        assert!(!lower.contains("authorization:"));
        assert!(lower.contains("user-agent: caution-cli/"));
    }

    #[tokio::test]
    async fn fetch_tolerates_missing_cli_field() {
        for body in ["{}", r#"{"cli":null}"#] {
            let (url, server) = serve(response("200 OK", body)).await;
            assert_eq!(fetch(&url).await.unwrap(), Advertised::default());
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn fetch_rejects_non_success() {
        let (url, server) = serve(response("404 Not Found", "{}")).await;
        assert!(matches!(
            fetch(&url).await,
            Err(UpdateCheckError::Fetch { .. })
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn check_with_ignores_redirect_with_blocking_body() {
        let body = r#"{"cli":{"version":"99.0.0","min_version":"99.0.0"}}"#;
        let (url, server) = serve(response("302 Found", body)).await;
        assert_eq!(
            check_with(&url, None, Utc::now(), false).await,
            Verdict::Current
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn cache_never_stores_credentials_and_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let url = "http://user:hunter2@127.0.0.1:1/base?token=abc#frag";
        let path = cache_path(dir.path(), url).unwrap();
        assert_eq!(
            Some(&path),
            cache_path(dir.path(), "http://127.0.0.1:1").as_ref()
        );
        // A world-readable file left by an older build is tightened on the next write.
        std::fs::write(&path, "{}").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .unwrap();

        assert_eq!(
            check_with(url, Some(&path), Utc::now(), false).await,
            Verdict::Current
        );
        let written = std::fs::read_to_string(&path).unwrap();
        for secret in ["user", "hunter2", "token", "abc", "frag", "base"] {
            assert!(
                !written.contains(secret),
                "{secret} reached the cache: {written}"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[tokio::test]
    async fn fetch_succeeds_on_slow_server() {
        let body = r#"{"cli":{"version":"9.9.9"}}"#;
        let (url, server) = serve_after(
            std::time::Duration::from_millis(1500),
            response("200 OK", body),
        )
        .await;
        assert_eq!(fetch(&url).await.unwrap(), adv(Some("9.9.9"), None));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_times_out_on_silent_server() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });
        // Generous guard: proves the 5s timeout fires, even on a loaded test machine.
        let result = tokio::time::timeout(std::time::Duration::from_secs(15), fetch(&url)).await;
        server.abort();
        assert!(
            matches!(result, Ok(Err(_))),
            "fetch should time out, not hang"
        );
    }

    #[tokio::test]
    async fn check_with_unreachable_url_is_current_and_records_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("update-check.json");
        let now = Utc::now();
        let verdict = check_with("http://127.0.0.1:1", Some(&path), now, false).await;
        assert_eq!(verdict, Verdict::Current);
        let saved = load_cache(&path)
            .unwrap()
            .expect("attempt should be recorded");
        assert_eq!(saved.checked_at, now);
        assert_eq!(saved.url, "http://127.0.0.1:1");
    }

    #[tokio::test]
    async fn check_with_fresh_cache_skips_network() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("update-check.json");
        let now = Utc::now();
        let url = "http://127.0.0.1:1";
        let written_at = now - Duration::hours(1);
        save_cache(&path, &cache(url, written_at, Some("99.0.0"), None)).unwrap();
        assert_eq!(
            check_with(url, Some(&path), now, false).await,
            Verdict::UpdateAvailable {
                latest: v("99.0.0")
            }
        );
        // A fresh hit must not attempt a fetch, so it must not rewrite the cache
        // (a failed fetch would record a new attempt time).
        assert_eq!(
            load_cache(&path)
                .unwrap()
                .expect("cache should remain")
                .checked_at,
            written_at
        );
    }

    #[test]
    fn cache_path_skips_urls_without_a_host() {
        let dir = Path::new("/cache");
        assert!(cache_path(dir, "not a url").is_none());
        assert!(cache_path(dir, "file:///tmp/x").is_none());
        assert!(cache_path(dir, "https://dashboard.example").is_some());
    }

    #[tokio::test]
    async fn check_with_keeps_a_cooldown_per_url() {
        let dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let (a, b) = ("http://127.0.0.1:1", "http://127.0.0.1:2");
        let (a_path, b_path) = (
            cache_path(dir.path(), a).unwrap(),
            cache_path(dir.path(), b).unwrap(),
        );
        assert_ne!(a_path, b_path);
        let a_entry = cache(a, now - Duration::hours(1), Some("9.9.9"), None);
        save_cache(&a_path, &a_entry).unwrap();
        // Checking B records B's failed attempt in B's own file...
        assert_eq!(
            check_with(b, Some(&b_path), now, false).await,
            Verdict::Current
        );
        assert!(load_cache(&b_path).unwrap().is_some());
        // ...and A's fresh entry still answers without a fetch.
        assert_eq!(load_cache(&a_path).unwrap(), Some(a_entry));
        assert_eq!(
            check_with(a, Some(&a_path), now, false).await,
            Verdict::UpdateAvailable {
                latest: Version::new(9, 9, 9)
            }
        );
    }

    #[tokio::test]
    async fn check_with_cached_block_needs_live_answer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("update-check.json");
        let now = Utc::now();
        let url = "http://127.0.0.1:1";
        save_cache(
            &path,
            &cache(url, now - Duration::hours(1), None, Some("99.0.0")),
        )
        .unwrap();
        // The live re-fetch fails, so the CLI fails open and the cached minimum is dropped.
        assert_eq!(
            check_with(url, Some(&path), now, false).await,
            Verdict::Current
        );
        assert_eq!(
            load_cache(&path).unwrap(),
            Some(cache(url, now, None, None))
        );
    }

    #[tokio::test]
    async fn check_with_cached_block_lifted_by_live_answer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("update-check.json");
        let now = Utc::now();
        let body = r#"{"cli":{"version":"0.2.0","min_version":"0.1.0"}}"#;
        let (url, server) = serve(response("200 OK", body)).await;
        save_cache(
            &path,
            &cache(&url, now - Duration::hours(1), None, Some("99.0.0")),
        )
        .unwrap();
        assert_eq!(
            check_with(&url, Some(&path), now, false).await,
            Verdict::Current
        );
        server.await.unwrap();
        assert_eq!(
            load_cache(&path).unwrap(),
            Some(cache(&url, now, Some("0.2.0"), Some("0.1.0")))
        );
    }

    #[tokio::test]
    async fn check_with_live_block() {
        let body = r#"{"cli":{"version":"99.0.0","min_version":"99.0.0"}}"#;
        let (url, server) = serve(response("200 OK", body)).await;
        assert_eq!(
            check_with(&url, None, Utc::now(), false).await,
            Verdict::Unsupported {
                minimum: v("99.0.0")
            }
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn standalone_minimum_rejects_old_cli_only_on_live_answer() {
        let body = r#"{"cli":{"version":"0.2.5","min_version":"0.2.5"}}"#;
        for (current, expected) in [
            (
                "0.2.4",
                Verdict::Unsupported {
                    minimum: v("0.2.5"),
                },
            ),
            ("0.2.5", Verdict::Current),
        ] {
            let (url, server) = serve(response("200 OK", body)).await;
            assert_eq!(
                check_with_current(&v(current), &url, None, Utc::now(), false).await,
                expected
            );
            server.await.unwrap();
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("update-check.json");
        let now = Utc::now();
        let url = "http://127.0.0.1:1";
        save_cache(&path, &cache(url, now, Some("0.2.5"), Some("0.2.5"))).unwrap();
        assert_eq!(
            check_with_current(&v("0.2.4"), url, Some(&path), now, false).await,
            Verdict::Current
        );
        assert_eq!(
            load_cache(&path).unwrap(),
            Some(cache(url, now, None, None))
        );
    }
}
