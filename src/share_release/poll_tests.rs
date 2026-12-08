// These loopback fixtures exercise CLI polling only. Gateway identity resolution,
// shared rate-limit budgets, and their production wiring belong to Platform tests.
use super::*;
use axum::{
    Json, Router,
    http::{StatusCode, header::RETRY_AFTER},
    response::{IntoResponse, Response},
    routing::post,
};
use std::sync::{Arc, Mutex};

type Calls = Arc<Mutex<Vec<Value>>>;
struct Mock {
    url: String,
    calls: Calls,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn server(reply: impl Fn(usize, &Value) -> Response + Send + Sync + 'static) -> Mock {
    let calls: Calls = Arc::default();
    let recorded = calls.clone();
    let reply = Arc::new(reply);
    let app = Router::new().route(
        "/status",
        post(move |Json(body): Json<Value>| {
            let calls = recorded.clone();
            let reply = reply.clone();
            async move {
                let mut calls = calls.lock().unwrap();
                calls.push(body.clone());
                reply(calls.len() - 1, &body)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/status", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Mock { url, calls, task }
}
fn throttled() -> Response {
    // Retry-After is realistic protocol input, not a copy of gateway policy.
    // The current CLI uses its own bounded exponential backoff for any 429.
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(RETRY_AFTER, "1")],
        "throttled",
    )
        .into_response()
}
fn complete() -> Response {
    Json(json!({"status":"complete", "assertion": {
        "id":"AQ", "rawId":"AQ", "type":"public-key", "extensions":{},
        "response":{"authenticatorData":"AQ", "clientDataJSON":"AQ", "signature":"AQ", "userHandle":null}
    }})).into_response()
}
fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

#[tokio::test]
async fn throttling_with_retry_after_backs_off_caps_and_resets_without_replacing_token() {
    let mock = server(|n, _| match n {
        0 | 2..=3 => throttled(),
        1 => StatusCode::TOO_MANY_REQUESTS.into_response(),
        4 => Json(json!({"status":"pending"})).into_response(),
        _ => complete(),
    })
    .await;
    let credential = tokio::time::timeout(Duration::from_secs(30), async {
        let (sleeps, mut requested_sleeps) = tokio::sync::mpsc::unbounded_channel();
        let client = client();
        let polling =
            poll_browser_assertion_with_sleep(&client, &mock.url, "same-token", move |delay| {
                let sleeps = sleeps.clone();
                async move {
                    let (resume, permit) = tokio::sync::oneshot::channel();
                    sleeps.send((delay, resume)).unwrap();
                    permit.await.unwrap();
                }
            });
        tokio::pin!(polling);
        let expected_delays = [2, 4, 8, 16, 16, 2].map(Duration::from_secs);
        let mut delays = Vec::new();
        for (completed_calls, expected_delay) in expected_delays.into_iter().enumerate() {
            let (delay, resume) = tokio::select! {
                biased;
                result = &mut polling => panic!("poll completed before all sleeps: {result:?}"),
                requested = requested_sleeps.recv() => requested.unwrap(),
            };
            assert_eq!(delay, expected_delay);
            assert_eq!(mock.calls.lock().unwrap().len(), completed_calls);
            delays.push(delay);
            resume.send(()).unwrap();
        }
        let credential = polling.await.unwrap();
        assert_eq!(delays, expected_delays);
        credential
    })
    .await
    .expect("controlled polling must complete without waiting for real backoff delays");
    assert_eq!(credential.id, "AQ");
    let calls = mock.calls.lock().unwrap();
    assert_eq!(calls.len(), 6);
    for body in calls.iter() {
        assert_eq!(body, &json!({"token":"same-token"}));
    }
}

#[tokio::test]
async fn persistent_throttling_obeys_the_callers_deadline() {
    let mock = server(|_, _| throttled()).await;
    assert!(
        tokio::time::timeout(
            Duration::from_secs(7),
            poll_browser_assertion(&client(), &mock.url, "expired")
        )
        .await
        .is_err()
    );
    assert_eq!(mock.calls.lock().unwrap().len(), 2);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(mock.calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn non_throttling_errors_and_invalid_responses_are_terminal() {
    for status in [
        StatusCode::FORBIDDEN,
        StatusCode::GONE,
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::OK,
    ] {
        let mock = server(move |_, _| (status, "not JSON").into_response()).await;
        assert!(
            poll_browser_assertion(&client(), &mock.url, "token")
                .await
                .is_err()
        );
        assert_eq!(mock.calls.lock().unwrap().len(), 1);
    }
    let mock = server(|_, _| "x".repeat(2 * 1024 * 1024 + 1).into_response()).await;
    assert!(
        poll_browser_assertion(&client(), &mock.url, "token")
            .await
            .unwrap_err()
            .to_string()
            .contains("response too large")
    );
    assert_eq!(mock.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn concurrent_approvals_back_off_and_resume_without_retry_storms() {
    let mock = server(|n, _| match n {
        0..=1 => throttled(),
        2..=3 => Json(json!({"status":"pending"})).into_response(),
        _ => complete(),
    })
    .await;
    let (alice, bob) = tokio::time::timeout(Duration::from_secs(30), async {
        let (sleeps, mut requested_sleeps) = tokio::sync::mpsc::unbounded_channel();
        let client = client();
        let poll = |token: &'static str| {
            let sleeps = sleeps.clone();
            poll_browser_assertion_with_sleep(&client, &mock.url, token, move |delay| {
                let sleeps = sleeps.clone();
                async move {
                    let (resume, permit) = tokio::sync::oneshot::channel();
                    sleeps.send((token, delay, resume)).unwrap();
                    permit.await.unwrap();
                }
            })
        };
        let approvals = async { tokio::try_join!(poll("alice"), poll("bob")) };
        tokio::pin!(approvals);
        for (round, seconds) in [2, 4, 2].into_iter().enumerate() {
            let mut tokens = Vec::new();
            let mut resumes = Vec::new();
            for _ in 0..2 {
                let (token, delay, resume) = tokio::select! {
                    biased;
                    result = &mut approvals => panic!("approvals completed before all sleeps: {result:?}"),
                    requested = requested_sleeps.recv() => requested.unwrap(),
                };
                assert_eq!(delay, Duration::from_secs(seconds));
                tokens.push(token);
                resumes.push(resume);
            }
            tokens.sort_unstable();
            assert_eq!(tokens, ["alice", "bob"]);
            // Neither poll may send a request until its sleep is released.
            assert_eq!(mock.calls.lock().unwrap().len(), round * 2);
            for resume in resumes {
                resume.send(()).unwrap();
            }
        }
        approvals.await.unwrap()
    })
    .await
    .expect("concurrent polling must not wait for real backoff delays");
    assert_eq!(alice.id, "AQ");
    assert_eq!(bob.id, "AQ");
    let calls = mock.calls.lock().unwrap();
    assert_eq!(calls.len(), 6);
    for token in ["alice", "bob"] {
        assert_eq!(
            calls.iter().filter(|body| body["token"] == token).count(),
            3
        );
    }
}
