//! The transparent proxy against a spy upstream. Each value in this file is synthetic.

use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use mask_proxy::{Dialect, Proxy, ProxyConfig, Route, Routes};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

/// One request as the spy upstream received it.
#[derive(Debug, Clone)]
struct Seen {
    method: Method,
    path_and_query: String,
    headers: HeaderMap,
    body: Bytes,
}

type Log = Arc<Mutex<Vec<Seen>>>;

/// Starts an upstream that records each request and answers with `respond`.
async fn spy<F, Fut>(respond: F) -> (SocketAddr, Log)
where
    F: Fn(Seen) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send,
{
    let log = Log::default();
    let recorded = Arc::clone(&log);
    let app = Router::new().fallback(move |request: Request| {
        let recorded = Arc::clone(&recorded);
        let respond = respond.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = axum::body::to_bytes(body, usize::MAX)
                .await
                .expect("spy body");
            let seen = Seen {
                method: parts.method,
                path_and_query: parts
                    .uri
                    .path_and_query()
                    .map(|pq| pq.as_str().to_owned())
                    .unwrap_or_default(),
                headers: parts.headers,
                body,
            };
            recorded.lock().expect("spy log").push(seen.clone());
            respond(seen).await
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("spy bind");
    let addr = listener.local_addr().expect("spy addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("spy serve") });
    (addr, log)
}

fn json_ok() -> Response {
    Response::builder()
        .header("content-type", "application/json")
        .body(Body::from(r#"{"ok":true}"#))
        .expect("response")
}

struct Running {
    base: String,
    _stop: oneshot::Sender<()>,
}

/// Starts the proxy with `/anthropic` and `/openai` pointed at `upstream`.
async fn proxy_to(upstream: SocketAddr, tap: Option<PathBuf>) -> Running {
    let mut routes = Routes::defaults();
    routes
        .chain_anthropic(&format!("http://{upstream}"))
        .expect("chain anthropic");
    routes.insert(
        Route::mount("/openai", &format!("http://{upstream}"), Dialect::OpenAi).expect("route"),
    );
    start(ProxyConfig {
        routes,
        tap,
        ..ProxyConfig::default()
    })
    .await
}

async fn start(config: ProxyConfig) -> Running {
    let proxy = Proxy::bind(config, 0).await.expect("bind");
    let base = format!("http://{}", proxy.local_addr());
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(async move {
        proxy
            .serve(async {
                let _ = stopped.await;
            })
            .await
            .expect("serve");
    });
    Running { base, _stop: stop }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
}

async fn error_kind(response: reqwest::Response) -> String {
    let body: serde_json::Value =
        serde_json::from_slice(&response.bytes().await.expect("body")).expect("mask error json");
    assert_eq!(body["type"], "error");
    body["error"]["type"]
        .as_str()
        .expect("error type")
        .to_owned()
}

fn tmp_file(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join(format!("{name}-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

#[tokio::test]
async fn forwards_method_path_query_and_body_bytes() {
    let (upstream, log) = spy(|_| async { json_ok() }).await;
    let proxy = proxy_to(upstream, None).await;
    // Odd spacing and key order must arrive as sent.
    let body = "{ \"model\":\"m\",\n  \"z\": 1, \"a\": [ ] }";

    let response = client()
        .post(format!("{}/anthropic/v1/messages?beta=true", proxy.base))
        .body(body)
        .send()
        .await
        .expect("send");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.text().await.expect("text"), r#"{"ok":true}"#);
    let seen = log.lock().expect("log").clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, Method::POST);
    assert_eq!(seen[0].path_and_query, "/v1/messages?beta=true");
    assert_eq!(seen[0].body, body.as_bytes());
}

#[tokio::test]
async fn bare_paths_route_by_dialect() {
    let (upstream, log) = spy(|_| async { json_ok() }).await;
    let proxy = proxy_to(upstream, None).await;

    let response = client()
        .post(format!("{}/v1/messages/count_tokens", proxy.base))
        .body("{}")
        .send()
        .await
        .expect("send");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        log.lock().expect("log")[0].path_and_query,
        "/v1/messages/count_tokens"
    );
}

#[tokio::test]
async fn head_requests_pass() {
    let (upstream, log) = spy(|_| async { Response::new(Body::empty()) }).await;
    let proxy = proxy_to(upstream, None).await;

    let response = client()
        .head(format!("{}/anthropic/api/hello", proxy.base))
        .send()
        .await
        .expect("send");

    assert_eq!(response.status(), StatusCode::OK);
    let seen = log.lock().expect("log").clone();
    assert_eq!(seen[0].method, Method::HEAD);
    assert_eq!(seen[0].path_and_query, "/api/hello");
}

#[tokio::test]
async fn request_headers_follow_the_rules() {
    let (upstream, log) = spy(|_| async { json_ok() }).await;
    let proxy = proxy_to(upstream, None).await;

    client()
        .post(format!("{}/anthropic/v1/messages", proxy.base))
        .header("authorization", "Bearer synthetic-token")
        .header("anthropic-beta", "beta-one,beta-two")
        .header("anthropic-version", "2023-06-01")
        .header("x-claude-code-session-id", "synthetic-session")
        .header("x-unknown-header", "kept")
        .header("accept-encoding", "br")
        .header("connection", "x-hop")
        .header("x-hop", "dropped")
        .body("{}")
        .send()
        .await
        .expect("send");

    let seen = log.lock().expect("log").clone();
    let headers = &seen[0].headers;
    assert_eq!(headers["authorization"], "Bearer synthetic-token");
    assert_eq!(headers["anthropic-beta"], "beta-one,beta-two");
    assert_eq!(headers["anthropic-version"], "2023-06-01");
    assert_eq!(headers["x-claude-code-session-id"], "synthetic-session");
    assert_eq!(headers["x-unknown-header"], "kept");
    // The proxy replaces `host` and asks for gzip itself.
    assert_eq!(headers["host"], upstream.to_string().as_str());
    assert_eq!(headers["accept-encoding"], "gzip");
    assert_eq!(headers["content-length"], "2");
    assert!(!headers.contains_key("x-hop"));
    assert!(!headers.contains_key("connection"));
}

#[tokio::test]
async fn upstream_errors_and_retry_headers_pass_unmodified() {
    let error =
        r#"{"type":"error","error":{"type":"rate_limit_error","message":"synthetic wording"}}"#;
    let (upstream, _log) = spy(move |_| async move {
        Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("content-type", "application/json")
            .header("retry-after", "7")
            .header("x-should-retry", "true")
            .header("anthropic-ratelimit-unified-status", "rejected")
            .header("anthropic-ratelimit-unified-reset", "1790000000")
            .header("request-id", "req_synthetic")
            .body(Body::from(error))
            .expect("response")
    })
    .await;
    let proxy = proxy_to(upstream, None).await;

    let response = client()
        .post(format!("{}/anthropic/v1/messages", proxy.base))
        .body("{}")
        .send()
        .await
        .expect("send");

    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let headers = response.headers().clone();
    assert_eq!(headers["retry-after"], "7");
    assert_eq!(headers["x-should-retry"], "true");
    assert_eq!(headers["anthropic-ratelimit-unified-status"], "rejected");
    assert_eq!(headers["anthropic-ratelimit-unified-reset"], "1790000000");
    assert_eq!(headers["request-id"], "req_synthetic");
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(response.text().await.expect("text"), error);
}

#[tokio::test]
async fn foreign_host_header_is_rejected_before_the_upstream() {
    let (upstream, log) = spy(|_| async { json_ok() }).await;
    let proxy = proxy_to(upstream, None).await;

    for host in ["evil.example", "evil.example:80", "127.0.0.1.evil.example"] {
        let response = client()
            .post(format!("{}/anthropic/v1/messages", proxy.base))
            .header("host", host)
            .body("{}")
            .send()
            .await
            .expect("send");
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{host}");
        assert_eq!(error_kind(response).await, "mask_forbidden_host");
    }
    assert!(log.lock().expect("log").is_empty());
}

#[tokio::test]
async fn localhost_host_header_is_accepted() {
    let (upstream, log) = spy(|_| async { json_ok() }).await;
    let proxy = proxy_to(upstream, None).await;

    let response = client()
        .get(format!("{}/anthropic/v1/models", proxy.base))
        .header("host", "localhost:6275")
        .send()
        .await
        .expect("send");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(log.lock().expect("log").len(), 1);
}

#[tokio::test]
async fn missing_host_header_is_rejected() {
    let (upstream, log) = spy(|_| async { json_ok() }).await;
    let proxy = proxy_to(upstream, None).await;
    let addr = proxy.base.trim_start_matches("http://");

    let mut socket = tokio::net::TcpStream::connect(addr).await.expect("connect");
    socket
        .write_all(b"GET /anthropic/v1/models HTTP/1.0\r\n\r\n")
        .await
        .expect("write");
    let mut reply = String::new();
    socket.read_to_string(&mut reply).await.expect("read");

    assert!(
        reply.starts_with("HTTP/1.0 403") || reply.starts_with("HTTP/1.1 403"),
        "{reply}"
    );
    assert!(reply.contains("mask_forbidden_host"), "{reply}");
    assert!(log.lock().expect("log").is_empty());
}

#[tokio::test]
async fn origin_header_is_rejected_before_the_upstream() {
    let (upstream, log) = spy(|_| async { json_ok() }).await;
    let proxy = proxy_to(upstream, None).await;

    let response = client()
        .post(format!("{}/anthropic/v1/messages", proxy.base))
        .header("origin", "https://evil.example")
        .body("{}")
        .send()
        .await
        .expect("send");

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(error_kind(response).await, "mask_forbidden_origin");
    assert!(log.lock().expect("log").is_empty());
}

#[tokio::test]
async fn unrouted_and_rewritable_paths_never_reach_an_upstream() {
    let (upstream, log) = spy(|_| async { json_ok() }).await;
    let proxy = proxy_to(upstream, None).await;
    let addr = proxy.base.trim_start_matches("http://").to_owned();

    let response = client()
        .get(format!("{}/admin", proxy.base))
        .send()
        .await
        .expect("send");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(error_kind(response).await, "mask_no_route");

    // A raw socket sends the dot segments as written. An HTTP client would resolve them first.
    let mut socket = tokio::net::TcpStream::connect(&addr)
        .await
        .expect("connect");
    let request = format!(
        "GET /anthropic/v1/x/../messages HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n\r\n"
    );
    socket.write_all(request.as_bytes()).await.expect("write");
    let mut reply = String::new();
    socket.read_to_string(&mut reply).await.expect("read");
    assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
    assert!(reply.contains("mask_bad_path"), "{reply}");

    assert!(log.lock().expect("log").is_empty());
}

#[tokio::test]
async fn each_chunk_reaches_the_client_before_the_next_one_exists() {
    let (chunks, receiver) = mpsc::channel::<&'static str>(1);
    let receiver = Arc::new(Mutex::new(Some(receiver)));
    let (upstream, _log) = spy(move |_| {
        let receiver = receiver
            .lock()
            .expect("receiver")
            .take()
            .expect("one request");
        async move {
            let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
                let chunk = receiver.recv().await?;
                Some((Ok::<_, std::io::Error>(Bytes::from(chunk)), receiver))
            });
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(stream))
                .expect("response")
        }
    })
    .await;
    let proxy = proxy_to(upstream, None).await;

    let mut response = client()
        .post(format!("{}/anthropic/v1/messages", proxy.base))
        .body(r#"{"stream":true}"#)
        .send()
        .await
        .expect("send");
    assert_eq!(response.headers()["content-type"], "text/event-stream");

    let wait = Duration::from_secs(5);
    for event in [
        "event: ping\ndata: {}\n\n",
        "event: message_stop\ndata: {}\n\n",
    ] {
        // The upstream holds its stream open here. The client must see this
        // chunk now, which fails if the proxy buffers the body.
        chunks.send(event).await.expect("upstream chunk");
        let got = tokio::time::timeout(wait, response.chunk())
            .await
            .expect("the proxy buffered a chunk")
            .expect("chunk")
            .expect("stream still open");
        assert_eq!(got, event.as_bytes());
    }
    drop(chunks);
    let end = tokio::time::timeout(wait, response.chunk())
        .await
        .expect("end")
        .expect("end");
    assert!(end.is_none());
}

#[tokio::test]
async fn gzip_from_the_upstream_reaches_the_client_decoded() {
    let plain = r#"{"content":"synthetic reply"}"#;
    let (upstream, _log) = spy(move |_| async move {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(plain.as_bytes()).expect("gzip");
        Response::builder()
            .header("content-type", "application/json")
            .header("content-encoding", "gzip")
            .body(Body::from(encoder.finish().expect("gzip")))
            .expect("response")
    })
    .await;
    let proxy = proxy_to(upstream, None).await;

    let response = client()
        .post(format!("{}/anthropic/v1/messages", proxy.base))
        // The test client must not decode on its own.
        .header("accept-encoding", "identity")
        .body("{}")
        .send()
        .await
        .expect("send");

    assert!(!response.headers().contains_key("content-encoding"));
    assert_eq!(response.text().await.expect("text"), plain);
}

#[tokio::test]
async fn an_encoding_mask_did_not_ask_for_is_blocked() {
    let (upstream, _log) = spy(|_| async {
        Response::builder()
            .header("content-encoding", "br")
            .body(Body::from(vec![0x1b, 0x03, 0x00]))
            .expect("response")
    })
    .await;
    let proxy = proxy_to(upstream, None).await;

    let response = client()
        .post(format!("{}/anthropic/v1/messages", proxy.base))
        .body("{}")
        .send()
        .await
        .expect("send");

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(error_kind(response).await, "mask_upstream_encoding");
}

#[tokio::test]
async fn redirects_go_back_to_the_client_and_are_not_followed() {
    let (elsewhere, elsewhere_log) = spy(|_| async { json_ok() }).await;
    let location = format!("http://{elsewhere}/v1/messages");
    let (upstream, _log) = spy(move |_| {
        let location = location.clone();
        async move {
            Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header("location", location)
                .body(Body::empty())
                .expect("response")
        }
    })
    .await;
    let proxy = proxy_to(upstream, None).await;
    let no_follow = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");

    let response = no_follow
        .post(format!("{}/anthropic/v1/messages", proxy.base))
        .body(r#"{"secret":"synthetic"}"#)
        .send()
        .await
        .expect("send");

    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert!(elsewhere_log.lock().expect("log").is_empty());
}

#[tokio::test]
async fn an_unreachable_upstream_gives_a_mask_error() {
    // Bind, read the port, and close: nothing listens there now.
    let closed = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        listener.local_addr().expect("addr")
    };
    let proxy = proxy_to(closed, None).await;

    let response = client()
        .post(format!("{}/anthropic/v1/messages?beta=true", proxy.base))
        .body("{}")
        .send()
        .await
        .expect("send");

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(error_kind(response).await, "mask_upstream_unreachable");
}

#[tokio::test]
async fn oversized_requests_are_refused() {
    let (upstream, log) = spy(|_| async { json_ok() }).await;
    let mut routes = Routes::defaults();
    routes
        .chain_anthropic(&format!("http://{upstream}"))
        .expect("chain");
    let proxy = start(ProxyConfig {
        routes,
        tap: None,
        max_request_bytes: 16,
    })
    .await;

    let response = client()
        .post(format!("{}/anthropic/v1/messages", proxy.base))
        .body("x".repeat(17))
        .send()
        .await
        .expect("send");

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(error_kind(response).await, "mask_request_too_large");
    assert!(log.lock().expect("log").is_empty());
}

#[tokio::test]
async fn tap_records_both_directions_and_redacts_credentials() {
    let (upstream, _log) = spy(|_| async {
        Response::builder()
            .header("content-type", "text/event-stream")
            .header("set-cookie", "session=synthetic-cookie")
            .body(Body::from("event: ping\ndata: {}\n\n"))
            .expect("response")
    })
    .await;
    let path = tmp_file("tap");
    let proxy = proxy_to(upstream, Some(path.clone())).await;

    let response = client()
        .post(format!("{}/anthropic/v1/messages?beta=true", proxy.base))
        .header("authorization", "Bearer synthetic-token")
        .header("x-api-key", "synthetic-key")
        .header("anthropic-beta", "beta-one")
        .body(r#"{"z":1,"a":"synthetic"}"#)
        .send()
        .await
        .expect("send");
    response.bytes().await.expect("body");

    // The response line lands once the stream ends, a moment after the client's last read.
    let mut lines = Vec::new();
    for _ in 0..100 {
        let text = std::fs::read_to_string(&path).expect("tap file");
        lines = text.lines().map(str::to_owned).collect();
        if lines.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(lines.len(), 2, "{lines:?}");
    let text = lines.join("\n");
    for credential in ["synthetic-token", "synthetic-key", "synthetic-cookie"] {
        assert!(!text.contains(credential), "tap holds {credential}");
    }

    let request: serde_json::Value = serde_json::from_str(&lines[0]).expect("request line");
    assert_eq!(request["kind"], "request");
    assert_eq!(request["seq"], 1);
    assert_eq!(request["method"], "POST");
    assert_eq!(
        request["url"],
        format!("http://{upstream}/v1/messages?beta=true")
    );
    assert_eq!(request["route"], "/anthropic");
    // Key order survives.
    assert!(
        lines[0].contains(r#""body":{"z":1,"a":"synthetic"}"#),
        "{}",
        lines[0]
    );
    let headers = request["headers"].as_array().expect("headers");
    assert!(headers.contains(&serde_json::json!(["authorization", "<redacted>"])));
    assert!(headers.contains(&serde_json::json!(["x-api-key", "<redacted>"])));
    assert!(headers.contains(&serde_json::json!(["anthropic-beta", "beta-one"])));

    let response: serde_json::Value = serde_json::from_str(&lines[1]).expect("response line");
    assert_eq!(response["kind"], "response");
    assert_eq!(response["seq"], 1);
    assert_eq!(response["status"], 200);
    assert_eq!(response["complete"], true);
    assert_eq!(response["body_text"], "event: ping\ndata: {}\n\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let _ = std::fs::remove_file(&path);
}
