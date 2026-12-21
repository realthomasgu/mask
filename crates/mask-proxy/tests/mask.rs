// masking through the proxy against a spy upstream. All values are made up.

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::StatusCode;
use mask_core::{Detector, Error, Key, Kind, Level, Masker, Span, Term, Tier};
use mask_proxy::{Attachments, Dialect, MaskConfig, ProxyConfig, Route, Routes};
use serde_json::{Value, json};

use common::{Running, Seen, client, spy, start};

const EMAIL: &str = "sarah.chen@acme-corp.com";

fn masker() -> Masker {
    let terms = vec![
        Term::new("alex", Kind::PathUser),
        Term::new("Project Falcon", Kind::Custom),
    ];
    Masker::new(Key::new([7; 32]), terms).expect("masker")
}

async fn proxy_with(upstream: SocketAddr, mask: MaskConfig, quiet: Duration) -> Running {
    let mut routes = Routes::defaults();
    let base = format!("http://{upstream}");
    routes.chain_anthropic(&base).expect("chain");
    routes.insert(Route::mount("/openai", &base, Dialect::OpenAi).expect("route"));
    start(ProxyConfig {
        routes,
        mask: Some(mask),
        quiet,
        ..ProxyConfig::default()
    })
    .await
}

async fn proxy(upstream: SocketAddr) -> Running {
    proxy_with(upstream, MaskConfig::new(masker()), Duration::from_secs(5)).await
}

fn json_reply(v: &Value) -> Response {
    Response::builder()
        .header("content-type", "application/json")
        .body(Body::from(v.to_string()))
        .expect("response")
}

fn sse_reply(body: String) -> Response {
    Response::builder()
        .header("content-type", "text/event-stream")
        .body(Body::from(body))
        .expect("response")
}

fn event(name: &str, data: &Value) -> String {
    format!("event: {name}\ndata: {data}\n\n")
}

fn text_delta(index: u64, text: &str) -> String {
    let d = json!({"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": text}});
    event("content_block_delta", &d)
}

fn json_delta(index: u64, part: &str) -> String {
    let d = json!({"type": "content_block_delta", "index": index, "delta": {"type": "input_json_delta", "partial_json": part}});
    event("content_block_delta", &d)
}

fn block_start(index: u64, block: Value) -> String {
    let d = json!({"type": "content_block_start", "index": index, "content_block": block});
    event("content_block_start", &d)
}

fn block_stop(index: u64) -> String {
    event(
        "content_block_stop",
        &json!({"type": "content_block_stop", "index": index}),
    )
}

const START: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"role\":\"assistant\",\"content\":[]}}    \n\n";
const PING: &str = "event: ping\ndata: {\"type\": \"ping\"}\n\n";
const STOP: &str = "event: message_stop\ndata: {\"type\":\"message_stop\"       }\n\n";

/// (event name, data) pairs of an SSE body
fn events(body: &str) -> Vec<(String, Value)> {
    body.split("\n\n")
        .filter(|e| !e.trim().is_empty())
        .map(|e| {
            let name = e
                .lines()
                .find_map(|l| l.strip_prefix("event: "))
                .unwrap_or("");
            let data = e
                .lines()
                .find_map(|l| l.strip_prefix("data: "))
                .unwrap_or("null");
            (
                name.to_owned(),
                serde_json::from_str(data).expect("event json"),
            )
        })
        .collect()
}

/// text of block `index`, and the joined tool json of block `index`
fn joined(body: &str, index: u64, field: &str) -> String {
    events(body)
        .iter()
        .filter(|(n, d)| n == "content_block_delta" && d["index"] == index)
        .filter_map(|(_, d)| d["delta"][field].as_str().map(str::to_owned))
        .collect()
}

fn body_of(seen: &Seen) -> Value {
    serde_json::from_slice(&seen.body).expect("upstream body is json")
}

/// first whitespace-separated token that holds `mark`
fn token(text: &str, mark: &str) -> String {
    text.split_whitespace()
        .find(|t| t.contains(mark))
        .unwrap_or_else(|| panic!("no {mark} in {text}"))
        .trim_end_matches(['.', ','])
        .to_owned()
}

async fn post(proxy: &Running, path: &str, body: &Value) -> reqwest::Response {
    client()
        .post(format!("{}{path}", proxy.base))
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .await
        .expect("send")
}

async fn json_of(response: reqwest::Response) -> Value {
    serde_json::from_slice(&response.bytes().await.expect("body")).expect("json")
}

async fn blocked(response: reqwest::Response) -> String {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: Value = serde_json::from_slice(&response.bytes().await.expect("body")).expect("json");
    assert_eq!(body["error"]["type"], "mask_blocked");
    body["error"]["message"]
        .as_str()
        .expect("message")
        .to_owned()
}

/// same keys in the same order, same lengths, same non-string values
fn same_shape(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y)
                    .all(|((ka, va), (kb, vb))| ka == kb && same_shape(va, vb))
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(va, vb)| same_shape(va, vb))
        }
        (Value::String(_), Value::String(_)) => true,
        _ => a == b,
    }
}

fn first_turn() -> Value {
    json!({
        "model": "claude-test-1",
        "messages": [{
            "role": "user",
            "content": [{"type": "text", "text": format!("Mail {EMAIL} about Project Falcon. My files sit in /Users/alex/work.")}]
        }],
        "system": [
            {"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.353.7d5; cc_entrypoint=sdk-cli;"},
            {"type": "text", "text": "The home directory is /Users/alex.", "cache_control": {"type": "ephemeral"}}
        ],
        "tools": [{
            "name": "Write",
            "description": "Writes a file below /Users/alex.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "description": {"type": "string", "description": "Ask alex first."},
                    "file_path": {"type": "string", "enum": ["/Users/alex/a", "b"], "default": "/Users/alex/a"}
                },
                "required": ["description", "file_path"]
            }
        }],
        "metadata": {"user_id": "{\"device_id\":\"00ff\"}"},
        "max_tokens": 1024,
        "thinking": {"type": "adaptive", "display": "omitted"},
        "safeguards": [{"type": "dangerous_tool_use", "classifier_context": {"home_dir": "/Users/alex", "user_identity": "alex", "v": 1}}],
        "stream": true
    })
}

#[tokio::test]
async fn a_plain_reply_comes_back_with_real_values() {
    let (upstream, log) = spy(|seen: Seen| async move {
        let text = body_of(&seen)["messages"][0]["content"][0]["text"]
            .as_str()
            .expect("text")
            .to_owned();
        let fake = token(&text, "@");
        json_reply(&json!({
            "id": "msg_01", "type": "message", "role": "assistant",
            "content": [
                {"type": "text", "text": format!("Sent to {fake}.")},
                {"type": "tool_use", "id": "toolu_01", "name": "Write", "input": {"to": [fake], "n": 2}}
            ],
            "usage": {"input_tokens": 3, "output_tokens": 0.5}
        }))
    })
    .await;
    let proxy = proxy(upstream).await;
    let mut body = first_turn();
    body["stream"] = json!(false);

    let response = post(&proxy, "/anthropic/v1/messages?beta=true", &body).await;
    assert_eq!(response.status(), StatusCode::OK);
    let reply = json_of(response).await;
    assert_eq!(reply["content"][0]["text"], format!("Sent to {EMAIL}."));
    assert_eq!(reply["content"][1]["input"]["to"][0], EMAIL);
    assert_eq!(reply["usage"]["output_tokens"], 0.5);

    let seen = log.lock().expect("log").clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].path_and_query, "/v1/messages?beta=true");
    let sent = String::from_utf8_lossy(&seen[0].body).into_owned();
    for canary in [EMAIL, "acme-corp", "alex", "Project Falcon"] {
        assert!(
            !sent.contains(canary),
            "{canary} reached the upstream: {sent}"
        );
    }
}

#[tokio::test]
async fn only_string_values_change() {
    let (upstream, log) = spy(|_| async { json_reply(&json!({"content": []})) }).await;
    let proxy = proxy(upstream).await;
    let body = first_turn();

    post(&proxy, "/anthropic/v1/messages", &body).await;
    let sent = body_of(&log.lock().expect("log")[0]);
    assert!(same_shape(&body, &sent), "{sent}");
    assert_ne!(body, sent);
    // these go out as they came
    for path in [
        "/model",
        "/system/0/text",
        "/metadata",
        "/thinking",
        "/tools/0/name",
        "/tools/0/input_schema/required",
        "/tools/0/input_schema/type",
        "/safeguards/0/type",
        "/system/1/cache_control",
    ] {
        assert_eq!(body.pointer(path), sent.pointer(path), "{path}");
    }
    // and these do not
    for path in [
        "/system/1/text",
        "/tools/0/description",
        "/tools/0/input_schema/properties/description/description",
        "/tools/0/input_schema/properties/file_path/enum/0",
        "/tools/0/input_schema/properties/file_path/default",
        "/safeguards/0/classifier_context/home_dir",
        "/safeguards/0/classifier_context/user_identity",
        "/messages/0/content/0/text",
    ] {
        assert_ne!(body.pointer(path), sent.pointer(path), "{path}");
    }
    // one user, one fake, wherever it shows up
    let user = sent["safeguards"][0]["classifier_context"]["user_identity"]
        .as_str()
        .expect("user");
    assert_eq!(
        sent["system"][1]["text"],
        format!("The home directory is /Users/{user}.")
    );
    assert_eq!(
        sent["tools"][0]["input_schema"]["properties"]["file_path"]["enum"][1],
        "b"
    );
}

#[tokio::test]
async fn a_clean_body_goes_out_byte_for_byte() {
    let (upstream, log) = spy(|_| async { json_reply(&json!({"content": []})) }).await;
    let proxy = proxy(upstream).await;
    let body = "{ \"model\":\"m\",\n  \"max_tokens\": 1.0, \"messages\": [ {\"role\":\"user\",\"content\":\"caf\\u00e9 at noon\"} ] }";

    let response = client()
        .post(format!("{}/anthropic/v1/messages", proxy.base))
        .body(body)
        .send()
        .await
        .expect("send");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(log.lock().expect("log")[0].body, body.as_bytes());
}

fn stream_for(seen: &Seen) -> String {
    let text = body_of(seen)["messages"][0]["content"][0]["text"]
        .as_str()
        .expect("text")
        .to_owned();
    let fake = token(&text, "@");
    let home = token(&text, "/Users/");
    let (a, rest) = fake.split_at(3);
    let (b, c) = rest.split_at(rest.len() / 2);
    let args = json!({"file_path": format!("{home}/note.txt"), "content": format!("To: {fake}\nLine \"two\" é"), "n": 3}).to_string();
    let cut = args.len() / 3;
    [
        START.to_owned(),
        block_start(0, json!({"type": "text", "text": ""})),
        PING.to_owned(),
        text_delta(0, "I will mail "),
        text_delta(0, a),
        text_delta(0, b),
        text_delta(0, &format!("{c} and also support@example-corp.io")),
        block_stop(0),
        block_start(
            1,
            json!({"type": "tool_use", "id": "toolu_01", "name": "Write", "input": {}}),
        ),
        json_delta(1, ""),
        json_delta(1, &args[..cut]),
        json_delta(1, &args[cut..2 * cut]),
        json_delta(1, &args[2 * cut..]),
        block_stop(1),
        event(
            "message_delta",
            &json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}}),
        ),
        STOP.to_owned(),
    ]
    .concat()
}

/// what a client would send next: the first turn plus the reply it saw
fn second_turn(text: &str, input: &Value) -> Value {
    let mut body = first_turn();
    let msgs = body["messages"].as_array_mut().expect("messages");
    msgs.push(json!({"role": "assistant", "content": [
        {"type": "thinking", "thinking": "", "signature": "c2lnbmF0dXJl"},
        {"type": "text", "text": text},
        {"type": "tool_use", "id": "toolu_01", "name": "Write", "input": input, "caller": {"type": "direct"}}
    ]}));
    msgs.push(json!({"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "toolu_01", "content": "wrote /Users/alex/work/note.txt"}
    ]}));
    body
}

#[tokio::test]
async fn a_streamed_reply_is_rehydrated_and_the_next_turn_sends_the_models_bytes() {
    let (upstream, log) = spy(|seen: Seen| async move { sse_reply(stream_for(&seen)) }).await;
    let proxy = proxy(upstream).await;

    let response = post(&proxy, "/anthropic/v1/messages?beta=true", &first_turn()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let got = response.text().await.expect("text");

    // untouched events keep their bytes
    assert!(got.starts_with(START), "{got}");
    assert!(got.contains(PING));
    assert!(got.ends_with(STOP));
    let text = joined(&got, 0, "text");
    assert_eq!(
        text,
        format!("I will mail {EMAIL} and also support@example-corp.io")
    );
    let args = joined(&got, 1, "partial_json");
    let input: Value = serde_json::from_str(&args).expect("tool json");
    assert_eq!(
        input,
        json!({"file_path": "/Users/alex/work/note.txt", "content": format!("To: {EMAIL}\nLine \"two\" é"), "n": 3})
    );
    let names: Vec<String> = events(&got).into_iter().map(|e| e.0).collect();
    let stops = names.iter().filter(|n| *n == "content_block_stop").count();
    assert_eq!(stops, 2);

    // next turn, as the client saw it
    let response = post(
        &proxy,
        "/anthropic/v1/messages?beta=true",
        &second_turn(&text, &input),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let _ = response.bytes().await;

    let seen = log.lock().expect("log").clone();
    let (one, two) = (body_of(&seen[0]), body_of(&seen[1]));
    let said = joined(&stream_for(&seen[0]), 0, "text");
    let called: Value =
        serde_json::from_str(&joined(&stream_for(&seen[0]), 1, "partial_json")).expect("json");
    let echo = &two["messages"][1]["content"];
    assert_eq!(echo[1]["text"], said);
    assert_eq!(echo[2]["input"], called);
    assert_eq!(
        echo[0],
        json!({"type": "thinking", "thinking": "", "signature": "c2lnbmF0dXJl"})
    );
    // history is stable
    assert_eq!(two["messages"][0], one["messages"][0]);
    assert_eq!(two["system"], one["system"]);
    assert_eq!(two["tools"], one["tools"]);
    let home = token(
        one["messages"][0]["content"][0]["text"]
            .as_str()
            .expect("text"),
        "/Users/",
    );
    assert_eq!(
        two["messages"][2]["content"][0]["content"],
        format!("wrote {home}/note.txt")
    );
    for body in [&seen[0].body, &seen[1].body] {
        let sent = String::from_utf8_lossy(body);
        for canary in [EMAIL, "acme-corp", "alex", "Project Falcon"] {
            assert!(!sent.contains(canary), "{canary} reached the upstream");
        }
    }
}

#[tokio::test]
async fn pins_outlive_the_process() {
    let cache = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("pins-{}.redb", std::process::id()));
    let _ = std::fs::remove_file(&cache);
    let config = || {
        let mut c = MaskConfig::new(masker());
        c.cache = Some(cache.clone());
        c
    };
    let (upstream, log) = spy(|seen: Seen| async move { sse_reply(stream_for(&seen)) }).await;

    let first = proxy_with(upstream, config(), Duration::from_secs(5)).await;
    let got = post(&first, "/anthropic/v1/messages", &first_turn())
        .await
        .text()
        .await
        .expect("text");
    let text = joined(&got, 0, "text");
    let input: Value = serde_json::from_str(&joined(&got, 1, "partial_json")).expect("json");
    drop(first);
    // the flush runs after the stream ends
    tokio::time::sleep(Duration::from_millis(300)).await;

    let second = proxy_with(upstream, config(), Duration::from_secs(5)).await;
    let _ = post(
        &second,
        "/anthropic/v1/messages",
        &second_turn(&text, &input),
    )
    .await
    .bytes()
    .await;

    let seen = log.lock().expect("log").clone();
    let two = body_of(&seen[1]);
    assert_eq!(
        two["messages"][1]["content"][1]["text"],
        joined(&stream_for(&seen[0]), 0, "text")
    );
    assert_eq!(two["messages"][0], body_of(&seen[0])["messages"][0]);
    // the cache file holds hashes and fakes
    let disk = std::fs::read(&cache).expect("cache file");
    for canary in [EMAIL, "acme-corp", "alex", "Falcon"] {
        let hit = disk.windows(canary.len()).any(|w| w == canary.as_bytes());
        assert!(!hit, "{canary} is in the cache file");
    }
    let _ = std::fs::remove_file(&cache);
}

#[tokio::test]
async fn pings_go_out_while_tool_arguments_pile_up() {
    let (upstream, _log) = spy(|_| async {
        let parts = vec![
            [
                START.to_owned(),
                block_start(
                    0,
                    json!({"type": "tool_use", "id": "toolu_01", "name": "Write", "input": {}}),
                ),
            ]
            .concat(),
            json_delta(0, "{\"a\": "),
            json_delta(0, "\"b"),
            json_delta(0, "c\"}"),
            [block_stop(0), STOP.to_owned()].concat(),
        ];
        let stream = futures_util::stream::unfold(parts.into_iter(), |mut parts| async move {
            let part = parts.next()?;
            tokio::time::sleep(Duration::from_millis(250)).await;
            Some((Ok::<_, std::io::Error>(Bytes::from(part)), parts))
        });
        Response::builder()
            .header("content-type", "text/event-stream")
            .body(Body::from_stream(stream))
            .expect("response")
    })
    .await;
    let proxy = proxy_with(
        upstream,
        MaskConfig::new(masker()),
        Duration::from_millis(100),
    )
    .await;

    let got = post(&proxy, "/anthropic/v1/messages", &first_turn())
        .await
        .text()
        .await
        .expect("text");
    let names: Vec<String> = events(&got).into_iter().map(|e| e.0).collect();
    let pings = names.iter().filter(|n| *n == "ping").count();
    assert!(pings >= 2, "{names:?}");
    assert_eq!(joined(&got, 0, "partial_json"), "{\"a\": \"bc\"}");
    let deltas = names.iter().filter(|n| *n == "content_block_delta").count();
    assert_eq!(deltas, 1, "{names:?}");
}

#[tokio::test]
async fn a_value_in_a_field_mask_leaves_alone_blocks_the_request() {
    let (upstream, log) = spy(|_| async { json_reply(&json!({"content": []})) }).await;
    let proxy = proxy(upstream).await;

    // a dictionary term where no rule reaches
    let mut body = first_turn();
    body["metadata"]["user_id"] = json!("alex");
    let why = blocked(post(&proxy, "/anthropic/v1/messages", &body).await).await;
    assert!(why.contains("/metadata/user_id"), "{why}");
    assert!(!why.contains("alex"));

    // a value found in one place and missed in another
    let mut body = first_turn();
    body["tools"][0]["name"] = json!(EMAIL);
    let why = blocked(post(&proxy, "/anthropic/v1/messages", &body).await).await;
    assert!(why.contains("/tools/0/name"), "{why}");

    // a key
    let mut body = first_turn();
    body["messages"][0]["Project Falcon"] = json!(1);
    blocked(post(&proxy, "/anthropic/v1/messages", &body).await).await;

    assert!(log.lock().expect("log").is_empty());
}

#[tokio::test]
async fn a_body_that_does_not_parse_is_blocked() {
    let (upstream, log) = spy(|_| async { json_reply(&json!({})) }).await;
    let proxy = proxy(upstream).await;
    for (path, kind) in [
        ("/anthropic/v1/messages", "text/plain"),
        ("/openai/v1/chat/completions", "application/json"),
    ] {
        let response = client()
            .post(format!("{}{path}", proxy.base))
            .header("content-type", kind)
            .body(format!("{{\"messages\": [\"{EMAIL}\""))
            .send()
            .await
            .expect("send");
        blocked(response).await;
    }
    assert!(log.lock().expect("log").is_empty());
}

#[tokio::test]
async fn a_failing_detector_blocks_the_request() {
    struct Broken;
    impl Detector for Broken {
        fn scan(&self, _: &str, _: Level, _: &mut Vec<Span>) -> Result<(), Error> {
            Err(Error::Detect("boom".to_owned()))
        }
    }
    let (upstream, log) = spy(|_| async { json_reply(&json!({})) }).await;
    let mut masker = masker();
    masker.add(Tier::Pii, Box::new(Broken));
    let proxy = proxy_with(upstream, MaskConfig::new(masker), Duration::from_secs(5)).await;

    let why = blocked(post(&proxy, "/anthropic/v1/messages", &first_turn()).await).await;
    assert!(why.contains("detector"), "{why}");
    assert!(log.lock().expect("log").is_empty());
}

#[tokio::test]
async fn count_tokens_sees_the_same_fakes() {
    let (upstream, log) = spy(|_| async { json_reply(&json!({"input_tokens": 12})) }).await;
    let proxy = proxy(upstream).await;
    let mut body = first_turn();
    body.as_object_mut().expect("object").remove("stream");

    let counted = post(&proxy, "/anthropic/v1/messages/count_tokens", &body).await;
    assert_eq!(counted.text().await.expect("text"), "{\"input_tokens\":12}");
    post(&proxy, "/anthropic/v1/messages", &body).await;

    let seen = log.lock().expect("log").clone();
    assert_eq!(seen[0].body, seen[1].body);
    assert!(!String::from_utf8_lossy(&seen[0].body).contains("alex"));
}

#[tokio::test]
async fn upstream_errors_pass_as_they_are() {
    let (upstream, _log) = spy(|seen: Seen| async move {
        let text = body_of(&seen)["messages"][0]["content"][0]["text"]
            .as_str()
            .expect("text")
            .to_owned();
        let body = format!(
            "{{\"type\":\"error\",  \"error\":{{\"message\":\"bad {}\"}}}}",
            token(&text, "@")
        );
        Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("content-type", "application/json")
            .header("retry-after", "7")
            .body(Body::from(body))
            .expect("response")
    })
    .await;
    let proxy = proxy(upstream).await;

    let response = post(&proxy, "/anthropic/v1/messages", &first_turn()).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers()["retry-after"], "7");
    let text = response.text().await.expect("text");
    assert!(
        text.starts_with("{\"type\":\"error\",  \"error\""),
        "{text}"
    );
    assert!(!text.contains(EMAIL));
}

#[tokio::test]
async fn other_json_routes_mask_and_restore_string_leaves() {
    let (upstream, log) = spy(|seen: Seen| async move {
        let text = body_of(&seen)["messages"][0]["content"]
            .as_str()
            .expect("text")
            .to_owned();
        json_reply(
            &json!({"choices": [{"message": {"content": format!("got {}", token(&text, "@"))}}]}),
        )
    })
    .await;
    let proxy = proxy(upstream).await;
    let body = json!({"model": "gpt-test", "id": "alex", "messages": [{"role": "user", "content": format!("mail {EMAIL} now")}]});

    // ids are skipped, and the verifier catches the term in one
    blocked(post(&proxy, "/openai/v1/chat/completions", &body).await).await;

    let mut body = body;
    body["id"] = json!("req_1");
    let reply = json_of(post(&proxy, "/openai/v1/chat/completions", &body).await).await;
    assert_eq!(
        reply["choices"][0]["message"]["content"],
        format!("got {EMAIL}")
    );
    let seen = log.lock().expect("log").clone();
    assert_eq!(seen.len(), 1);
    assert!(!String::from_utf8_lossy(&seen[0].body).contains("acme-corp"));
}

#[tokio::test]
async fn attachments_follow_the_policy() {
    let (upstream, log) = spy(|_| async { json_reply(&json!({"content": []})) }).await;
    let image = json!({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "aGVsbG8gYWxleA=="}});
    let doc = json!({"type": "document", "title": "notes for alex", "source": {"type": "text", "media_type": "text/plain", "data": format!("call {EMAIL}")}});
    let mut body = first_turn();
    body["messages"][0]["content"] = json!([image, doc]);

    let open = proxy(upstream).await;
    assert_eq!(
        post(&open, "/anthropic/v1/messages", &body).await.status(),
        StatusCode::OK
    );
    let sent = body_of(&log.lock().expect("log")[0]);
    let got = &sent["messages"][0]["content"];
    assert_eq!(got[0], body["messages"][0]["content"][0]);
    assert!(!got[1].to_string().contains("alex"));
    assert!(!got[1].to_string().contains("acme-corp"));

    let mut strict = MaskConfig::new(masker());
    strict.attachments = Attachments::Block;
    let shut = proxy_with(upstream, strict, Duration::from_secs(5)).await;
    let why = blocked(post(&shut, "/anthropic/v1/messages", &body).await).await;
    assert!(why.contains("attachment"), "{why}");
    let multipart = client()
        .post(format!("{}/anthropic/v1/files", shut.base))
        .header("content-type", "multipart/form-data; boundary=x")
        .body("--x\r\n\r\nbytes\r\n--x--")
        .send()
        .await
        .expect("send");
    blocked(multipart).await;
    assert_eq!(log.lock().expect("log").len(), 1);
}

fn fixture(name: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/claude-code")
        .join(name);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .lines()
        .map(|l| serde_json::from_str(l).expect("fixture line"))
        .collect()
}

/// content blocks of a streamed reply, tool input parsed
fn assembled(body: &str) -> Vec<Value> {
    let mut blocks: Vec<Value> = Vec::new();
    let mut args: Vec<String> = Vec::new();
    for (name, d) in events(body) {
        let i = d["index"].as_u64().unwrap_or(0) as usize;
        match name.as_str() {
            "content_block_start" => {
                blocks.push(d["content_block"].clone());
                args.push(String::new());
            }
            "content_block_delta" => match d["delta"]["type"].as_str() {
                Some("text_delta") => {
                    let so_far = blocks[i]["text"].as_str().unwrap_or("").to_owned();
                    blocks[i]["text"] = json!(so_far + d["delta"]["text"].as_str().unwrap_or(""));
                }
                Some("input_json_delta") => {
                    args[i].push_str(d["delta"]["partial_json"].as_str().unwrap_or(""))
                }
                Some("signature_delta") => blocks[i]["signature"] = d["delta"]["signature"].clone(),
                _ => {}
            },
            _ => {}
        }
    }
    for (b, a) in blocks.iter_mut().zip(args) {
        if !a.is_empty() {
            b["input"] = serde_json::from_str(&a).expect("tool json");
        }
    }
    blocks
}

// each captured Claude Code session, replayed through the proxy
#[tokio::test]
async fn captured_sessions_replay_clean() {
    for name in [
        "print-ok.jsonl",
        "tool-call.jsonl",
        "thinking.jsonl",
        "streamed.jsonl",
    ] {
        let lines = fixture(name);
        let turns: Vec<(Value, String)> = lines
            .iter()
            .filter(|l| l["kind"] == "request" && l["method"] == "POST")
            .map(|req| {
                let reply = lines
                    .iter()
                    .find(|l| l["kind"] == "response" && l["seq"] == req["seq"])
                    .expect("reply");
                (
                    req["body"].clone(),
                    reply["body_text"].as_str().expect("sse").to_owned(),
                )
            })
            .collect();
        assert!(!turns.is_empty(), "{name}");

        let replies: Arc<Vec<String>> = Arc::new(turns.iter().map(|t| t.1.clone()).collect());
        let next = Arc::new(AtomicUsize::new(0));
        let (upstream, log) = spy(move |_| {
            let (replies, next) = (Arc::clone(&replies), Arc::clone(&next));
            async move { sse_reply(replies[next.fetch_add(1, Ordering::SeqCst)].clone()) }
        })
        .await;
        let proxy = proxy(upstream).await;

        let mut said: Vec<Value> = Vec::new();
        for (i, (body, reply)) in turns.iter().enumerate() {
            let response = post(&proxy, "/anthropic/v1/messages?beta=true", body).await;
            assert_eq!(response.status(), StatusCode::OK, "{name} turn {i}");
            let got = response.text().await.expect("text");
            // no fake in these replies, so the client sees what the provider sent
            assert_eq!(assembled(&got), assembled(reply), "{name} turn {i}");
            for raw in [
                PING,
                "event: message_stop\ndata: {\"type\":\"message_stop\"",
            ] {
                assert_eq!(
                    got.matches(raw).count(),
                    reply.matches(raw).count(),
                    "{name} turn {i}"
                );
            }
            let start = reply.split("\n\n").next().expect("first event");
            assert!(got.starts_with(start), "{name} turn {i}");

            let sent = body_of(&log.lock().expect("log")[i]);
            assert!(same_shape(body, &sent), "{name} turn {i}");
            let text = sent.to_string();
            assert!(!text.contains("alex"), "{name} turn {i}");
            assert_eq!(sent["system"][0], body["system"][0]);
            assert_eq!(sent["metadata"], body["metadata"]);
            // what the model said in an earlier turn goes back as it was said
            for m in sent["messages"].as_array().expect("messages") {
                if m["role"] != "assistant" {
                    continue;
                }
                for b in m["content"].as_array().expect("blocks") {
                    let known = said.iter().any(|s| {
                        s["type"] == b["type"]
                            && s.get("text") == b.get("text")
                            && s.get("input") == b.get("input")
                    });
                    assert!(known, "{name} turn {i}: {b}");
                }
            }
            said.extend(assembled(reply));
        }
    }
}
