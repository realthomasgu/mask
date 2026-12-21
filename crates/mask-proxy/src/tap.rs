//! `--tap <file>`: a JSONL record of what the upstream receives and returns.
//!
//! Each request writes one line and each response writes one line. The two
//! share a `seq`. Credential headers go out as `<redacted>`. For now the
//! bodies pass through unmasked, so the tap holds real text. Once masking
//! lands it holds the provider's view, which is fakes.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures_util::Stream;
use http::{HeaderMap, Method, StatusCode};
use serde_json::{Map, Value, json};

/// Header names whose values never reach the tap file.
const CREDENTIAL_HEADERS: [&str; 7] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
];

/// Substrings that mark a header as a credential on any provider.
const CREDENTIAL_HINTS: [&str; 4] = ["token", "secret", "api-key", "apikey"];

pub struct Tap {
    file: Mutex<File>,
    seq: AtomicU64,
}

impl Tap {
    /// Opens `path` for append. A new file gets mode 0600.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        Ok(Self {
            file: Mutex::new(options.open(path)?),
            seq: AtomicU64::new(0),
        })
    }

    /// Records an outbound request and returns its sequence number.
    pub fn request(
        &self,
        method: &Method,
        url: &str,
        route: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> u64 {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let mut line = Map::new();
        line.insert("seq".into(), json!(seq));
        line.insert("kind".into(), json!("request"));
        line.insert("ts_ms".into(), json!(now_ms()));
        line.insert("method".into(), json!(method.as_str()));
        line.insert("url".into(), json!(url));
        line.insert("route".into(), json!(route));
        line.insert("headers".into(), header_pairs(headers));
        insert_body(&mut line, body);
        self.write(&Value::Object(line));
        seq
    }

    /// Records an inbound response. Streamed bodies go through [`TapStream`],
    /// which calls this at the end of the stream.
    pub fn response(
        &self,
        seq: u64,
        status: StatusCode,
        headers: &HeaderMap,
        body: &[u8],
        complete: bool,
    ) {
        let mut line = Map::new();
        line.insert("seq".into(), json!(seq));
        line.insert("kind".into(), json!("response"));
        line.insert("ts_ms".into(), json!(now_ms()));
        line.insert("status".into(), json!(status.as_u16()));
        line.insert("complete".into(), json!(complete));
        line.insert("headers".into(), header_pairs(headers));
        insert_body(&mut line, body);
        self.write(&Value::Object(line));
    }

    fn write(&self, line: &Value) {
        let Ok(mut bytes) = serde_json::to_vec(line) else {
            return;
        };
        bytes.push(b'\n');
        // One `write_all` per line keeps concurrent requests from interleaving.
        // A full disk loses tap lines and leaves the proxied traffic alone.
        if let Ok(mut file) = self.file.lock() {
            let _ = file.write_all(&bytes);
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn is_credential(name: &str) -> bool {
    CREDENTIAL_HEADERS.contains(&name) || CREDENTIAL_HINTS.iter().any(|hint| name.contains(hint))
}

/// Headers as `[name, value]` pairs, in order, with credentials redacted.
fn header_pairs(headers: &HeaderMap) -> Value {
    let pairs = headers
        .iter()
        .map(|(name, value)| {
            let shown = if is_credential(name.as_str()) {
                "<redacted>".to_owned()
            } else {
                String::from_utf8_lossy(value.as_bytes()).into_owned()
            };
            json!([name.as_str(), shown])
        })
        .collect();
    Value::Array(pairs)
}

/// Stores the body as `body` (parsed JSON), `body_text` (other UTF-8), or
/// `body_base64` (binary). An empty body adds no key.
fn insert_body(line: &mut Map<String, Value>, body: &[u8]) {
    if body.is_empty() {
        return;
    }
    if let Ok(value) = serde_json::from_slice::<Value>(body) {
        line.insert("body".into(), value);
    } else if let Ok(text) = std::str::from_utf8(body) {
        line.insert("body_text".into(), json!(text));
    } else {
        line.insert("body_base64".into(), json!(STANDARD.encode(body)));
    }
}

/// Copies a response body into the tap as it streams to the client.
///
/// Each chunk passes through as it arrives. The tap line goes out at the end
/// of the stream, or on drop if the client hangs up first.
pub struct TapStream<S> {
    inner: S,
    record: Option<Record>,
}

struct Record {
    tap: Arc<Tap>,
    seq: u64,
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Record {
    fn finish(self, complete: bool) {
        self.tap
            .response(self.seq, self.status, &self.headers, &self.body, complete);
    }
}

impl<S> TapStream<S> {
    pub fn new(inner: S, tap: Arc<Tap>, seq: u64, status: StatusCode, headers: HeaderMap) -> Self {
        Self {
            inner,
            record: Some(Record {
                tap,
                seq,
                status,
                headers,
                body: Vec::new(),
            }),
        }
    }
}

impl<S, E> Stream for TapStream<S>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
{
    type Item = Result<Bytes, E>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_next(cx);
        match &polled {
            Poll::Ready(Some(Ok(chunk))) => {
                if let Some(record) = this.record.as_mut() {
                    record.body.extend_from_slice(chunk);
                }
            }
            Poll::Ready(Some(Err(_))) => {
                if let Some(record) = this.record.take() {
                    record.finish(false);
                }
            }
            Poll::Ready(None) => {
                if let Some(record) = this.record.take() {
                    record.finish(true);
                }
            }
            Poll::Pending => {}
        }
        polled
    }
}

impl<S> Drop for TapStream<S> {
    fn drop(&mut self) {
        if let Some(record) = self.record.take() {
            record.finish(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_headers_are_recognized() {
        for name in [
            "authorization",
            "x-api-key",
            "cookie",
            "x-stainless-token",
            "x-client-secret",
        ] {
            assert!(is_credential(name), "{name}");
        }
        for name in ["anthropic-beta", "content-type", "x-app", "user-agent"] {
            assert!(!is_credential(name), "{name}");
        }
    }

    #[test]
    fn body_keys_follow_the_content() {
        let mut json_line = Map::new();
        insert_body(&mut json_line, br#"{"b":1,"a":2}"#);
        assert_eq!(
            serde_json::to_string(&json_line).expect("json"),
            r#"{"body":{"b":1,"a":2}}"#
        );

        let mut text_line = Map::new();
        insert_body(&mut text_line, b"event: ping\n\n");
        assert_eq!(text_line["body_text"], "event: ping\n\n");

        let mut binary_line = Map::new();
        insert_body(&mut binary_line, &[0xff, 0x00]);
        assert_eq!(binary_line["body_base64"], "/wA=");

        let mut empty_line = Map::new();
        insert_body(&mut empty_line, b"");
        assert!(empty_line.is_empty());
    }
}
