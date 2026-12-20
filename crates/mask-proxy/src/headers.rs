//! Header rules from PLAN.md section 7.
//!
//! Request: forward each header except `host`, `content-length`,
//! `accept-encoding`, and hop-by-hop headers. Response: forward each header
//! except `content-length`, `content-encoding`, and hop-by-hop headers.

use http::header::{ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, HOST};
use http::{HeaderMap, HeaderName};

/// Hop-by-hop headers from RFC 9110 section 7.6.1, plus the legacy `proxy-connection`.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Headers to send upstream. The HTTP client sets `host`, `content-length`,
/// and `accept-encoding` itself.
pub fn request_headers(src: &HeaderMap) -> HeaderMap {
    filter(src, &[HOST, CONTENT_LENGTH, ACCEPT_ENCODING])
}

/// Headers to send back to the client. The proxy re-frames the body, so the
/// upstream length and encoding no longer describe it.
pub fn response_headers(src: &HeaderMap) -> HeaderMap {
    filter(src, &[CONTENT_LENGTH, CONTENT_ENCODING])
}

fn filter(src: &HeaderMap, dropped: &[HeaderName]) -> HeaderMap {
    let named = connection_named(src);
    let mut out = HeaderMap::with_capacity(src.len());
    for (name, value) in src {
        let skip = dropped.contains(name)
            || HOP_BY_HOP.contains(&name.as_str())
            || named.iter().any(|n| n == name.as_str());
        if !skip {
            out.append(name.clone(), value.clone());
        }
    }
    out
}

/// Header names listed in `Connection`. A sender marks those as hop-by-hop too.
fn connection_named(src: &HeaderMap) -> Vec<String> {
    src.get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut out = HeaderMap::new();
        for (name, value) in pairs {
            out.append(
                HeaderName::from_bytes(name.as_bytes()).expect("header name"),
                HeaderValue::from_str(value).expect("header value"),
            );
        }
        out
    }

    fn names(headers: &HeaderMap) -> Vec<&str> {
        headers.keys().map(HeaderName::as_str).collect()
    }

    #[test]
    fn request_drops_host_length_encoding_and_hop_by_hop() {
        let out = request_headers(&map(&[
            ("host", "127.0.0.1:6275"),
            ("content-length", "12"),
            ("accept-encoding", "gzip, br"),
            ("connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("proxy-authorization", "Basic synthetic"),
            ("te", "trailers"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "websocket"),
            ("authorization", "Bearer synthetic"),
            ("anthropic-beta", "a,b"),
            ("x-claude-code-session-id", "synthetic"),
            ("x-unknown", "kept"),
        ]));
        assert_eq!(
            names(&out),
            [
                "authorization",
                "anthropic-beta",
                "x-claude-code-session-id",
                "x-unknown"
            ]
        );
    }

    #[test]
    fn request_drops_headers_named_by_connection() {
        let out = request_headers(&map(&[
            ("connection", "close, X-Hop"),
            ("x-hop", "1"),
            ("x-end-to-end", "2"),
        ]));
        assert_eq!(names(&out), ["x-end-to-end"]);
    }

    #[test]
    fn request_keeps_repeated_headers_in_order() {
        let out = request_headers(&map(&[("anthropic-beta", "a"), ("anthropic-beta", "b")]));
        let values: Vec<_> = out.get_all("anthropic-beta").iter().collect();
        assert_eq!(values, ["a", "b"]);
    }

    #[test]
    fn response_drops_length_and_encoding_and_keeps_retry_headers() {
        let out = response_headers(&map(&[
            ("content-length", "40"),
            ("content-encoding", "gzip"),
            ("transfer-encoding", "chunked"),
            ("retry-after", "3"),
            ("x-should-retry", "true"),
            ("anthropic-ratelimit-unified-status", "allowed"),
            ("request-id", "req_synthetic"),
        ]));
        assert_eq!(
            names(&out),
            [
                "retry-after",
                "x-should-retry",
                "anthropic-ratelimit-unified-status",
                "request-id"
            ]
        );
    }
}
