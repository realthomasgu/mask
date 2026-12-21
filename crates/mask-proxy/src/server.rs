//! The listener. Binds 127.0.0.1, checks `Host` and `Origin`, routes by path
//! prefix, and streams the upstream response back chunk by chunk.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::serve::ListenerExt;
use bytes::Bytes;
use futures_util::{Stream, StreamExt, TryStreamExt};
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, ORIGIN};
use http::{HeaderMap, Method, StatusCode, Uri};
use mask_core::RequestMap;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::anthropic::{self, Reply};
use crate::error::MaskError;
use crate::headers::{request_headers, response_headers};
use crate::route::{Dialect, ResolveError, Routes, Target};
use crate::tap::{Tap, TapStream};
use crate::walk::{MaskConfig, Shape, Shield, Stop, restore};

/// Largest request body the proxy reads. The Anthropic API caps a Messages
/// request at 32 MB, so 64 MB leaves room for other providers.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 64 * 1024 * 1024;

pub struct ProxyConfig {
    pub routes: Routes,
    /// Append each outbound request and each inbound response to this file.
    pub tap: Option<PathBuf>,
    pub max_request_bytes: usize,
    /// None forwards each body as it came
    pub mask: Option<MaskConfig>,
    /// longest silence toward the client while tool arguments pile up
    pub quiet: Duration,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            routes: Routes::defaults(),
            tap: None,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            mask: None,
            quiet: Duration::from_secs(5),
        }
    }
}

#[derive(Debug)]
pub enum ProxyError {
    Bind { port: u16, source: io::Error },
    Tap { path: PathBuf, source: io::Error },
    Client(String),
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bind { port, source } => write!(f, "cannot listen on 127.0.0.1:{port}: {source}"),
            Self::Tap { path, source } => {
                write!(f, "cannot open the tap file {}: {source}", path.display())
            }
            Self::Client(reason) => write!(f, "cannot build the upstream HTTP client: {reason}"),
        }
    }
}

impl std::error::Error for ProxyError {}

struct Shared {
    routes: Routes,
    client: reqwest::Client,
    tap: Option<Arc<Tap>>,
    max_request_bytes: usize,
    shield: Option<Arc<Shield>>,
    quiet: Duration,
}

/// A proxy with its socket bound and no connection accepted yet.
pub struct Proxy {
    listener: TcpListener,
    addr: SocketAddr,
    shared: Arc<Shared>,
}

impl Proxy {
    /// Binds `127.0.0.1:<port>`. Port 0 picks a free port. The address is not
    /// a parameter: Mask listens on loopback and nowhere else.
    pub async fn bind(config: ProxyConfig, port: u16) -> Result<Self, ProxyError> {
        let tap = match config.tap {
            Some(path) => {
                let tap = Tap::open(&path).map_err(|source| ProxyError::Tap { path, source })?;
                Some(Arc::new(tap))
            }
            None => None,
        };

        let client = reqwest::Client::builder()
            // A redirect would let an upstream send the request to another
            // host. The client receives the 3xx and decides for itself.
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(30))
            .tcp_nodelay(true)
            .build()
            .map_err(|e| ProxyError::Client(e.to_string()))?;

        let bind = |source| ProxyError::Bind { port, source };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .map_err(bind)?;
        let addr = listener.local_addr().map_err(bind)?;

        Ok(Self {
            listener,
            addr,
            shared: Arc::new(Shared {
                routes: config.routes,
                client,
                tap,
                max_request_bytes: config.max_request_bytes,
                shield: config.mask.map(|m| Arc::new(Shield::new(m))),
                quiet: config.quiet,
            }),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Serves until `shutdown` resolves, then lets open connections finish.
    pub async fn serve<F>(self, shutdown: F) -> io::Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let app = Router::new().fallback(handle).with_state(self.shared);
        // Nagle's algorithm holds small SSE chunks back. Turn it off.
        let listener = self.listener.tap_io(|stream| {
            let _ = stream.set_nodelay(true);
        });
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await
    }
}

async fn handle(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    match forward(&shared, request).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

type ByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>;

async fn forward(shared: &Shared, request: Request) -> Result<Response, MaskError> {
    check_host(request.headers(), request.uri())?;
    if request.headers().contains_key(ORIGIN) {
        return Err(MaskError::new(
            StatusCode::FORBIDDEN,
            "mask_forbidden_origin",
            "Mask rejects requests that carry an Origin header. A web page cannot use this proxy.",
        ));
    }

    let path_and_query = request
        .uri()
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .to_owned();
    let target = shared
        .routes
        .resolve(&path_and_query)
        .map_err(|error| match error {
            ResolveError::NoRoute => MaskError::new(
                StatusCode::NOT_FOUND,
                "mask_no_route",
                format!(
                    "No route covers {}. Use a prefix such as /anthropic or /openai.",
                    request.uri().path()
                ),
            ),
            ResolveError::BadPath => MaskError::new(
                StatusCode::BAD_REQUEST,
                "mask_bad_path",
                "The request path holds dot segments or characters that a URL parser rewrites.",
            ),
        })?;

    let (parts, body) = request.into_parts();
    let limit = shared.max_request_bytes;
    let declared = parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|length| length > limit) {
        return Err(too_large(limit));
    }
    let body = axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| too_large(limit))?;

    // nothing below this point sends the body as it came
    let mut masked: Option<(Shape, Arc<RequestMap>)> = None;
    let body = match &shared.shield {
        Some(shield) if !body.is_empty() => {
            match shape(&target, &parts.method, &parts.headers, &body) {
                Some(shape) => {
                    let (worker, raw) = (Arc::clone(shield), body.clone());
                    let out = tokio::task::spawn_blocking(move || worker.request(shape, &raw))
                        .await
                        .unwrap_or(Err(Stop::Detector))
                        .map_err(Stop::error)?;
                    masked = Some((shape, Arc::new(out.map)));
                    let writer = Arc::clone(shield);
                    tokio::task::spawn_blocking(move || writer.pins.flush());
                    out.body.map_or(body, Bytes::from)
                }
                None => {
                    shield.opaque().map_err(Stop::error)?;
                    body
                }
            }
        }
        _ => body,
    };

    let headers = request_headers(&parts.headers);
    let seq = shared.tap.as_ref().map(|tap| {
        tap.request(
            &parts.method,
            target.url.as_str(),
            &target.route,
            &headers,
            &body,
        )
    });

    let head = parts.method == http::Method::HEAD;
    let upstream = shared
        .client
        .request(parts.method, target.url)
        .headers(headers)
        .body(body)
        .send()
        .await
        .map_err(|error| {
            // `without_url` keeps query strings out of the message.
            MaskError::new(
                StatusCode::BAD_GATEWAY,
                "mask_upstream_unreachable",
                format!("Mask could not reach the upstream: {}", error.without_url()),
            )
        })?;

    let status = upstream.status();
    // The client decodes gzip and removes the header. A value still present
    // names an encoding Mask cannot read, and later phases must read the body.
    let encoding = upstream
        .headers()
        .get(CONTENT_ENCODING)
        .map(|v| v.as_bytes().to_ascii_lowercase());
    if encoding.is_some_and(|e| e != b"identity") {
        return Err(MaskError::new(
            StatusCode::BAD_GATEWAY,
            "mask_upstream_encoding",
            "The upstream sent a content encoding that Mask did not ask for.",
        ));
    }
    let kind = upstream
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let headers = response_headers(upstream.headers());

    let stream: ByteStream = Box::pin(upstream.bytes_stream());
    let stream: ByteStream = match (shared.tap.as_ref(), seq) {
        // The server never polls the body of a HEAD response, so the stream
        // would never report its end. Record the response here.
        (Some(tap), Some(seq)) if head => {
            tap.response(seq, status, &headers, &[], true);
            Box::pin(futures_util::stream::empty())
        }
        // the tap sits before the rehydrator, so it holds what the provider sent
        (Some(tap), Some(seq)) => Box::pin(TapStream::new(
            stream,
            Arc::clone(tap),
            seq,
            status,
            headers.clone(),
        )),
        _ => stream,
    };

    let shield = shared.shield.as_ref();
    let body = match (masked, shield) {
        _ if head => Body::empty(),
        (Some((Shape::Messages, map)), Some(shield))
            if status.is_success() && kind.starts_with("text/event-stream") =>
        {
            let reply = Reply::new(Arc::clone(shield), map);
            rehydrated(stream, reply, Arc::clone(shield), shared.quiet)
        }
        (Some((shape, map)), Some(shield)) if status.is_success() && kind.contains("json") => {
            let raw = collect(stream).await?;
            let out = match shape {
                Shape::Messages => anthropic::reply_json(shield, &map, &raw),
                Shape::Json => serde_json::from_slice(&raw).ok().and_then(|mut v| {
                    restore(&map, &mut v).then(|| serde_json::to_vec(&v).ok())?
                }),
            };
            let writer = Arc::clone(shield);
            tokio::task::spawn_blocking(move || writer.pins.flush());
            Body::from(out.unwrap_or(raw))
        }
        _ => Body::from_stream(stream.map_err(io::Error::other)),
    };

    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    Ok(response)
}

/// Picks the walk for a body. None means mask cannot read it.
fn shape(target: &Target, method: &Method, headers: &HeaderMap, body: &[u8]) -> Option<Shape> {
    let path = target.url.path();
    let messages = path.ends_with("/v1/messages") || path.ends_with("/v1/messages/count_tokens");
    if target.dialect == Dialect::Anthropic && method == Method::POST && messages {
        return Some(Shape::Messages);
    }
    let kind = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let first = body.iter().find(|b| !b.is_ascii_whitespace());
    let json = kind.contains("json") || (kind.is_empty() && matches!(first, Some(b'{' | b'[')));
    json.then_some(Shape::Json)
}

async fn collect(mut stream: ByteStream) -> Result<Vec<u8>, MaskError> {
    let mut raw = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            MaskError::new(
                StatusCode::BAD_GATEWAY,
                "mask_upstream_unreachable",
                format!("The upstream reply broke off: {}", error.without_url()),
            )
        })?;
        raw.extend_from_slice(&chunk);
    }
    Ok(raw)
}

const PING: &[u8] = b"event: ping\ndata: {\"type\": \"ping\"}\n\n";

/// Streams a reply through the rehydrator.
/// A client drops a stream that stays silent, so a ping goes out after
/// `quiet` with nothing to send.
fn rehydrated(
    mut upstream: ByteStream,
    mut reply: Reply,
    shield: Arc<Shield>,
    quiet: Duration,
) -> Body {
    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(16);
    tokio::spawn(async move {
        let mut spoke = Instant::now();
        loop {
            let next = if reply.waiting() {
                match tokio::time::timeout_at(spoke + quiet, upstream.next()).await {
                    Ok(next) => next,
                    Err(_) => {
                        spoke = Instant::now();
                        if tx.send(Ok(Bytes::from_static(PING))).await.is_err() {
                            break;
                        }
                        continue;
                    }
                }
            } else {
                upstream.next().await
            };
            let (out, done) = match next {
                Some(Ok(chunk)) => (Ok(reply.push(&chunk)), false),
                Some(Err(e)) => (Err(io::Error::other(e)), true),
                None => (Ok(reply.end()), true),
            };
            let silent = out.as_ref().is_ok_and(Vec::is_empty);
            if !silent {
                spoke = Instant::now();
                // the client hung up if this fails
                if tx.send(out.map(Bytes::from)).await.is_err() {
                    break;
                }
            }
            if done {
                break;
            }
        }
        let _ = tokio::task::spawn_blocking(move || shield.pins.flush()).await;
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    Body::from_stream(stream)
}

fn too_large(limit: usize) -> MaskError {
    MaskError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "mask_request_too_large",
        format!("Mask could not read the request body. The limit is {limit} bytes."),
    )
}

/// Rejects a request whose `Host` names anything but this machine. A page that
/// rebinds its DNS name to 127.0.0.1 still sends its own name in `Host`.
fn check_host(headers: &HeaderMap, uri: &Uri) -> Result<(), MaskError> {
    let forbidden = || {
        MaskError::new(
            StatusCode::FORBIDDEN,
            "mask_forbidden_host",
            "Mask accepts requests addressed to 127.0.0.1 or localhost.",
        )
    };
    let mut hosts = headers.get_all(HOST).iter();
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return Err(forbidden());
    };
    let host = host.to_str().map_err(|_| forbidden())?;
    if !is_local(host) {
        return Err(forbidden());
    }
    // An absolute-form request line carries a second copy of the authority.
    if uri.authority().is_some_and(|a| !is_local(a.as_str())) {
        return Err(forbidden());
    }
    Ok(())
}

/// True for `127.0.0.1` or `localhost`, with an optional numeric port.
fn is_local(authority: &str) -> bool {
    let name = match authority.rsplit_once(':') {
        Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => name,
        Some(_) => return false,
        None => authority,
    };
    name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_authorities() {
        for ok in [
            "127.0.0.1",
            "127.0.0.1:6275",
            "localhost",
            "LOCALHOST:80",
            "localhost:6275",
        ] {
            assert!(is_local(ok), "{ok}");
        }
        for bad in [
            "",
            "evil.example",
            "evil.example:6275",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "127.0.0.2",
            "[::1]:6275",
            "user@127.0.0.1",
            "127.0.0.1:",
            "127.0.0.1:x",
            "0.0.0.0",
        ] {
            assert!(!is_local(bad), "{bad}");
        }
    }
}
