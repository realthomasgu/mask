// spy upstream and proxy startup, shared by the test files
#![allow(dead_code)]

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::Request;
use axum::response::Response;
use bytes::Bytes;
use http::{HeaderMap, Method};
use mask_proxy::{Proxy, ProxyConfig};
use tokio::sync::oneshot;

/// One request as the spy upstream received it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub method: Method,
    pub path_and_query: String,
    pub headers: HeaderMap,
    pub body: Bytes,
}

pub type Log = Arc<Mutex<Vec<Seen>>>;

/// Starts an upstream that records each request and answers with `respond`.
pub async fn spy<F, Fut>(respond: F) -> (SocketAddr, Log)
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

pub struct Running {
    pub base: String,
    _stop: oneshot::Sender<()>,
}

pub async fn start(config: ProxyConfig) -> Running {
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

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client")
}
