//! Listener, routing, dialect adapters, SSE, pin cache, and egress verifier.
//!
//! So far this is the transparent proxy, with the listener, the prefix router,
//! the header rules, streaming pass-through, and the tap. No masking yet.

mod error;
mod headers;
mod route;
mod server;
mod tap;

pub use error::MaskError;
pub use route::{Dialect, ResolveError, Route, RouteError, Routes, Target};
pub use server::{DEFAULT_MAX_REQUEST_BYTES, Proxy, ProxyConfig, ProxyError};
