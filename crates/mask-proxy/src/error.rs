//! Errors that Mask itself returns to the client.

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::header::CONTENT_TYPE;
use http::{HeaderValue, StatusCode};

/// An error raised by the proxy, as opposed to one the upstream sent.
///
/// The body follows the Anthropic error shape so client tools print the
/// message. Each `kind` starts with `mask_`, which tells you the proxy wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskError {
    pub status: StatusCode,
    pub kind: &'static str,
    pub message: String,
}

impl MaskError {
    pub fn new(status: StatusCode, kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            kind,
            message: message.into(),
        }
    }

    pub fn body(&self) -> Vec<u8> {
        let value = serde_json::json!({
            "type": "error",
            "error": { "type": self.kind, "message": self.message },
        });
        // A `Value` built from string literals and a `String` serializes without error.
        serde_json::to_vec(&value).unwrap_or_default()
    }
}

impl IntoResponse for MaskError {
    fn into_response(self) -> Response {
        let mut response = Response::new(Body::from(self.body()));
        *response.status_mut() = self.status;
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        response
    }
}
