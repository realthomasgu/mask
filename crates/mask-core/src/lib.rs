//! Detection, surrogates, mapping, and rehydration.
//!
//! This crate does no I/O and compiles without `ort`, so its tests run in seconds.

#![forbid(unsafe_code)]

mod draw;
mod map;
mod secrets;
mod span;
mod stream;
mod surrogate;

pub use draw::Key;
pub use map::RequestMap;
pub use secrets::Secrets;
pub use span::{Detector, Error, Kind, Level, Span, Tier, resolve};
pub use stream::Rehydrator;
