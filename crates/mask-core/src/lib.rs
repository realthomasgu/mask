//! Detection, surrogates, mapping, and rehydration.
//!
//! This crate does no I/O and compiles without `ort`, so its tests run in seconds.

#![forbid(unsafe_code)]

mod dict;
mod draw;
mod engine;
mod map;
mod pii;
mod pin;
mod secrets;
mod span;
mod stream;
mod surrogate;
mod verify;

pub use dict::{Dict, Term};
pub use draw::Key;
pub use engine::{Hit, Masked, Masker};
pub use map::RequestMap;
pub use pii::Pii;
pub use pin::{decode, encode, replay};
pub use secrets::Secrets;
pub use span::{Detector, Error, Kind, Level, Span, Tier, resolve};
pub use stream::{Rehydrator, Swap, Tail};
pub use verify::Verifier;
