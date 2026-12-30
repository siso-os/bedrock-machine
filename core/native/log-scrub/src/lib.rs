//! Bounded-memory streaming log secret scrubber.
//!
//! Redacts embedded URL credentials and secret query parameters, `Authorization`
//! headers (`Bearer` / `Basic` and related schemes), and structured secret
//! key/value fields while bounding per-line memory to [`scrub::MAX_LINE`].
//!
//! [`supervise`] runs a service behind the scrubber and restarts it a bounded number of times.

#![forbid(unsafe_code)]

pub mod scrub;
pub mod supervise;

pub use scrub::{scrub_stream, Scrubber, MAX_LINE, OVERSIZED_MARKER, REDACTED};
