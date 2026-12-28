//! Bounded-memory streaming log secret scrubber.
//!
//! Redacts embedded URL credentials and secret query parameters, `Authorization`
//! headers (`Bearer` / `Basic` and related schemes), and structured secret
//! key/value fields while bounding per-line memory to [`scrub::MAX_LINE`].

pub mod scrub;

pub use scrub::{scrub_stream, Scrubber, MAX_LINE, OVERSIZED_MARKER, REDACTED};
