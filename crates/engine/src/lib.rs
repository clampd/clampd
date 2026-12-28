//! Clampd decision engine.
//!
//! Pure and deterministic: the same input always gives the same decision. The
//! engine never reads the clock, the environment or randomness, and does no IO;
//! callers pass `now`, state and bundles in (design doc 01). It never panics:
//! an internal error becomes a deny with `ReasonCode::EngineError`.

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]

pub use clampd_contracts as contracts;

pub mod bundle;
pub mod containment;
pub mod decide;
pub mod detect;
pub mod extract;
pub mod normalize;
pub mod pack;
pub mod policy;
pub mod session;
