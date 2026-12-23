//! Port traits for the Clampd runtime (design doc 01b §3).
//!
//! This crate holds traits only. Implementations live in `ports-*` crates and
//! are wired together by the `clampd` binary for each deployment profile.

#![forbid(unsafe_code)]

pub use clampd_contracts as contracts;
