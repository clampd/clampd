//! Clampd wire contracts.
//!
//! The Rust types in this crate are the single source for everything Clampd
//! stores, signs or sends (design doc 03). JSON Schema, TypeScript and Python
//! types are generated from them.
//!
//! Conventions (doc 03 §1): ids are prefixed UUIDv7, times are Unix
//! milliseconds, hashes are `sha256:<hex>`, signatures are base64url Ed25519.
//! Every enum has an `Unspecified` variant: an unknown value from the wire
//! decodes to it, and it always means the most restrictive option. Top-level
//! objects carry a `v` that readers reject if it is newer than they support.
//! Unknown fields are ignored (fields are only ever added), except in the
//! capability token header, which is strict.
//!
//! Fields holding personal data are marked `x-clampd-pii` in the JSON Schema.
//! Schemas are generated into `schema/` and checked in CI.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub mod approval;
pub mod binding;
pub mod canonical;
pub mod containment;
pub mod decision;
pub mod input;
pub mod primitives;
pub mod request;
pub mod session;
pub mod token;

pub use binding::{BindingError, BindingVersion, CallBinding};
