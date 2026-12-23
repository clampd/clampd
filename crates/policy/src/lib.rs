//! Clampd policy tooling (doc 09): load a profile and packs from disk, lint
//! them, run their fixtures, and replay call logs through the engine. This
//! crate does IO; the engine it drives does not.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod fixtures;
pub mod lint;
pub mod load;
pub mod logs;
pub mod report;
pub mod simulate;
pub mod testing;

use clampd_engine::bundle::Bundle;

use crate::load::Policy;
use crate::report::{BundleInfo, PackRef};

/// What a compiled bundle was built from, for reports.
#[must_use]
pub fn bundle_info(policy: &Policy, bundle: &Bundle, mode: &str) -> BundleInfo {
    BundleInfo {
        digest: bundle.digest().to_string(),
        mode: mode.to_owned(),
        packs: bundle
            .packs()
            .iter()
            .map(|m| PackRef {
                id: m.id.clone(),
                version: m.version.clone(),
                origin: policy
                    .packs
                    .iter()
                    .find(|p| p.id == m.id)
                    .map_or_else(String::new, |p| p.origin.clone()),
            })
            .collect(),
    }
}

/// An engine for a compiled bundle.
#[must_use]
pub fn engine(bundle: Bundle) -> clampd_engine::decide::Engine {
    clampd_engine::decide::Engine::new(bundle)
}
