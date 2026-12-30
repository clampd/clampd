//! `pack.toml`: a pack's identity and compatibility (03b §4.6, doc 08 §2).

use serde::Deserialize;

/// Release status of a pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackStatus {
    /// May change without notice; missing tests are warnings.
    Experimental,
    /// Every detector and guardrail must carry tests.
    Stable,
    /// Still loads; a warning says what replaces it.
    Deprecated,
}

/// A parsed `pack.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// `owner/name`, e.g. `clampd/baseline`.
    pub id: String,
    /// Semantic version of the pack.
    pub version: String,
    /// Oldest engine version that can load it.
    pub min_engine: String,
    /// Release status.
    pub status: PackStatus,
    /// One line for listings.
    pub description: String,
    /// A built-in pack loaded without being named (doc 23 D1). Other
    /// built-in packs load when a profile's `[profile] packs` names them.
    /// Packs read from a folder load anyway, so for them it means nothing.
    #[serde(default)]
    pub default: bool,
    /// Labels this pack raises to a tier (doc 11 §10): add-only, with the
    /// same checks as a profile's `[tiers]`, so even an untrusted pack can
    /// only make decisions stricter.
    #[serde(default)]
    pub tiers: crate::bundle::Tiers,
}

/// The engine version packs are checked against.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

fn semver(s: &str) -> Option<(u64, u64, u64)> {
    let mut it = s.split('.').map(str::parse::<u64>);
    let v = (it.next()?.ok()?, it.next()?.ok()?, it.next()?.ok()?);
    it.next().is_none().then_some(v)
}

/// Parse and check a manifest against `engine` (normally [`ENGINE_VERSION`]).
pub(crate) fn parse(text: &str, engine: &str) -> Result<Manifest, String> {
    let m: Manifest = toml::from_str(text).map_err(|e| format!("pack.toml: {e}"))?;
    let (owner, name) =
        m.id.split_once('/')
            .ok_or("pack.toml: id must be owner/name")?;
    let ok = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if !ok(owner) || !ok(name) {
        return Err(format!(
            "pack.toml: id {:?} must be lowercase owner/name",
            m.id
        ));
    }
    semver(&m.version).ok_or_else(|| {
        format!(
            "pack.toml: version {:?} is not MAJOR.MINOR.PATCH",
            m.version
        )
    })?;
    let need = semver(&m.min_engine).ok_or_else(|| {
        format!(
            "pack.toml: min_engine {:?} is not MAJOR.MINOR.PATCH",
            m.min_engine
        )
    })?;
    let have = semver(engine).ok_or("engine version is not MAJOR.MINOR.PATCH")?;
    if need > have {
        return Err(format!(
            "pack {} needs engine {} or newer (this is {engine})",
            m.id, m.min_engine
        ));
    }
    if m.description.trim().is_empty() {
        return Err("pack.toml: description is empty".into());
    }
    Ok(m)
}
