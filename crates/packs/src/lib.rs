//! Clampd's built-in rule packs (doc 08 §2), embedded at build time from
//! `packs/<name>/`. Each pack is a list of `(path, text)` pairs relative to
//! the pack directory, ready for `BundleSources::add_pack`.

include!(concat!(env!("OUT_DIR"), "/packs.rs"));

/// The files of an embedded pack.
#[must_use]
pub fn files(name: &str) -> Option<&'static [(&'static str, &'static str)]> {
    PACKS.iter().find(|(n, _)| *n == name).map(|(_, f)| *f)
}

/// The baseline pack for coding agents and CI jobs.
#[must_use]
pub fn baseline() -> &'static [(&'static str, &'static str)] {
    files("baseline").unwrap_or(&[])
}
