//! `clampd policy test` (doc 09 §6).

use std::collections::{BTreeMap, BTreeSet};

use clampd_engine::decide::Engine;
use clampd_engine::pack::CompileError;

use crate::fixtures::{self, FixtureFile};
use crate::load::{MODES, Policy};
use crate::report::{REPORT_VERSION, TestReport};

/// Options of a test run.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Only these modes (empty: every mode a fixture names).
    pub modes: Vec<String>,
    /// Only cases whose name contains this.
    pub filter: Option<String>,
}

/// Detector ids defined by each pack's `detectors/*.toml`.
fn pack_detectors(policy: &Policy) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for p in &policy.packs {
        let ids = out.entry(p.id.clone()).or_default();
        for (_, text) in p.files_under("detectors/") {
            let Ok(t) = text.parse::<toml::Table>() else {
                continue;
            };
            for d in t
                .get("detector")
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(id) = d.get("id").and_then(toml::Value::as_str) {
                    ids.insert(id.to_owned());
                }
            }
        }
    }
    out
}

/// Whether a pack's manifest says `status = "stable"`.
fn stable(p: &crate::load::Pack) -> bool {
    p.files
        .iter()
        .find(|(f, _)| f == "pack.toml")
        .and_then(|(_, t)| t.parse::<toml::Table>().ok())
        .and_then(|t| {
            t.get("status")
                .and_then(toml::Value::as_str)
                .map(|s| s == "stable")
        })
        .unwrap_or(false)
}

/// Inline `[[detector.test]]` and `[[guardrail.test]]` entries.
fn inline_tests(policy: &Policy) -> u32 {
    let mut n = 0;
    for p in &policy.packs {
        for (path, text) in &p.files {
            if !(path.starts_with("detectors/") || path.starts_with("guardrails/")) {
                continue;
            }
            let Ok(t) = text.parse::<toml::Table>() else {
                continue;
            };
            for kind in ["detector", "guardrail"] {
                for item in t
                    .get(kind)
                    .and_then(toml::Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    n += item
                        .get("test")
                        .and_then(toml::Value::as_array)
                        .map_or(0, Vec::len);
                }
            }
        }
    }
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Run every pack's fixtures. A bundle that does not compile in a needed
/// mode is an error (exit code 2); failing cases are in the report.
pub fn run(policy: &Policy, opts: &Options) -> Result<TestReport, Vec<CompileError>> {
    let mut files: Vec<FixtureFile> = Vec::new();
    let mut problems = Vec::new();
    for p in &policy.packs {
        let (f, pr) = fixtures::parse(p);
        files.extend(f);
        problems.extend(pr.into_iter().map(|(path, case, message)| CompileError {
            source: format!("{}/{path}", p.id),
            rule: case,
            message,
        }));
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let mut needed: BTreeSet<String> = BTreeSet::new();
    for f in &files {
        for c in &f.cases {
            needed.extend(
                fixtures::expectations(f.kind, c)
                    .into_iter()
                    .map(|(m, _)| m),
            );
        }
    }
    if !opts.modes.is_empty() {
        needed.retain(|m| opts.modes.contains(m));
    }
    // Compile even with no fixtures, so inline tests run in the profile's mode.
    if needed.is_empty() {
        needed.insert(opts.modes.first().cloned().unwrap_or_else(|| policy.mode()));
    }
    let mut engines: BTreeMap<String, Engine> = BTreeMap::new();
    let mut bundles = Vec::new();
    for m in MODES.iter().filter(|m| needed.contains(**m)) {
        let b = policy.compile(Some(m))?;
        bundles.push(crate::bundle_info(policy, &b, m));
        engines.insert((*m).to_owned(), Engine::new(b));
    }
    let (cases, fired) = fixtures::run_files(&files, |m| engines.get(m), opts.filter.as_deref());
    // Every detector of a stable pack fires on one of its attack cases
    // (doc 08 §8); only meaningful for a full run.
    let mut silent = Vec::new();
    if opts.filter.is_none() && opts.modes.is_empty() {
        let defined = pack_detectors(policy);
        for p in policy.packs.iter().filter(|p| stable(p)) {
            for id in defined.get(&p.id).into_iter().flatten() {
                if !fired.contains(id) {
                    silent.push(id.clone());
                }
            }
        }
    }
    let failed = cases.iter().filter(|c| !c.pass).count() + silent.len();
    let passed = cases.len() + silent.len() - failed;
    Ok(TestReport {
        v: REPORT_VERSION,
        bundles,
        inline_tests: inline_tests(policy),
        cases,
        silent_detectors: silent,
        passed: u32::try_from(passed).unwrap_or(u32::MAX),
        failed: u32::try_from(failed).unwrap_or(u32::MAX),
    })
}
