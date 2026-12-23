//! Report types for `--json` output (doc 09 §9). Stable within `v = 1`;
//! schemas are generated into `schema/` and checked by a test.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Report format version.
pub const REPORT_VERSION: u32 = 1;

/// The bundle a command used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BundleInfo {
    /// `sha256:<hex>` over every bundle source.
    pub digest: String,
    /// Profile mode.
    pub mode: String,
    /// Packs in load order.
    pub packs: Vec<PackRef>,
}

/// A pack in a bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PackRef {
    /// `owner/name`.
    pub id: String,
    /// Semver.
    pub version: String,
    /// A directory, or `built-in`.
    pub origin: String,
}

/// Lint finding severity.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Counts against exit code 1.
    Error,
    /// Counts only with `--deny-warnings`.
    Warning,
}

/// One lint finding (doc 09 §5).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct LintFinding {
    /// Stable id, `L001`…
    pub id: String,
    /// Error or warning.
    pub severity: Severity,
    /// Source file, `<pack id>/<path>`, or the profile.
    pub source: String,
    /// Detector, guardrail, rule or case, when known.
    pub rule: Option<String>,
    /// What is wrong.
    pub message: String,
}

/// `clampd policy lint --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LintReport {
    /// Format version (1).
    pub v: u32,
    /// The bundle, when it compiled.
    pub bundle: Option<BundleInfo>,
    /// Findings, sorted.
    pub findings: Vec<LintFinding>,
    /// Number of errors.
    pub errors: u32,
    /// Number of warnings.
    pub warnings: u32,
}

/// One fixture case in one mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaseOutcome {
    /// Pack id.
    pub pack: String,
    /// Fixture file, relative to the pack.
    pub file: String,
    /// Case name.
    pub name: String,
    /// Profile mode.
    pub mode: String,
    /// Expected verdict.
    pub want: String,
    /// Actual verdict.
    pub got: String,
    /// Reason keys of the decision.
    pub reasons: Vec<String>,
    /// Detectors that fired.
    pub findings: Vec<String>,
    /// Whether the case passed.
    pub pass: bool,
    /// Why it failed, beyond the verdict (a detector that did not fire).
    pub problem: Option<String>,
}

/// `clampd policy test --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TestReport {
    /// Format version (1).
    pub v: u32,
    /// One bundle per mode tested.
    pub bundles: Vec<BundleInfo>,
    /// Inline detector and guardrail tests, all of which passed when the
    /// bundle compiled.
    pub inline_tests: u32,
    /// Fixture outcomes.
    pub cases: Vec<CaseOutcome>,
    /// Detectors of stable packs that no attack case fires (each a failure).
    pub silent_detectors: Vec<String>,
    /// Passed checks.
    pub passed: u32,
    /// Failed checks.
    pub failed: u32,
}

/// A simulated call that was not allowed, or whose verdict changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SimulatedCall {
    /// Unix milliseconds.
    pub at: i64,
    /// Session id from the log.
    pub session: String,
    /// Tool name.
    pub tool: String,
    /// One-line argument summary: truncated, secrets masked, or a hash with
    /// `--redact`.
    pub summary: String,
    /// Verdict under the bundle.
    pub verdict: String,
    /// Verdict under the `--against` bundle, if any.
    pub against: Option<String>,
    /// Reason keys.
    pub reasons: Vec<String>,
    /// Detector ids that fired under the bundle, sorted.
    pub findings: Vec<String>,
}

/// A count by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Count {
    /// Detector, guardrail, tool or verdict.
    pub name: String,
    /// How many.
    pub count: u64,
}

/// `clampd policy simulate --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SimulationReport {
    /// Format version (1).
    pub v: u32,
    /// The bundle.
    pub bundle: BundleInfo,
    /// The `--against` bundle.
    pub against: Option<BundleInfo>,
    /// Calls read.
    pub calls: u64,
    /// Sessions read.
    pub sessions: u64,
    /// Log lines skipped (unknown or unreadable), by reason.
    pub skipped: Vec<Count>,
    /// Calls by verdict.
    pub verdicts: Vec<Count>,
    /// Detectors that fired, most first.
    pub detectors: Vec<Count>,
    /// Guardrails that fired, most first.
    pub guardrails: Vec<Count>,
    /// Tools with no tool-map entry, decided as `unknown`.
    pub unmapped_tools: Vec<Count>,
    /// Calls after a call the bundle would have denied in the same session:
    /// they ran only because nothing blocked the earlier call.
    pub after_denied: u64,
    /// The first held or denied calls (`--show`).
    pub not_allowed: Vec<SimulatedCall>,
    /// Calls whose verdict differs under `--against`.
    pub changed: Vec<SimulatedCall>,
}
