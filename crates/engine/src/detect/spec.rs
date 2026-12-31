//! The detector authoring format (03b §4.1), as deserialized from TOML.
//! Unknown keys are errors: a typo must not silently disable a condition.

use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct File {
    #[serde(default)]
    pub detector: Vec<DetectorSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DetectorSpec {
    pub id: String,
    pub version: u32,
    pub title: String,
    #[serde(default)]
    pub phase: PhaseSpec,
    #[serde(default)]
    pub applies_to: AppliesTo,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub views: Vec<String>,
    pub labels: Vec<String>,
    pub severity: String,
    pub confidence: String,
    #[serde(default = "yes")]
    pub exemptable: bool,
    #[serde(default)]
    pub unicode: bool,
    #[serde(default)]
    pub accept_always_run: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    /// A `redact` detector that masks only when the profile turns this
    /// group on (`[masking] pii = true`, doc 23 §5.5). It detects always.
    pub mask_opt_in: Option<String>,
    #[serde(default, rename = "match")]
    pub matches: Vec<toml::Table>,
    pub corrective: Option<CorrectiveSpec>,
    #[serde(default)]
    pub test: Vec<TestSpec>,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize, Default, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub(super) enum PhaseSpec {
    #[default]
    Request,
    Response,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct AppliesTo {
    #[serde(default)]
    pub actions: Vec<String>,
    /// On a `shell` action, only calls that run one of these programs
    /// (`curl`, `gh`): what a response detector reads from the shell
    /// (doc 23 §16). Other actions are not narrowed.
    #[serde(default)]
    pub programs: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CorrectiveSpec {
    pub message_key: String,
    #[serde(default)]
    pub hint: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TestSpec {
    pub expect: String,
    #[serde(default)]
    pub facts: toml::Table,
    pub action: Option<String>,
}

/// One `[[detector.match]]` block, or its `unless` table.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Conditions {
    pub regex: Option<String>,
    pub regex_set: Option<Vec<String>>,
    pub literal_any: Option<Vec<String>>,
    pub equals_any: Option<Vec<String>>,
    pub case_sensitive: Option<bool>,
    pub glob: Option<Vec<String>>,
    pub host_in_cidr: Option<Vec<String>>,
    pub domain_suffix_in: Option<Vec<String>>,
    /// A `[[host_list]]` id from the bundle's lists (doc 09 §8).
    pub host_in_list: Option<String>,
    /// A `[[name_list]]` id: the `pkg.install` form, or its name without
    /// the version, is listed (doc 23 §15).
    pub name_in_list: Option<String>,
    /// A `[[name_list]]` id: the name is one edit from a listed name and
    /// not listed itself (doc 23 §15).
    pub near_list: Option<String>,
    pub num_gt: Option<i64>,
    pub num_lt: Option<i64>,
    pub entropy_gt: Option<f64>,
    pub validator: Option<String>,
    /// Characters that may not come right before a regex match (`"."`:
    /// not the digits of a decimal fraction, doc 23 §18).
    pub not_after: Option<String>,
    /// A regex that must match within `near_window` bytes (default 80) of
    /// each regex match: a label word such as `ssn` (doc 23 §18).
    pub near: Option<String>,
    pub near_window: Option<usize>,
    /// A `[[name_list]]` id: each regex match, in its validator's list form
    /// (`card:4242…`), is not listed (doc 23 §18).
    pub not_in_list: Option<String>,
    pub is: Option<bool>,
}
