//! Detectors: typed matchers over facts that emit labels (design doc 01 §6,
//! format 03b §4.1). Detectors never decide; Cedar guardrails do.
//!
//! [`DetectorSet::detect`] uses a literal prefilter derived by the compiler;
//! [`DetectorSet::detect_reference`] evaluates every applicable detector.
//! Both share one code path apart from the prefilter gate, and must return
//! identical results (the differential tests enforce it).

mod matcher;
pub mod redact;
mod spec;
pub(crate) mod validators;

use crate::contracts::decision::{DecodeStep, Severity, SkipReason};
use crate::contracts::primitives::{ActionClass, Label, RuleId};
use crate::extract::{Fact, FactEntry, FactValue, Facts};
use crate::normalize::{Heuristic, Limits, Normalized, View, normalize};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use matcher::{AllOf, Val};
use spec::{Conditions, DetectorSpec, TestSpec};
use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

/// Request or response side of a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Phase {
    /// Arguments going to the tool.
    Request,
    /// Results coming back.
    Response,
}

/// How sure a match is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

pub use crate::pack::{CompileError, CompileWarning, Source, Strictness};

/// The agent-facing correction for a finding (03b §4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Corrective {
    /// Stable key for localized messages.
    pub message_key: String,
    /// Hint shown to the agent.
    pub hint: String,
}

/// A compiled set and its warnings.
#[derive(Debug)]
pub struct Compiled {
    /// The detectors.
    pub set: DetectorSet,
    /// Warnings.
    pub warnings: Vec<CompileWarning>,
}

/// What a call is, for scoping detectors.
#[derive(Debug, Clone, Copy)]
pub struct DetectInput<'a> {
    /// The call's action class.
    pub action: &'a ActionClass,
    /// Request or response.
    pub phase: Phase,
    /// Normalizer limits per value.
    pub limits: Limits,
    /// The programs a shell call runs (`shell.program`), for detectors
    /// with `applies_to.programs`.
    pub programs: &'a [String],
}

/// Most locations recorded in one finding; further ones set `hits_truncated`.
pub const MAX_HITS: usize = 16;

/// Where a detector matched: one fact of one argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The fact that matched.
    pub fact: Fact,
    /// JSON pointer of the argument.
    pub source: String,
    /// The view of the first matching variant.
    pub view: View,
    /// Decoders that produced the variant.
    pub via: Vec<DecodeStep>,
    /// Heuristic that produced the variant (deobfuscated view).
    pub heuristic: Option<Heuristic>,
}

/// A detector match: one per detector per call, listing where it matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Detector id.
    pub detector: RuleId,
    /// Detector version.
    pub version: u32,
    /// Labels emitted.
    pub labels: Vec<Label>,
    /// Severity.
    pub severity: Severity,
    /// Confidence.
    pub confidence: Confidence,
    /// Whether an exception may suppress it.
    pub exemptable: bool,
    /// Whether its refusal stands in observe mode too.
    pub refused_in_observe: bool,
    /// Matching locations, in fact order (at most [`MAX_HITS`]).
    pub hits: Vec<Hit>,
    /// More locations matched than were recorded.
    pub hits_truncated: bool,
}

/// Result of running detectors over one call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Detection {
    /// Findings, in detector order (pack order), one per detector.
    pub findings: Vec<Finding>,
    /// Normalizer work cut short (coverage incomplete).
    pub skipped: Vec<SkipReason>,
}

enum Fields {
    /// Every string fact (`fields = ["*"]`).
    AllText,
    List(Vec<Fact>),
}

enum ActionGlob {
    Any,
    /// `prefix.*`: the prefix itself or anything below it.
    Under(String),
    Exact(String),
}

impl ActionGlob {
    fn parse(s: &str) -> Result<Self, String> {
        if s == "*" {
            return Ok(Self::Any);
        }
        let (base, under) = match s.strip_suffix(".*") {
            Some(b) => (b, true),
            None => (s, false),
        };
        ActionClass::from_str(base).map_err(|_| format!("bad action glob {s:?}"))?;
        Ok(if under {
            Self::Under(base.to_owned())
        } else {
            Self::Exact(base.to_owned())
        })
    }

    fn matches(&self, action: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(a) => action == a,
            Self::Under(p) => {
                action == p
                    || action
                        .strip_prefix(p.as_str())
                        .is_some_and(|r| r.starts_with('.'))
            }
        }
    }
}

struct Block {
    all: AllOf,
    unless: Option<AllOf>,
}

struct Detector {
    id: RuleId,
    tags: Vec<String>,
    corrective: Option<Corrective>,
    version: u32,
    labels: Vec<Label>,
    severity: Severity,
    confidence: Confidence,
    exemptable: bool,
    refused_in_observe: bool,
    /// Runs on the request, on the response. On both, its response side
    /// only records (doc 23 §19, OI-176).
    phases: (bool, bool),
    actions: Vec<ActionGlob>,
    /// `applies_to.programs`, lowercased.
    programs: Vec<String>,
    fields: Fields,
    views: [bool; 3],
    blocks: Vec<Block>,
}

impl Detector {
    fn runs_in(&self, phase: Phase) -> bool {
        match phase {
            Phase::Request => self.phases.0,
            Phase::Response => self.phases.1,
        }
    }

    fn applies(&self, input: &DetectInput<'_>) -> bool {
        let action = input.action.as_str();
        self.runs_in(input.phase)
            && (self.actions.is_empty() || self.actions.iter().any(|g| g.matches(action)))
            && (self.programs.is_empty()
                || !(action == "shell" || action.starts_with("shell."))
                || input
                    .programs
                    .iter()
                    .any(|p| self.programs.iter().any(|q| q.eq_ignore_ascii_case(p))))
    }

    fn targets(&self, fact: Fact, value: &FactValue) -> bool {
        match &self.fields {
            Fields::AllText => matches!(value, FactValue::Str(_)),
            Fields::List(list) => list.contains(&fact),
        }
    }

    fn wants(&self, view: View) -> bool {
        self.views.get(view_index(view)).copied().unwrap_or(false)
    }

    fn matches(&self, v: Val<'_>) -> bool {
        self.blocks
            .iter()
            .any(|b| b.all.eval(v) && !b.unless.as_ref().is_some_and(|u| u.eval(v)))
    }
}

fn view_index(v: View) -> usize {
    match v {
        View::Raw => 0,
        View::Decoded => 1,
        View::Deobfuscated => 2,
    }
}

/// Literal prefilter: one Aho-Corasick pass per variant finds candidate
/// detectors (or, for the redactor's first check, candidate regexes).
pub(super) struct Prefilter {
    ac: Option<AhoCorasick>,
    /// Detectors owning each literal.
    owners: Vec<Vec<usize>>,
    /// Detectors that must always run.
    always: Vec<bool>,
}

impl Prefilter {
    pub(super) fn candidates(&self, text: &str) -> Vec<bool> {
        let mut out = self.always.clone();
        if let Some(ac) = &self.ac {
            for m in ac.find_overlapping_iter(text.as_bytes()) {
                for &d in self
                    .owners
                    .get(m.pattern().as_usize())
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                {
                    if let Some(slot) = out.get_mut(d) {
                        *slot = true;
                    }
                }
            }
        }
        out
    }
}

/// Compiled detectors with their prefilters, one per phase, each built on
/// first use: a tool call never extracts the literals of response
/// detectors, nor tool output those of request detectors.
pub struct DetectorSet {
    detectors: Vec<Detector>,
    request: OnceLock<Prefilter>,
    response: OnceLock<Prefilter>,
}

/// What a detector reads and produces, for `clampd policy lint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectorInfo {
    /// Detector id.
    pub id: String,
    /// Metadata tags (`record-only` marks a detector whose findings are
    /// meant for the record, not for decisions).
    pub tags: Vec<String>,
    /// Labels it adds when it matches.
    pub labels: Vec<String>,
    /// Facts it reads; `None` means every string fact (`fields = ["*"]`).
    pub fields: Option<Vec<Fact>>,
    /// `applies_to.actions` as written; empty means every action.
    pub scopes: Vec<String>,
}

impl DetectorSet {
    /// Every detector, in compile order.
    #[must_use]
    pub fn describe(&self) -> Vec<DetectorInfo> {
        self.detectors
            .iter()
            .map(|d| DetectorInfo {
                id: d.id.as_str().to_owned(),
                tags: d.tags.clone(),
                labels: d.labels.iter().map(|l| l.as_str().to_owned()).collect(),
                fields: match &d.fields {
                    Fields::AllText => None,
                    Fields::List(list) => Some(list.clone()),
                },
                scopes: d
                    .actions
                    .iter()
                    .filter_map(|g| match g {
                        ActionGlob::Any => None,
                        ActionGlob::Under(p) => Some(format!("{p}.*")),
                        ActionGlob::Exact(p) => Some(p.clone()),
                    })
                    .collect(),
            })
            .collect()
    }

    /// Each detector's `applies_to.actions`: `(id, [(class, covers children)])`.
    /// `*` is reported as no entry. Used by the bundle to check the classes
    /// against its taxonomy.
    #[must_use]
    pub fn action_scopes(&self) -> Vec<(RuleId, Vec<(String, bool)>)> {
        self.detectors
            .iter()
            .map(|d| {
                let globs = d
                    .actions
                    .iter()
                    .filter_map(|g| match g {
                        ActionGlob::Any => None,
                        ActionGlob::Under(p) => Some((p.clone(), true)),
                        ActionGlob::Exact(p) => Some((p.clone(), false)),
                    })
                    .collect();
                (d.id.clone(), globs)
            })
            .collect()
    }
}

/// A named host list (`[[host_list]]`, doc 09 §8), merged across packs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostList {
    /// `true`: a host matches when it is a listed name or below one
    /// (`domain_suffix`); `false`: exact names only.
    pub suffix: bool,
    /// Lowercase host names without a trailing dot, sorted, unique.
    pub hosts: Vec<String>,
}

/// Host lists by id.
pub type HostLists = BTreeMap<String, HostList>;

/// A named package list (`[[name_list]]`, doc 23 §15), merged across packs:
/// entries `<ecosystem>:<name>` or `<ecosystem>:<name>@<version>`, names
/// normalised as the registry compares them, one per line of its texts.
/// The texts are kept as given; the sorted index is built the first time a
/// matcher reads the list, so a call that installs nothing pays nothing.
#[derive(Debug, Default)]
pub struct NameList {
    parts: Vec<Arc<str>>,
    sorted: OnceLock<Vec<(u32, u32, u32)>>,
}

impl PartialEq for NameList {
    fn eq(&self, other: &Self) -> bool {
        self.parts == other.parts
    }
}

impl Eq for NameList {}

impl NameList {
    /// A list of these texts, one entry per line; blank lines and `#`
    /// comments are skipped.
    #[must_use]
    pub fn new(parts: Vec<Arc<str>>) -> Self {
        Self {
            parts,
            sorted: OnceLock::new(),
        }
    }

    /// Every entry, in text order, with repeats.
    pub fn lines(&self) -> impl Iterator<Item = &str> {
        self.parts
            .iter()
            .flat_map(|p| entry_lines(p).map(|(_, l)| l))
    }

    fn at(&self, (part, start, end): (u32, u32, u32)) -> &str {
        self.parts
            .get(part as usize)
            .and_then(|p| p.get(start as usize..end as usize))
            .unwrap_or_default()
    }

    /// Entries sorted and unique, by position in the texts.
    fn sorted(&self) -> &[(u32, u32, u32)] {
        self.sorted.get_or_init(|| {
            let mut v: Vec<(u32, u32, u32)> = Vec::new();
            for (i, p) in self.parts.iter().enumerate() {
                for (start, l) in entry_lines(p) {
                    // Texts are capped well below 4 GiB (pack file limits).
                    let (Ok(i), Ok(s), Ok(e)) = (
                        u32::try_from(i),
                        u32::try_from(start),
                        u32::try_from(start + l.len()),
                    ) else {
                        continue;
                    };
                    v.push((i, s, e));
                }
            }
            // Generated lists come sorted; sort only what is not.
            if !v.is_sorted_by(|a, b| self.at(*a) <= self.at(*b)) {
                v.sort_by(|a, b| self.at(*a).cmp(self.at(*b)));
            }
            v.dedup_by(|a, b| self.at(*a) == self.at(*b));
            v
        })
    }

    /// Whether the list holds exactly this entry.
    #[must_use]
    pub fn contains(&self, entry: &str) -> bool {
        self.sorted()
            .binary_search_by(|e| self.at(*e).cmp(entry))
            .is_ok()
    }

    /// The entries that start with `prefix`, sorted.
    pub fn starting_with<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = &'a str> {
        let sorted = self.sorted();
        let from = sorted.partition_point(|e| self.at(*e) < prefix);
        sorted
            .get(from..)
            .unwrap_or_default()
            .iter()
            .map(|e| self.at(*e))
            .take_while(move |e| e.starts_with(prefix))
    }
}

/// The entry lines of a text, with their byte offsets, trimmed.
fn entry_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let base = text.as_ptr() as usize;
    text.lines().filter_map(move |l| {
        let t = l.trim();
        (!t.is_empty() && !t.starts_with('#')).then(|| (t.as_ptr() as usize - base, t))
    })
}

/// Package lists by id, shared: a list can hold many thousand entries.
pub type NameLists = BTreeMap<String, Arc<NameList>>;

/// Value lists by id (`[[value_list]]`): exact, case-sensitive texts,
/// sorted and unique.
pub type ValueLists = BTreeMap<String, Vec<String>>;

/// Compile options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CompileOptions {
    /// Warning handling.
    pub strictness: Strictness,
    /// Host lists `host_in_list` may name.
    pub host_lists: HostLists,
    /// Package lists `name_in_list` and `near_list` may name.
    pub name_lists: NameLists,
    /// Value lists `value_in_list` may name.
    pub value_lists: ValueLists,
    /// The sources' digest already passed a full compile with this engine
    /// (doc 10 §5.3, OI-46, OI-89): skip inline tests, and build regexes on
    /// first use instead of validating them all up front. The default does
    /// the full compile.
    pub verified: bool,
}

/// Compile pack sources strictly (warnings are errors). Runs every inline
/// test; any failure rejects the set.
pub fn compile(sources: &[Source]) -> Result<Compiled, Vec<CompileError>> {
    compile_with(sources, CompileOptions::default())
}

/// Compile pack sources with explicit options.
pub fn compile_with(
    sources: &[Source],
    options: CompileOptions,
) -> Result<Compiled, Vec<CompileError>> {
    let lists = Lists {
        hosts: &options.host_lists,
        names: &options.name_lists,
        values: &options.value_lists,
    };
    let result = compile_inner(sources, lists, options.verified)?;
    let warnings = crate::pack::enforce(options.strictness, result.warnings)?;
    Ok(Compiled {
        set: result.set,
        warnings,
    })
}

/// The bundle's lists detectors may name.
#[derive(Clone, Copy)]
pub(super) struct Lists<'a> {
    pub hosts: &'a HostLists,
    pub names: &'a NameLists,
    pub values: &'a ValueLists,
}

/// What a redact or response detector's match block may hold: the
/// regexes first, then the checks that apply to each match. Masking and
/// the response gate read no lists, so they skip `not_in_list`: a listed
/// test number is masked, and a full scan decides what is withheld.
const PER_MATCH: [&str; 7] = [
    "regex",
    "regex_set",
    "validator",
    "not_after",
    "near",
    "near_window",
    "not_in_list",
];

fn compile_inner(
    sources: &[Source],
    lists: Lists<'_>,
    verified: bool,
) -> Result<Compiled, Vec<CompileError>> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut detectors: Vec<Detector> = Vec::new();
    let mut tests: Vec<(usize, String, TestSpec)> = Vec::new();

    for src in sources {
        let file: spec::File = match toml::from_str(&src.toml) {
            Ok(f) => f,
            Err(e) => {
                errors.push(CompileError {
                    source: src.name.clone(),
                    rule: None,
                    message: e.to_string(),
                });
                continue;
            }
        };
        for d in file.detector {
            let id = d.id.clone();
            match compile_detector(&src.name, d, lists, verified, &mut warnings) {
                Ok((det, det_tests)) => {
                    if detectors.iter().any(|x| x.id == det.id) {
                        errors.push(CompileError {
                            source: src.name.clone(),
                            rule: Some(id),
                            message: "duplicate detector id".into(),
                        });
                        continue;
                    }
                    let idx = detectors.len();
                    detectors.push(det);
                    tests.extend(det_tests.into_iter().map(|t| (idx, src.name.clone(), t)));
                }
                Err(message) => errors.push(CompileError {
                    source: src.name.clone(),
                    rule: Some(id),
                    message,
                }),
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    let set = DetectorSet {
        detectors,
        request: OnceLock::new(),
        response: OnceLock::new(),
    };
    for (idx, source, test) in tests.into_iter().filter(|_| !verified) {
        if let Err(message) = set.run_inline_test(idx, &test) {
            let rule = set.detectors.get(idx).map(|d| d.id.to_string());
            errors.push(CompileError {
                source,
                rule,
                message,
            });
        }
    }
    if errors.is_empty() {
        Ok(Compiled { set, warnings })
    } else {
        Err(errors)
    }
}

fn compile_detector(
    source: &str,
    d: DetectorSpec,
    lists: Lists<'_>,
    verified: bool,
    warnings: &mut Vec<CompileWarning>,
) -> Result<(Detector, Vec<TestSpec>), String> {
    let id = RuleId::from_str(&d.id).map_err(|_| format!("bad detector id {:?}", d.id))?;
    let warn = |warnings: &mut Vec<CompileWarning>, message: &str| {
        warnings.push(CompileWarning {
            source: source.to_owned(),
            rule: d.id.clone(),
            message: message.to_owned(),
        });
    };
    if d.title.trim().is_empty() {
        return Err("title is empty".into());
    }
    if d.labels.is_empty() {
        return Err("labels is empty".into());
    }
    let labels = d
        .labels
        .iter()
        .map(|l| Label::from_str(l).map_err(|_| format!("bad label {l:?}")))
        .collect::<Result<Vec<_>, _>>()?;
    let severity = match d.severity.as_str() {
        "info" => Severity::Info,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        other => return Err(format!("bad severity {other:?}")),
    };
    let confidence = match d.confidence.as_str() {
        "low" => Confidence::Low,
        "medium" => Confidence::Medium,
        "high" => Confidence::High,
        other => return Err(format!("bad confidence {other:?}")),
    };
    let actions = d
        .applies_to
        .actions
        .iter()
        .map(|a| ActionGlob::parse(a))
        .collect::<Result<Vec<_>, _>>()?;
    let fields = if d.fields.iter().any(|f| f == "*") {
        warn(
            warnings,
            "fields = [\"*\"] scans every string fact; name the fields instead",
        );
        Fields::AllText
    } else if d.fields.is_empty() {
        Fields::List(vec![Fact::Text])
    } else {
        Fields::List(
            d.fields
                .iter()
                .map(|f| Fact::from_name(f).ok_or_else(|| format!("unknown field {f:?}")))
                .collect::<Result<_, _>>()?,
        )
    };
    let mut views = [false; 3];
    if d.views.is_empty() {
        views = [true, true, false];
    }
    for v in &d.views {
        let i = match v.as_str() {
            "raw" => 0,
            "decoded" => 1,
            "deobfuscated" => 2,
            other => return Err(format!("unknown view {other:?}")),
        };
        if let Some(slot) = views.get_mut(i) {
            *slot = true;
        }
    }
    if d.matches.is_empty() {
        return Err("no [[detector.match]] blocks".into());
    }
    let redact = d.tags.iter().any(|t| t == redact::REDACT_TAG);
    let (in_request, in_response) = d.phase.sides()?;
    // A response-only detector may withhold what it matches; one that also
    // runs on the request only records the output.
    let response = in_response && !in_request;
    if let Some(g) = &d.mask_opt_in {
        if !redact {
            return Err("mask_opt_in needs tags = [\"redact\"]".into());
        }
        if !redact::MASK_OPT_IN.contains(&g.as_str()) {
            return Err(format!(
                "mask_opt_in {g:?} is not one of {:?}",
                redact::MASK_OPT_IN
            ));
        }
    }
    // What a response detector matched is withheld from the agent, so each
    // match needs a position in the text as the agent reads it (doc 23 §16).
    if response && redact {
        return Err("a response detector withholds text and cannot also be tagged redact".into());
    }
    if response && views != [true, false, false] {
        return Err("a response detector reads the raw view only: views = [\"raw\"]".into());
    }
    if d.applies_to.programs.iter().any(|p| p.trim().is_empty()) {
        return Err("applies_to.programs has an empty name".into());
    }
    let mut blocks = Vec::new();
    for mut table in d.matches {
        // `mask_as` names what a redact detector's match is (doc 12 §6).
        if let Some(m) = table.remove("mask_as") {
            if !redact {
                return Err("mask_as needs tags = [\"redact\"]".into());
            }
            if !m.as_str().is_some_and(|s| !s.trim().is_empty()) {
                return Err("mask_as must be a non-empty string".into());
            }
        }
        // Masking and withholding need each match's position: regexes, and
        // checks that apply to each match (doc 23 §18).
        if redact && table.keys().any(|k| !PER_MATCH.contains(&k.as_str())) {
            return Err(format!(
                "a redact detector's match blocks may only use {}",
                PER_MATCH.join(", ")
            ));
        }
        if response
            && table
                .keys()
                .any(|k| k != "unless" && !PER_MATCH.contains(&k.as_str()))
        {
            return Err(format!(
                "a response detector's match blocks may only use {}, and unless",
                PER_MATCH.join(", ")
            ));
        }
        // A per-match check applies to the block's `regex` (as `eval`
        // does), so a mask or a withheld span is a match that passed it.
        if (redact || response)
            && table
                .keys()
                .any(|k| PER_MATCH.iter().skip(2).any(|p| p == k))
            && (!table.contains_key("regex") || table.contains_key("regex_set"))
        {
            return Err(
                "validator, not_after, near and not_in_list check each match of regex: use regex, not regex_set"
                    .into(),
            );
        }
        let unless = match table.remove("unless") {
            Some(u) => {
                let c: Conditions = u
                    .try_into()
                    .map_err(|e: toml::de::Error| format!("unless: {e}"))?;
                Some(AllOf::compile(c, d.unicode, lists, verified)?)
            }
            None => None,
        };
        let c: Conditions = toml::Value::Table(table)
            .try_into()
            .map_err(|e: toml::de::Error| e.to_string())?;
        let all = AllOf::compile(c, d.unicode, lists, verified)?;
        if all.is_empty() {
            return Err("a match block needs at least one positive condition".into());
        }
        blocks.push(Block {
            all,
            unless: unless.filter(|u| !u.is_empty()),
        });
    }
    // Detectors that bypass the prefilter cost every call; the author must
    // say so (`accept_always_run = true`), or strict compilation fails.
    if !d.accept_always_run {
        if d.unicode {
            warn(
                warnings,
                "unicode = true runs on every call; set accept_always_run = true to accept the cost",
            );
        } else if blocks
            .iter()
            .any(|b| b.all.has_regex() && b.all.literals().is_none())
        {
            warn(
                warnings,
                "a regex match block has no literal of 3+ bytes and runs on every call; \
                 set accept_always_run = true to accept the cost",
            );
        }
    }
    let det = Detector {
        id,
        tags: d.tags,
        corrective: d.corrective.map(|c| Corrective {
            message_key: c.message_key,
            hint: c.hint,
        }),
        version: d.version,
        labels,
        severity,
        confidence,
        exemptable: d.exemptable,
        refused_in_observe: d.refused_in_observe,
        phases: (in_request, in_response),
        actions,
        programs: d
            .applies_to
            .programs
            .iter()
            .map(|p| p.to_ascii_lowercase())
            .collect(),
        fields,
        views,
        blocks,
    };
    Ok((det, d.test))
}

/// The prefilter over the detectors of one phase; a detector of the other
/// phase has no literals and never runs from it.
fn build_prefilter(detectors: &[Detector], phase: Phase) -> Prefilter {
    Prefilter::new(
        &detectors
            .iter()
            .map(|d| {
                if d.runs_in(phase) {
                    d.blocks.iter().map(|b| b.all.literals()).collect()
                } else {
                    vec![Some(Vec::new())]
                }
            })
            .collect::<Vec<_>>(),
    )
}

impl Prefilter {
    /// A prefilter over owners (detectors, or single regexes): each owner's
    /// blocks give their required literals, `None` for a block that must
    /// always run.
    pub(super) fn new(owners_blocks: &[Vec<Option<Vec<Vec<u8>>>>]) -> Self {
        let mut literals: Vec<Vec<u8>> = Vec::new();
        let mut owners: Vec<Vec<usize>> = Vec::new();
        // Each literal's place in `literals`: a linear search was 0.5 ms of
        // the first call with 2,016 literals (spike S22).
        let mut index: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut always = vec![false; owners_blocks.len()];
        for (i, blocks) in owners_blocks.iter().enumerate() {
            for block in blocks {
                match block {
                    Some(lits) => {
                        for lit in lits {
                            match index.get(lit).copied() {
                                Some(p) => {
                                    if let Some(o) = owners.get_mut(p)
                                        && !o.contains(&i)
                                    {
                                        o.push(i);
                                    }
                                }
                                None => {
                                    index.insert(lit.clone(), literals.len());
                                    literals.push(lit.clone());
                                    owners.push(vec![i]);
                                }
                            }
                        }
                    }
                    None => {
                        if let Some(slot) = always.get_mut(i) {
                            *slot = true;
                        }
                    }
                }
            }
        }
        let ac = if literals.is_empty() {
            None
        } else {
            AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&literals)
                .ok()
        };
        // If the automaton cannot be built, every owner runs: slower, never unsafe.
        if ac.is_none() && !literals.is_empty() {
            always.iter_mut().for_each(|a| *a = true);
        }
        Self { ac, owners, always }
    }
}

impl std::fmt::Debug for DetectorSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetectorSet")
            .field("detectors", &self.detectors.len())
            .finish_non_exhaustive()
    }
}

impl DetectorSet {
    /// The corrective of a detector, if it has one.
    #[must_use]
    pub fn corrective(&self, id: &RuleId) -> Option<&Corrective> {
        self.detectors
            .iter()
            .find(|d| d.id == *id)
            .and_then(|d| d.corrective.as_ref())
    }

    /// Whether an exception may cover this detector's findings.
    #[must_use]
    pub fn exemptable(&self, id: &str) -> Option<bool> {
        self.detectors
            .iter()
            .find(|d| d.id.as_str() == id)
            .map(|d| d.exemptable)
    }

    /// The tags of a detector (taxonomy references such as `owasp:llm01`).
    #[must_use]
    pub fn tags(&self, id: &RuleId) -> &[String] {
        self.detectors
            .iter()
            .find(|d| d.id == *id)
            .map_or(&[], |d| d.tags.as_slice())
    }

    /// Prefilter shape over both phases: (indexed literals, detectors that
    /// always run).
    #[must_use]
    pub fn prefilter_stats(&self) -> (usize, usize) {
        [Phase::Request, Phase::Response]
            .into_iter()
            .map(|p| self.prefilter(p))
            .fold((0, 0), |(l, a), p| {
                (
                    l + p.owners.len(),
                    a + p.always.iter().filter(|a| **a).count(),
                )
            })
    }

    fn prefilter(&self, phase: Phase) -> &Prefilter {
        let slot = match phase {
            Phase::Request => &self.request,
            Phase::Response => &self.response,
        };
        slot.get_or_init(|| build_prefilter(&self.detectors, phase))
    }

    /// Number of detectors.
    #[must_use]
    pub fn len(&self) -> usize {
        self.detectors.len()
    }

    /// True if there are no detectors.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.detectors.is_empty()
    }

    /// Where a detector matched in one text: the byte ranges of its match
    /// blocks' regexes, for each block that holds on the text and is not
    /// cancelled by its `unless` (doc 23 §16). A response detector's blocks
    /// are regexes only, so each of its matches has a range.
    #[must_use]
    pub fn spans(&self, detector: &RuleId, text: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let v = Val::Text(text);
        for d in self.detectors.iter().filter(|d| &d.id == detector) {
            for b in &d.blocks {
                if b.all.eval(v) && !b.unless.as_ref().is_some_and(|u| u.eval(v)) {
                    b.all.spans(text, &mut out);
                }
            }
        }
        out
    }

    /// Whether a detector has a tag.
    #[must_use]
    pub fn has_tag(&self, detector: &RuleId, tag: &str) -> bool {
        self.detectors
            .iter()
            .any(|d| &d.id == detector && d.tags.iter().any(|t| t == tag))
    }

    /// Whether a detector also runs on the request: what it finds in a
    /// tool's output is then recorded, never withheld (doc 23 §19, OI-176).
    #[must_use]
    pub fn on_request(&self, detector: &RuleId) -> bool {
        self.detectors
            .iter()
            .any(|d| &d.id == detector && d.phases.0)
    }

    /// Run detectors, using the prefilter.
    #[must_use]
    pub fn detect(&self, input: &DetectInput<'_>, facts: &Facts) -> Detection {
        self.run(input, facts, true, None)
    }

    /// Run every applicable detector without the prefilter (tests and audits).
    #[must_use]
    pub fn detect_reference(&self, input: &DetectInput<'_>, facts: &Facts) -> Detection {
        self.run(input, facts, false, None)
    }

    fn run(
        &self,
        input: &DetectInput<'_>,
        facts: &Facts,
        prefilter: bool,
        only: Option<usize>,
    ) -> Detection {
        let applicable: Vec<usize> = self
            .detectors
            .iter()
            .enumerate()
            .filter(|(i, d)| only.is_none_or(|o| o == *i) && d.applies(input))
            .map(|(i, _)| i)
            .collect();
        let mut out = Detection::default();
        if applicable.is_empty() {
            return out;
        }
        let mut acc = Acc {
            seen: Vec::new(),
            by_detector: vec![None; self.detectors.len()],
        };
        for entry in &facts.entries {
            let targeted: Vec<(usize, &Detector)> = applicable
                .iter()
                .filter_map(|&i| self.detectors.get(i).map(|d| (i, d)))
                .filter(|(_, d)| d.targets(entry.fact, &entry.value))
                .collect();
            if targeted.is_empty() {
                continue;
            }
            match &entry.value {
                FactValue::Str(text) => {
                    let normalized = normalize(text, &input.limits);
                    for reason in &normalized.skipped {
                        if !out.skipped.contains(reason) {
                            out.skipped.push(*reason);
                        }
                    }
                    let prefilter = prefilter.then(|| self.prefilter(input.phase));
                    self.scan_variants(&normalized, &targeted, entry, prefilter, &mut acc);
                }
                FactValue::Bool(b) => {
                    for (i, d) in &targeted {
                        report(*i, d, entry, Val::Bool(*b), None, &mut acc);
                    }
                }
                FactValue::Int(n) => {
                    for (i, d) in &targeted {
                        report(*i, d, entry, Val::Int(*n), None, &mut acc);
                    }
                }
            }
        }
        out.findings = acc.by_detector.into_iter().flatten().collect();
        out
    }

    fn scan_variants<'f>(
        &self,
        normalized: &Normalized<'_>,
        targeted: &[(usize, &Detector)],
        entry: &'f FactEntry,
        prefilter: Option<&Prefilter>,
        acc: &mut Acc<'f>,
    ) {
        for variant in &normalized.variants {
            let wanted: Vec<&(usize, &Detector)> = targeted
                .iter()
                .filter(|(_, d)| d.wants(variant.view))
                .collect();
            if wanted.is_empty() {
                continue;
            }
            let candidates = prefilter.map(|p| p.candidates(&variant.text));
            for (i, d) in wanted {
                if candidates
                    .as_ref()
                    .is_some_and(|c| !c.get(*i).copied().unwrap_or(true))
                {
                    continue;
                }
                report(*i, d, entry, Val::Text(&variant.text), Some(variant), acc);
            }
        }
    }

    fn run_inline_test(&self, idx: usize, test: &TestSpec) -> Result<(), String> {
        let expect = match test.expect.as_str() {
            "match" => true,
            "no_match" => false,
            other => {
                return Err(format!(
                    "inline test: expect must be match or no_match, not {other:?}"
                ));
            }
        };
        let det = self.detectors.get(idx).ok_or("inline test: no detector")?;
        let action = match &test.action {
            Some(a) => {
                ActionClass::from_str(a).map_err(|_| format!("inline test: bad action {a:?}"))?
            }
            None => default_action(det)?,
        };
        let mut facts = Facts::default();
        for (name, value) in &test.facts {
            let fact = Fact::from_name(name)
                .ok_or_else(|| format!("inline test: unknown fact {name:?}"))?;
            let values: Vec<&toml::Value> = match value {
                toml::Value::Array(items) => items.iter().collect(),
                v => vec![v],
            };
            for v in values {
                let value = match v {
                    toml::Value::String(s) => FactValue::Str(s.clone()),
                    toml::Value::Boolean(b) => FactValue::Bool(*b),
                    toml::Value::Integer(n) => FactValue::Int(*n),
                    _ => return Err(format!("inline test: unsupported value for {name:?}")),
                };
                facts.entries.push(FactEntry {
                    fact,
                    value,
                    source: format!("/test/{name}"),
                });
            }
        }
        let programs = facts.programs();
        // In each phase it runs in: the same match blocks read both.
        for phase in [Phase::Request, Phase::Response]
            .into_iter()
            .filter(|p| det.runs_in(*p))
        {
            let input = DetectInput {
                action: &action,
                phase,
                limits: Limits::default(),
                programs: &programs,
            };
            for (path, prefilter) in [("prefilter", true), ("reference", false)] {
                let got = !self
                    .run(&input, &facts, prefilter, Some(idx))
                    .findings
                    .is_empty();
                if got != expect {
                    return Err(format!(
                        "inline test failed ({path} path, {phase:?}): expected {}, facts {:?}",
                        test.expect, test.facts
                    ));
                }
            }
        }
        Ok(())
    }
}

/// An action the detector applies to, for inline tests without `action`.
fn default_action(det: &Detector) -> Result<ActionClass, String> {
    let name = match det.actions.first() {
        None | Some(ActionGlob::Any) => "test",
        Some(ActionGlob::Under(p) | ActionGlob::Exact(p)) => p.as_str(),
    };
    ActionClass::from_str(name).map_err(|_| format!("inline test: bad action {name:?}"))
}

/// Findings being collected for one call.
struct Acc<'f> {
    /// (detector, fact, source) already recorded: first matching variant wins.
    seen: Vec<(usize, Fact, &'f str)>,
    by_detector: Vec<Option<Finding>>,
}

fn report<'f>(
    i: usize,
    d: &Detector,
    entry: &'f FactEntry,
    v: Val<'_>,
    variant: Option<&crate::normalize::Variant<'_>>,
    acc: &mut Acc<'f>,
) {
    let key = (i, entry.fact, entry.source.as_str());
    let full = acc
        .by_detector
        .get(i)
        .and_then(Option::as_ref)
        .is_some_and(|f| f.hits_truncated);
    if full || acc.seen.contains(&key) || !d.matches(v) {
        return;
    }
    acc.seen.push(key);
    let Some(slot) = acc.by_detector.get_mut(i) else {
        return;
    };
    let finding = slot.get_or_insert_with(|| Finding {
        detector: d.id.clone(),
        version: d.version,
        labels: d.labels.clone(),
        severity: d.severity,
        confidence: d.confidence,
        exemptable: d.exemptable,
        refused_in_observe: d.refused_in_observe,
        hits: Vec::new(),
        hits_truncated: false,
    });
    if finding.hits.len() >= MAX_HITS {
        finding.hits_truncated = true;
        return;
    }
    finding.hits.push(Hit {
        fact: entry.fact,
        source: entry.source.clone(),
        view: variant.map_or(View::Raw, |v| v.view),
        via: variant.map(|v| v.via.clone()).unwrap_or_default(),
        heuristic: variant.and_then(|v| v.heuristic),
    });
}
