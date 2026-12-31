//! `profile.toml` (doc 01 §12.1): everything that was an environment variable
//! or a hard-coded default in the old code. Built-in defaults per mode; the
//! file only overrides them.

use std::str::FromStr;

use serde::Deserialize;

use crate::containment::{ContainmentConfig, MAX_REFUSED, Probing};
use crate::contracts::decision::EnforceMode;
use crate::contracts::primitives::{ActionClass, DurationMs};
use crate::extract::ExtractLimits;
use crate::normalize::Limits;
use crate::pack;
use crate::policy::{Mode, Taxonomy};
use crate::session::SessionConfig;

/// What happens to a call when nothing stricter applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Posture {
    /// Run it.
    Allow,
    /// Wait for an approval.
    Hold,
    /// Do not run it.
    Deny,
}

impl Posture {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "allow" => Ok(Self::Allow),
            "hold" => Ok(Self::Hold),
            "deny" => Ok(Self::Deny),
            other => Err(format!("{other:?} must be allow, hold or deny")),
        }
    }
}

/// A compiled profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// Deployment mode (Cedar `context.mode`).
    pub mode: Mode,
    /// Enforce or only record.
    pub enforce: EnforceMode,
    /// Posture when no class-specific posture matches.
    pub posture_default: Posture,
    /// Posture per class (the nearest ancestor wins).
    pub posture: Vec<(ActionClass, Posture)>,
    /// Sensitive classes (with their children).
    pub sensitive: Vec<ActionClass>,
    /// Incomplete coverage on a sensitive class.
    pub coverage_sensitive: Posture,
    /// Incomplete coverage on any other class.
    pub coverage_other: Posture,
    /// Check granted scopes.
    pub scopes_enforce: bool,
    /// Approver group when a guardrail names none.
    pub approval_group: String,
    /// Approval lifetime when a guardrail names none.
    pub approval_expires: DurationMs,
    /// Separation of duties by default: the requester may not approve.
    pub approval_sod: bool,
    /// Session reducer settings.
    pub session: SessionConfig,
    /// Normalization limits (`[limits.normalize]`).
    pub normalize: Limits,
    /// Extraction limits (`[limits.extract]`).
    pub extract: ExtractLimits,
    /// `[tiers]`: labels this profile raises to a stricter tier.
    pub tiers: Tiers,
    /// `[containment]`: when a session suspends itself (doc 21 §9).
    pub containment: ContainmentConfig,
    /// `[profile] packs`: built-in packs to load besides the default ones
    /// (doc 23 D1). The loader adds them; the compile checks each is loaded.
    pub packs: Vec<String>,
    /// `[masking]`: the opt-in masking groups turned on (doc 23 §5.5).
    pub masking: Vec<String>,
}

/// `[tiers]` (doc 10 §10, OI-59): labels added to the baseline's tier sets.
/// A profile can only raise a label; the bundle compile rejects a label
/// listed below the tier the baseline gives it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tiers {
    /// Denied in every mode.
    #[serde(default)]
    pub block: Vec<String>,
    /// Held when attended, denied when unattended.
    #[serde(default)]
    pub guard: Vec<String>,
    /// Recorded when attended, held when unattended.
    #[serde(default)]
    pub watch: Vec<String>,
}

impl Tiers {
    /// Each tier, strictest first, with the guardrails that carry it.
    pub const GUARDRAILS: [(&'static str, &'static [&'static str]); 3] = [
        ("block", &["clampd.tier.block"]),
        (
            "guard",
            &["clampd.tier.guard_attended", "clampd.tier.guard_unattended"],
        ),
        ("watch", &["clampd.tier.watch_unattended"]),
    ];

    /// The labels this profile adds to `tier`.
    #[must_use]
    pub fn labels(&self, tier: &str) -> &[String] {
        match tier {
            "block" => &self.block,
            "guard" => &self.guard,
            "watch" => &self.watch,
            _ => &[],
        }
    }

    /// No label is raised.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.block.is_empty() && self.guard.is_empty() && self.watch.is_empty()
    }
}

impl Profile {
    /// Built-in defaults for a mode.
    #[must_use]
    pub fn defaults(mode: Mode) -> Self {
        let classes = |list: &[&str]| -> Vec<ActionClass> {
            list.iter()
                .filter_map(|s| ActionClass::from_str(s).ok())
                .collect()
        };
        let posture = |list: &[(&str, Posture)]| -> Vec<(ActionClass, Posture)> {
            list.iter()
                .filter_map(|(c, p)| ActionClass::from_str(c).ok().map(|c| (c, *p)))
                .collect()
        };
        let (unknown, scopes, cov) = match mode {
            Mode::LaptopDev => (Posture::Allow, false, Posture::Hold),
            Mode::Managed => (Posture::Hold, false, Posture::Hold),
            Mode::Ci => (Posture::Deny, true, Posture::Deny),
            Mode::Server => (Posture::Deny, true, Posture::Hold),
        };
        let money = if matches!(mode, Mode::Ci | Mode::Server) {
            Posture::Hold
        } else {
            Posture::Allow
        };
        Self {
            mode,
            enforce: EnforceMode::Enforce,
            posture_default: Posture::Allow,
            posture: posture(&[
                ("unknown", unknown),
                ("payment", money),
                ("vendor.bank_change", money),
            ]),
            sensitive: classes(&[
                "payment",
                "vendor.bank_change",
                "egress",
                "email.send",
                "scm.push",
                "secret.read",
                "shell.exec",
            ]),
            coverage_sensitive: cov,
            coverage_other: Posture::Allow,
            scopes_enforce: scopes,
            approval_group: "approvers".into(),
            approval_expires: DurationMs(4 * 3_600_000),
            approval_sod: true,
            session: SessionConfig::default(),
            normalize: Limits::default(),
            extract: ExtractLimits::default(),
            tiers: Tiers::default(),
            containment: ContainmentConfig::default(),
            packs: Vec::new(),
            masking: Vec::new(),
        }
    }

    /// The posture for a class: the nearest listed ancestor, else the default.
    #[must_use]
    pub fn posture_for(&self, action: &ActionClass) -> Posture {
        self.posture
            .iter()
            .filter(|(c, _)| covers(c, action))
            .max_by_key(|(c, _)| c.as_str().len())
            .map_or(self.posture_default, |(_, p)| *p)
    }

    /// True if the class (or an ancestor) is sensitive.
    #[must_use]
    pub fn is_sensitive(&self, action: &ActionClass) -> bool {
        self.sensitive.iter().any(|c| covers(c, action))
    }
}

/// `pattern` is `any`, `action` itself, or an ancestor of it.
pub(crate) fn covers(pattern: &ActionClass, action: &ActionClass) -> bool {
    let (p, a) = (pattern.as_str(), action.as_str());
    p == "any" || a == p || a.strip_prefix(p).is_some_and(|rest| rest.starts_with('.'))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    profile: Option<ProfileSpec>,
    posture: Option<PostureSpec>,
    sensitive: Option<SensitiveSpec>,
    coverage: Option<CoverageSpec>,
    scopes: Option<ScopesSpec>,
    approval: Option<ApprovalSpec>,
    session: Option<SessionSpec>,
    limits: Option<LimitsSpec>,
    tiers: Option<Tiers>,
    containment: Option<ContainmentSpec>,
    masking: Option<MaskingSpec>,
}

/// `[masking]`: opt-in masking groups (`redact` detectors with
/// `mask_opt_in`).
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct MaskingSpec {
    #[serde(default)]
    pii: bool,
}

impl MaskingSpec {
    fn groups(&self) -> Vec<String> {
        [("pii", self.pii)]
            .iter()
            .filter(|(_, on)| *on)
            .map(|(g, _)| (*g).to_owned())
            .collect()
    }
}

/// The masking groups a profile's `[masking]` turns on, read without
/// compiling the profile: what the hook's masking path uses. A profile
/// that does not parse turns none on (its compile reports why).
#[must_use]
pub fn masking(text: &str) -> Vec<String> {
    text.parse::<toml::Table>()
        .ok()
        .and_then(|t| t.get("masking").cloned())
        .and_then(|m| m.try_into::<MaskingSpec>().ok())
        .map(|m| m.groups())
        .unwrap_or_default()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContainmentSpec {
    suspend_on: Option<Vec<String>>,
    probing: Option<ProbingSpec>,
    runaway: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbingSpec {
    refusals: u8,
    within: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LimitsSpec {
    #[serde(default)]
    normalize: NormalizeLimitsSpec,
    #[serde(default)]
    extract: ExtractLimitsSpec,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct NormalizeLimitsSpec {
    max_input_bytes: Option<i64>,
    max_variant_bytes: Option<i64>,
    max_total_bytes: Option<i64>,
    max_depth: Option<i64>,
    max_variants: Option<i64>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ExtractLimitsSpec {
    max_facts: Option<i64>,
    max_shell_words: Option<i64>,
    max_depth: Option<i64>,
    max_json_depth: Option<i64>,
    max_text_leaves: Option<i64>,
    sql_recursion: Option<i64>,
}

/// `(name, floor, ceiling)` of every limit (doc 08 §10). Floors keep
/// inspection on; ceilings bound the cost of one decision.
pub const LIMIT_RANGES: &[(&str, i64, i64)] = &[
    ("normalize.max_input_bytes", 16 * 1024, 4 * 1024 * 1024),
    ("normalize.max_variant_bytes", 16 * 1024, 4 * 1024 * 1024),
    ("normalize.max_total_bytes", 64 * 1024, 16 * 1024 * 1024),
    ("normalize.max_depth", 2, 8),
    ("normalize.max_variants", 4, 64),
    ("extract.max_facts", 512, 65_536),
    ("extract.max_shell_words", 256, 16_384),
    ("extract.max_depth", 2, 8),
    ("extract.max_json_depth", 8, 128),
    ("extract.max_text_leaves", 128, 16_384),
    ("extract.sql_recursion", 8, 128),
];

fn limit<T: TryFrom<i64>>(name: &str, v: Option<i64>, into: &mut T) -> Result<(), String> {
    let Some(v) = v else { return Ok(()) };
    let (lo, hi) = LIMIT_RANGES
        .iter()
        .find(|(n, _, _)| *n == name)
        .map_or((0, 0), |(_, lo, hi)| (*lo, *hi));
    if v < lo || v > hi {
        return Err(format!("limits.{name} = {v} is outside {lo}..={hi}"));
    }
    *into = T::try_from(v).map_err(|_| format!("limits.{name} = {v} does not fit"))?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileSpec {
    mode: String,
    enforce: Option<String>,
    #[serde(default)]
    packs: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PostureSpec {
    default: Option<String>,
    #[serde(default)]
    actions: std::collections::BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SensitiveSpec {
    actions: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoverageSpec {
    incomplete_sensitive: Option<String>,
    incomplete_other: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopesSpec {
    enforce: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalSpec {
    default_group: Option<String>,
    expires: Option<String>,
    sod: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionSpec {
    half_life: Option<String>,
    escalate_bp: Option<u16>,
    sinks: Option<Vec<String>>,
    velocity: Option<bool>,
    new_action: Option<bool>,
    off_hours: Option<bool>,
    min_age: Option<String>,
    min_samples: Option<u64>,
}

fn class(s: &str, taxonomy: &Taxonomy) -> Result<ActionClass, String> {
    let c = ActionClass::from_str(s).map_err(|_| format!("bad action class {s:?}"))?;
    if s != "any" && !taxonomy.contains(&c) {
        return Err(format!("action class {s:?} is not in the taxonomy"));
    }
    Ok(c)
}

/// Parse a profile; `[profile] mode` is required and picks the defaults.
pub(crate) fn parse(text: &str, taxonomy: &Taxonomy) -> Result<Profile, String> {
    let file: File = toml::from_str(text).map_err(|e| format!("profile: {e}"))?;
    let spec = file.profile.ok_or("profile: [profile] mode is required")?;
    let mode = match spec.mode.as_str() {
        "laptop_dev" => Mode::LaptopDev,
        "managed" => Mode::Managed,
        "ci" => Mode::Ci,
        "server" => Mode::Server,
        other => {
            return Err(format!(
                "profile: mode {other:?} must be laptop_dev, managed, ci or server"
            ));
        }
    };
    let mut p = Profile::defaults(mode);
    for id in &spec.packs {
        if !id.split_once('/').is_some_and(|(o, n)| {
            [o, n].iter().all(|x| {
                !x.is_empty()
                    && x.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        }) {
            return Err(format!(
                "profile: packs: {id:?} is not a pack id like \"clampd/cloud\""
            ));
        }
    }
    p.packs = spec.packs;
    p.masking = file.masking.unwrap_or_default().groups();
    match spec.enforce.as_deref() {
        None | Some("enforce") => p.enforce = EnforceMode::Enforce,
        Some("observe") => p.enforce = EnforceMode::Observe,
        Some(other) => {
            return Err(format!(
                "profile: enforce {other:?} must be enforce or observe"
            ));
        }
    }
    if let Some(ps) = file.posture {
        if let Some(d) = ps.default {
            p.posture_default = Posture::parse(&d).map_err(|e| format!("posture.default: {e}"))?;
        }
        for (c, v) in ps.actions {
            let c = class(&c, taxonomy).map_err(|e| format!("posture.actions: {e}"))?;
            let v = Posture::parse(&v).map_err(|e| format!("posture.actions: {e}"))?;
            p.posture.retain(|(x, _)| x != &c);
            p.posture.push((c, v));
        }
        p.posture.sort_by(|a, b| a.0.cmp(&b.0));
    }
    if let Some(s) = file.sensitive {
        p.sensitive = s
            .actions
            .iter()
            .map(|c| class(c, taxonomy))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("sensitive: {e}"))?;
    }
    if let Some(c) = file.coverage {
        if let Some(v) = c.incomplete_sensitive {
            p.coverage_sensitive = Posture::parse(&v).map_err(|e| format!("coverage: {e}"))?;
        }
        if let Some(v) = c.incomplete_other {
            p.coverage_other = Posture::parse(&v).map_err(|e| format!("coverage: {e}"))?;
        }
    }
    if let Some(s) = file.scopes {
        p.scopes_enforce = s.enforce;
    }
    if let Some(a) = file.approval {
        if let Some(g) = a.default_group {
            if g.is_empty() || g.len() > 128 {
                return Err("approval.default_group must be 1 to 128 bytes".into());
            }
            p.approval_group = g;
        }
        if let Some(e) = a.expires {
            p.approval_expires =
                DurationMs(pack::duration_ms(&e).map_err(|e| format!("approval.expires: {e}"))?);
        }
        if let Some(sod) = a.sod {
            p.approval_sod = sod;
        }
    }
    if let Some(l) = file.limits {
        let (n, e) = (&l.normalize, &l.extract);
        limit(
            "normalize.max_input_bytes",
            n.max_input_bytes,
            &mut p.normalize.max_input_bytes,
        )?;
        limit(
            "normalize.max_variant_bytes",
            n.max_variant_bytes,
            &mut p.normalize.max_variant_bytes,
        )?;
        limit(
            "normalize.max_total_bytes",
            n.max_total_bytes,
            &mut p.normalize.max_total_bytes,
        )?;
        limit(
            "normalize.max_depth",
            n.max_depth,
            &mut p.normalize.max_depth,
        )?;
        limit(
            "normalize.max_variants",
            n.max_variants,
            &mut p.normalize.max_variants,
        )?;
        limit("extract.max_facts", e.max_facts, &mut p.extract.max_facts)?;
        limit(
            "extract.max_shell_words",
            e.max_shell_words,
            &mut p.extract.max_shell_words,
        )?;
        limit("extract.max_depth", e.max_depth, &mut p.extract.max_depth)?;
        limit(
            "extract.max_json_depth",
            e.max_json_depth,
            &mut p.extract.max_json_depth,
        )?;
        limit(
            "extract.max_text_leaves",
            e.max_text_leaves,
            &mut p.extract.max_text_leaves,
        )?;
        limit(
            "extract.sql_recursion",
            e.sql_recursion,
            &mut p.extract.sql_recursion,
        )?;
    }
    if let Some(s) = file.session {
        let c = &mut p.session;
        if let Some(h) = s.half_life {
            c.half_life =
                DurationMs(pack::duration_ms(&h).map_err(|e| format!("session.half_life: {e}"))?);
        }
        if let Some(e) = s.escalate_bp {
            if e > 10_000 {
                return Err("session.escalate_bp must be at most 10000".into());
            }
            c.escalate_bp = e;
        }
        if let Some(sinks) = s.sinks {
            c.sinks = sinks
                .iter()
                .map(|x| class(x, taxonomy))
                .collect::<Result<_, _>>()
                .map_err(|e| format!("session.sinks: {e}"))?;
        }
        if let Some(v) = s.velocity {
            c.anomaly.velocity = v;
        }
        if let Some(v) = s.new_action {
            c.anomaly.new_action = v;
        }
        if let Some(v) = s.off_hours {
            c.anomaly.off_hours = v;
        }
        if let Some(a) = s.min_age {
            c.anomaly.min_age =
                DurationMs(pack::duration_ms(&a).map_err(|e| format!("session.min_age: {e}"))?);
        }
        if let Some(n) = s.min_samples {
            c.anomaly.min_samples = n;
        }
    }
    if let Some(t) = file.tiers {
        p.tiers = t;
    }
    if let Some(c) = file.containment {
        if let Some(rules) = c.suspend_on {
            for r in &rules {
                let id = r.strip_suffix(".*").unwrap_or(r);
                if id.is_empty()
                    || id.len() > 128
                    || !id.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b':' | b'-')
                    })
                {
                    return Err(format!(
                        "containment.suspend_on: {r:?} must be a rule id, or a prefix ending in .*"
                    ));
                }
            }
            p.containment.suspend_on = rules;
        }
        if let Some(pr) = c.probing {
            // `refusals = 0` turns it off.
            if pr.refusals != 0
                && !(2..=u8::try_from(MAX_REFUSED).unwrap_or(u8::MAX)).contains(&pr.refusals)
            {
                return Err(format!(
                    "containment.probing.refusals must be 0 (off) or 2 to {MAX_REFUSED}"
                ));
            }
            let within = pack::duration_ms(&pr.within)
                .map_err(|e| format!("containment.probing.within: {e}"))?;
            p.containment.probing = (pr.refusals != 0).then_some(Probing {
                refusals: pr.refusals,
                within: DurationMs(within),
            });
        }
        if let Some(r) = c.runaway {
            p.containment.runaway = r;
        }
    }
    Ok(p)
}
