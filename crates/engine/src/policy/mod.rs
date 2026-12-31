//! Guardrails in Cedar (design doc 01 §7, format 03b §4.2, spike S5).
//!
//! Cedar answers one question: which `forbid` guardrails a call satisfies.
//! Guardrails are partitioned by action group and gate label at compile
//! time; [`Guardrails::evaluate`] evaluates only the partitions a call can
//! reach, and [`Guardrails::evaluate_reference`] evaluates one full set. Both
//! must agree (differential test). Every evaluation error is a deny.

mod schema;
mod template;

pub use schema::{SCHEMA_VERSION, Taxonomy, UNKNOWN};

use crate::contracts::containment::{Level, RateSpec};
use crate::contracts::decision::{ReasonCode, Verdict};
use crate::contracts::primitives::{ActionClass, AgentId, FieldPath, Label, RuleId, Scope};
use crate::contracts::request::{Surface, TrustLevel};
use crate::contracts::session::TaintFlag;
use crate::pack::{self, CompileError, CompileWarning, Source, Strictness};
use cedar_policy::{
    AuthorizationError, Authorizer, Context, Entities, Entity, EntityId, EntityTypeName, EntityUid,
    PolicyId, PolicySet, Request, RestrictedExpression, Schema, ValidationMode, Validator,
};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
pub use template::replace_annotation;
use template::{Placement, TestSpec};

/// A guardrail's effect (03b §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effect {
    /// Log only.
    Observe,
    /// Remove scopes.
    Narrow,
    /// Rate limit.
    Throttle,
    /// Redact fields.
    Redact,
    /// Require approval.
    Hold,
    /// Block.
    Deny,
}

impl Effect {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "observe" => Self::Observe,
            "narrow" => Self::Narrow,
            "throttle" => Self::Throttle,
            "redact" => Self::Redact,
            "hold" => Self::Hold,
            "deny" => Self::Deny,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Narrow => "narrow",
            Self::Throttle => "throttle",
            Self::Redact => "redact",
            Self::Hold => "hold",
            Self::Deny => "deny",
        }
    }
}

/// What a fired guardrail asks for, parsed at compile time from its annotations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Obligation {
    /// Human approval (`@approval`, `@sod`, `@expires`, `@first`).
    Approval {
        /// Approver group.
        group: String,
        /// Separation of duties: the requester may not approve.
        sod: bool,
        /// How long the approval request stays open.
        expires_ms: Option<u64>,
        /// `@first("refuse")`: on a laptop the first attempt is refused
        /// with the hint, and only the same call again is held (doc 24).
        first_refuse: bool,
    },
    /// Rate limit (`@rate("5/1m")`).
    Throttle(RateSpec),
    /// Scopes to remove (`@scopes`).
    Narrow(Vec<Scope>),
    /// Fields to redact (`@fields`).
    Redact(Vec<FieldPath>),
}

/// Profile mode (03b §4.2 `context.mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// A developer laptop.
    LaptopDev,
    /// A managed workstation.
    Managed,
    /// CI.
    Ci,
    /// Server or pod.
    Server,
}

impl Mode {
    /// The name used in profiles (`laptop_dev`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LaptopDev => "laptop_dev",
            Self::Managed => "managed",
            Self::Ci => "ci",
            Self::Server => "server",
        }
    }
}

/// The calling agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRef {
    /// Agent id.
    pub id: AgentId,
    /// Every group the agent belongs to, ancestors included.
    pub groups: Vec<String>,
    /// Owning team.
    pub owner: String,
    /// Trust level.
    pub trust: TrustLevel,
    /// Environment, e.g. `prod`.
    pub environment: String,
    /// Current containment level.
    pub containment: Level,
}

/// What the call acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceRef {
    /// A vendor from the bundle's vendor list.
    Vendor(String),
    /// A host from the bundle's host list.
    Host(String),
    /// A repository from the bundle's repo list.
    Repo(String),
    /// Anything else, by kind.
    Generic(String),
}

/// An amount in minor units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Money {
    /// Minor units (cents).
    pub minor: i64,
    /// ISO 4217 code.
    pub currency: String,
}

pub use crate::contracts::input::Counters;

/// Everything a guardrail can see about a call.
#[derive(Debug, Clone)]
pub struct PolicyInput<'a> {
    /// The caller.
    pub agent: &'a AgentRef,
    /// Server-side action class.
    pub action: &'a ActionClass,
    /// The resource.
    pub resource: &'a ResourceRef,
    /// Detector labels after exceptions.
    pub labels: &'a BTreeSet<Label>,
    /// Session taint.
    pub taint: &'a BTreeSet<TaintFlag>,
    /// Payment amount.
    pub amount: Option<Money>,
    /// External recipients.
    pub recipients_external: Option<i64>,
    /// Session counters.
    pub counters: Counters,
    /// Whether inspection was complete.
    pub coverage_complete: bool,
    /// Where the call came from.
    pub surface: Surface,
    /// Profile mode.
    pub mode: Mode,
    /// Hour of the request timestamp, UTC (never a clock read).
    pub hour_utc: u8,
    /// Session risk in basis points (0–10000), decayed to the request time.
    pub risk_bp: u16,
}

/// A vendor list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vendor {
    /// Vendor id.
    pub id: String,
    /// Approved for payment.
    pub approved: bool,
    /// ISO country.
    pub country: String,
    /// Days since bank details changed.
    pub bank_changed_days_ago: i64,
}

/// A host list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// Host name.
    pub name: String,
    /// Approved destination.
    pub approved: bool,
    /// Internal address.
    pub internal: bool,
}

/// A repository list entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repo {
    /// Repository name.
    pub name: String,
    /// Protected branches.
    pub protected_branches: Vec<String>,
}

/// List entities for a bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreInput {
    /// Vendors.
    pub vendors: Vec<Vendor>,
    /// Hosts.
    pub hosts: Vec<Host>,
    /// Repositories.
    pub repos: Vec<Repo>,
}

/// List entities, validated once against the schema.
#[derive(Debug, Clone, Default)]
pub struct EntityStore {
    entities: BTreeMap<(u8, String), Entity>,
}

/// What a guardrail reads, for `clampd policy lint` (doc 09 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardrailInfo {
    /// Guardrail id.
    pub id: String,
    /// Its effect.
    pub effect: Effect,
    /// The action group its scope is limited to, if any.
    pub group: Option<String>,
    /// Gate labels: without one of them the guardrail cannot fire.
    pub gate: Option<Vec<String>>,
    /// Every label it tests.
    pub labels_read: Vec<String>,
    /// Canonical scope and conditions (equal strings, equal policies).
    pub condition: String,
}

/// A guardrail that fired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fired {
    /// Guardrail id.
    pub rule: RuleId,
    /// Its effect.
    pub effect: Effect,
    /// Its obligations.
    pub obligations: Vec<Obligation>,
    /// `@reason`, or the title.
    pub reason: String,
    /// `@corrective`: a hint for the agent.
    pub corrective: Option<String>,
}

/// A guardrail that could not be evaluated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    /// Guardrail id.
    pub rule: RuleId,
    /// Cedar's message.
    pub message: String,
}

/// The policy result for one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyOutcome {
    /// Combined verdict: any error or deny → Deny; else hold → Hold; else
    /// narrow/throttle/redact → AllowWithObligations; else Allow.
    pub verdict: Verdict,
    /// Reason codes for the verdict.
    pub reasons: Vec<ReasonCode>,
    /// Satisfied guardrails, sorted by id.
    pub fired: Vec<Fired>,
    /// Guardrails that errored, sorted by id.
    pub errors: Vec<Fault>,
    /// The input could not be expressed (unknown action, invalid context).
    pub invalid_input: Option<String>,
    /// The class evaluated: the call's action, or `unknown` when the
    /// taxonomy does not know it (the profile's default posture applies).
    pub action: ActionClass,
}

/// Compile options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyOptions {
    /// Warning handling.
    pub strictness: Strictness,
    /// Most ungated guardrails one call may have to evaluate (p99 lever, S5).
    pub max_ungated: usize,
    /// The sources' digest already passed a full compile with this engine
    /// (doc 10 §5.3, OI-46, OI-89): skip inline tests and strict schema
    /// validation, which would give the same result. The default runs both.
    pub verified: bool,
}

impl Default for PolicyOptions {
    fn default() -> Self {
        Self {
            strictness: Strictness::Strict,
            max_ungated: 64,
            verified: false,
        }
    }
}

/// Parameter overrides per guardrail (tenant configuration), and values
/// added to `set<string>` parameters (profile `[tiers]`, doc 10 §10).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Overrides(
    BTreeMap<String, BTreeMap<String, toml::Value>>,
    BTreeMap<String, BTreeMap<String, Vec<String>>>,
);

impl Overrides {
    /// Override `param` of guardrail `rule`.
    pub fn set(&mut self, rule: &str, param: &str, value: toml::Value) {
        self.0
            .entry(rule.to_owned())
            .or_default()
            .insert(param.to_owned(), value);
    }

    /// Add `values` to the `set<string>` parameter `param` of guardrail
    /// `rule`, keeping its default (or overridden) values.
    pub fn add_to_set(&mut self, rule: &str, param: &str, values: &[String]) {
        let v = self
            .1
            .entry(rule.to_owned())
            .or_default()
            .entry(param.to_owned())
            .or_default();
        for x in values {
            if !v.contains(x) {
                v.push(x.clone());
            }
        }
    }

    /// Parameter values for one guardrail: overrides, plus additions merged
    /// into the set they extend.
    fn for_rule(
        &self,
        id: &str,
        params: &[template::ParamSpec],
    ) -> Result<Option<BTreeMap<String, toml::Value>>, String> {
        let explicit = self.0.get(id);
        let Some(adds) = self.1.get(id) else {
            return Ok(explicit.cloned());
        };
        let mut out = explicit.cloned().unwrap_or_default();
        for (name, values) in adds {
            let Some(p) = params.iter().find(|p| &p.name == name) else {
                return Err(format!("no param {name:?} to add to"));
            };
            if p.ty != "set<string>" {
                return Err(format!("param {name:?} is not a set<string>"));
            }
            let base = out.get(name).unwrap_or(&p.default);
            let mut items: Vec<toml::Value> = base.as_array().cloned().unwrap_or_default();
            for v in values {
                let v = toml::Value::String(v.clone());
                if !items.contains(&v) {
                    items.push(v);
                }
            }
            out.insert(name.clone(), toml::Value::Array(items));
        }
        Ok(Some(out))
    }
}

/// Partition statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    /// Guardrails compiled.
    pub guardrails: usize,
    /// Guardrails with a gate label.
    pub gated: usize,
    /// Ungated guardrails a call of each group evaluates (unscoped included).
    pub ungated_by_group: BTreeMap<String, usize>,
    /// The largest of those.
    pub max_ungated: usize,
}

/// A compiled guardrail set with its warnings and statistics.
#[derive(Debug)]
pub struct Compiled {
    /// The guardrails.
    pub set: Guardrails,
    /// Warnings (empty when compiled strictly).
    pub warnings: Vec<CompileWarning>,
    /// Partition statistics.
    pub stats: Stats,
}

struct Meta {
    rule: RuleId,
    effect: Effect,
    placement: template::Placement,
    obligations: Vec<Obligation>,
    reason: String,
    corrective: Option<String>,
}

#[derive(Default)]
struct Partition {
    ungated: PolicySet,
    by_label: BTreeMap<String, PolicySet>,
}

/// Compiled guardrails.
pub struct Guardrails {
    schema: Schema,
    taxonomy: Taxonomy,
    meta: BTreeMap<String, Meta>,
    full: PolicySet,
    unscoped: Partition,
    by_group: BTreeMap<String, Partition>,
    authorizer: Authorizer,
}

impl std::fmt::Debug for Guardrails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guardrails")
            .field("guardrails", &self.meta.len())
            .finish_non_exhaustive()
    }
}

/// Compile guardrail sources strictly with default parameters.
pub fn compile(sources: &[Source], taxonomy: &Taxonomy) -> Result<Compiled, Vec<CompileError>> {
    compile_with(
        sources,
        taxonomy,
        &PolicyOptions::default(),
        &Overrides::default(),
    )
}

/// Compile guardrail sources.
pub fn compile_with(
    sources: &[Source],
    taxonomy: &Taxonomy,
    options: &PolicyOptions,
    overrides: &Overrides,
) -> Result<Compiled, Vec<CompileError>> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let err = |source: &str, rule: Option<&str>, message: String| CompileError {
        source: source.to_owned(),
        rule: rule.map(str::to_owned),
        message,
    };

    let schema = match Schema::from_cedarschema_str(&taxonomy.schema_text()) {
        Ok((s, _)) => s,
        Err(e) => {
            return Err(vec![err(
                "<schema>",
                None,
                format!("generated schema: {e}"),
            )]);
        }
    };

    let mut built: Vec<(String, template::Built)> = Vec::new();
    let mut tests: Vec<(String, String, TestSpec)> = Vec::new();
    let mut sources_of: BTreeMap<String, String> = BTreeMap::new();
    for src in sources {
        let file: template::File = match toml::from_str(&src.toml) {
            Ok(f) => f,
            Err(e) => {
                errors.push(err(&src.name, None, e.to_string()));
                continue;
            }
        };
        for mut g in file.guardrail {
            let id = g.id.clone();
            if RuleId::from_str(&id).is_err() {
                errors.push(err(
                    &src.name,
                    Some(&id),
                    format!("bad guardrail id {id:?}"),
                ));
                continue;
            }
            if sources_of.contains_key(&id) {
                errors.push(err(&src.name, Some(&id), "duplicate guardrail id".into()));
                continue;
            }
            if let Some(bad) = g.tags.iter().find(|t| t.trim().is_empty()) {
                errors.push(err(&src.name, Some(&id), format!("empty tag {bad:?}")));
                continue;
            }
            sources_of.insert(id.clone(), src.name.clone());
            let values = match overrides.for_rule(&id, &g.params) {
                Ok(v) => v,
                Err(message) => {
                    errors.push(err(&src.name, Some(&id), message));
                    continue;
                }
            };
            match template::build(&g, values.as_ref()) {
                Ok(b) => {
                    tests.extend(
                        std::mem::take(&mut g.test)
                            .into_iter()
                            .map(|t| (src.name.clone(), id.clone(), t)),
                    );
                    built.push((id, b));
                }
                Err(message) => errors.push(err(&src.name, Some(&id), message)),
            }
        }
    }
    if let Some(unknown) = overrides
        .0
        .keys()
        .chain(overrides.1.keys())
        .find(|k| !sources_of.contains_key(*k))
    {
        errors.push(err(
            "<overrides>",
            Some(unknown),
            "override for an unknown guardrail".into(),
        ));
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    // Strict validation of the whole set against the schema.
    let mut full = PolicySet::new();
    for (id, b) in &built {
        if let Err(e) = full.add(b.policy.clone()) {
            errors.push(err(
                sources_of.get(id).map_or("", String::as_str),
                Some(id),
                format!("cedar: {e}"),
            ));
        }
    }
    // A verified digest already passed this validation with this engine and
    // the same schema; it is about a third of the hook's time (OI-89).
    if !options.verified {
        let result = Validator::new(schema.clone()).validate(&full, ValidationMode::Strict);
        for e in result.validation_errors() {
            let id = e.policy_id().to_string();
            errors.push(err(
                sources_of.get(&id).map_or("", String::as_str),
                Some(&id),
                format!("schema: {e}"),
            ));
        }
        for w in result.validation_warnings() {
            let id = w.policy_id().to_string();
            warnings.push(CompileWarning {
                source: sources_of.get(&id).cloned().unwrap_or_default(),
                rule: id,
                message: format!("schema: {w}"),
            });
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    // Partitions and metadata.
    let mut unscoped = Partition::default();
    let mut by_group: BTreeMap<String, Partition> = BTreeMap::new();
    let mut meta = BTreeMap::new();
    let mut stats = Stats {
        guardrails: built.len(),
        ..Stats::default()
    };
    for (id, b) in built {
        let Placement { group, gate, .. } = &b.placement;
        let part = match group {
            Some(g) => by_group.entry(g.clone()).or_default(),
            None => &mut unscoped,
        };
        let added = match gate {
            Some(labels) => {
                stats.gated += 1;
                labels.iter().try_for_each(|l| {
                    part.by_label
                        .entry(l.clone())
                        .or_default()
                        .add(b.policy.clone())
                        .map_err(Box::new)
                })
            }
            None => part.ungated.add(b.policy.clone()).map_err(Box::new),
        };
        if let Err(e) = added {
            errors.push(err(
                sources_of.get(&id).map_or("", String::as_str),
                Some(&id),
                format!("cedar: {e}"),
            ));
        }
        let rule = RuleId::from_str(&id).map_err(|_| vec![err("", Some(&id), "bad id".into())])?;
        meta.insert(
            id,
            Meta {
                rule,
                effect: b.effect,
                placement: b.placement,
                obligations: b.obligations,
                reason: b.reason,
                corrective: b.corrective,
            },
        );
    }
    let unscoped_ungated = unscoped.ungated.policies().count();
    for g in taxonomy
        .classes()
        .filter_map(schema::group)
        .collect::<BTreeSet<_>>()
    {
        let n = unscoped_ungated + by_group.get(g).map_or(0, |p| p.ungated.policies().count());
        stats.ungated_by_group.insert(g.to_owned(), n);
    }
    stats.max_ungated = stats
        .ungated_by_group
        .values()
        .copied()
        .max()
        .unwrap_or(unscoped_ungated);
    for (g, n) in &stats.ungated_by_group {
        if *n > options.max_ungated {
            warnings.push(CompileWarning {
                source: "<bundle>".into(),
                rule: format!("group:{g}"),
                message: format!(
                    "action group `{g}`: {n} ungated guardrails run on every call (budget {}); \
                     start conditions with context.labels.contains(...) or raise max_ungated",
                    options.max_ungated
                ),
            });
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    let set = Guardrails {
        schema,
        taxonomy: taxonomy.clone(),
        meta,
        full,
        unscoped,
        by_group,
        authorizer: Authorizer::new(),
    };
    for (source, id, t) in tests.into_iter().filter(|_| !options.verified) {
        if let Err(message) = set.run_inline_test(&id, &t) {
            errors.push(err(&source, Some(&id), format!("inline test: {message}")));
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let warnings = pack::enforce(options.strictness, warnings)?;
    Ok(Compiled {
        set,
        warnings,
        stats,
    })
}

const NS: &str = "Clampd";

fn uid(ty: &str, id: &str) -> Option<EntityUid> {
    let name = EntityTypeName::from_str(&format!("{NS}::{ty}")).ok()?;
    Some(EntityUid::from_type_name_and_id(name, EntityId::new(id)))
}

fn s(v: &str) -> RestrictedExpression {
    RestrictedExpression::new_string(v.to_owned())
}

fn entity(
    uid: EntityUid,
    attrs: Vec<(&str, RestrictedExpression)>,
    parents: Vec<EntityUid>,
) -> Result<Entity, String> {
    Entity::new(
        uid,
        attrs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
        parents.into_iter().collect(),
    )
    .map_err(|e| e.to_string())
}

fn trust_str(t: TrustLevel) -> &'static str {
    match t.effective() {
        TrustLevel::Standard => "standard",
        TrustLevel::Elevated => "elevated",
        TrustLevel::Untrusted | TrustLevel::Unspecified => "untrusted",
    }
}

fn containment_str(l: Level) -> &'static str {
    match l.effective() {
        Level::Observe => "observe",
        Level::Narrow => "narrow",
        Level::Throttle => "throttle",
        Level::Hold => "hold",
        Level::Quarantine => "quarantine",
        Level::Killed => "killed",
        Level::Recovering => "recovering",
        Level::Suspend | Level::Unspecified => "suspend",
    }
}

fn surface_str(s: Surface) -> &'static str {
    match s {
        Surface::Hook { .. } => "hook",
        Surface::Proxy => "proxy",
        Surface::Mcp => "mcp",
        Surface::Ci => "ci",
        Surface::Unspecified => "unspecified",
    }
}

fn taint_strs(taint: &BTreeSet<TaintFlag>) -> BTreeSet<&'static str> {
    const ALL: [&str; 5] = [
        "untrusted_input",
        "confidential_read",
        "external_contact",
        "financial_context",
        "injection_seen",
    ];
    let mut out = BTreeSet::new();
    for t in taint {
        match t {
            TaintFlag::UntrustedInput => out.insert("untrusted_input"),
            TaintFlag::ConfidentialRead => out.insert("confidential_read"),
            TaintFlag::ExternalContact => out.insert("external_contact"),
            TaintFlag::FinancialContext => out.insert("financial_context"),
            TaintFlag::InjectionSeen => out.insert("injection_seen"),
            // Unknown taint: tainted by every kind (contract).
            TaintFlag::Unspecified => {
                out.extend(ALL);
                true
            }
        };
    }
    out
}

impl Guardrails {
    /// Build and validate the list entities for this schema.
    pub fn store(&self, input: &StoreInput) -> Result<EntityStore, String> {
        let mut entities = BTreeMap::new();
        for v in &input.vendors {
            let u = uid("Vendor", &v.id).ok_or("bad vendor id")?;
            let e = entity(
                u,
                vec![
                    ("approved", RestrictedExpression::new_bool(v.approved)),
                    ("country", s(&v.country)),
                    (
                        "bank_changed_days_ago",
                        RestrictedExpression::new_long(v.bank_changed_days_ago),
                    ),
                ],
                vec![],
            )?;
            entities.insert((0, v.id.clone()), e);
        }
        for h in &input.hosts {
            let u = uid("Host", &h.name).ok_or("bad host")?;
            let e = entity(
                u,
                vec![
                    ("approved", RestrictedExpression::new_bool(h.approved)),
                    ("internal", RestrictedExpression::new_bool(h.internal)),
                ],
                vec![],
            )?;
            entities.insert((1, h.name.clone()), e);
        }
        for r in &input.repos {
            let u = uid("Repo", &r.name).ok_or("bad repo")?;
            let branches = RestrictedExpression::new_set(r.protected_branches.iter().map(|b| s(b)));
            entities.insert(
                (2, r.name.clone()),
                entity(u, vec![("protected_branches", branches)], vec![])?,
            );
        }
        Entities::from_entities(entities.values().cloned(), Some(&self.schema))
            .map_err(|e| e.to_string())?;
        Ok(EntityStore { entities })
    }

    /// What each guardrail reads, in id order.
    #[must_use]
    pub fn describe(&self) -> Vec<GuardrailInfo> {
        self.meta
            .values()
            .map(|m| GuardrailInfo {
                id: m.rule.as_str().to_owned(),
                effect: m.effect,
                group: m.placement.group.clone(),
                gate: m.placement.gate.clone(),
                labels_read: m.placement.labels_read.clone(),
                condition: m.placement.condition.clone(),
            })
            .collect()
    }

    /// The generated schema text.
    #[must_use]
    pub fn schema_text(&self) -> String {
        self.taxonomy.schema_text()
    }

    /// Evaluate the partitions the call can reach.
    #[must_use]
    pub fn evaluate(&self, input: &PolicyInput<'_>, store: &EntityStore) -> PolicyOutcome {
        self.run(input, store, true)
    }

    /// Evaluate one full policy set (tests and audits).
    #[must_use]
    pub fn evaluate_reference(
        &self,
        input: &PolicyInput<'_>,
        store: &EntityStore,
    ) -> PolicyOutcome {
        self.run(input, store, false)
    }

    fn run(
        &self,
        input: &PolicyInput<'_>,
        store: &EntityStore,
        partitioned: bool,
    ) -> PolicyOutcome {
        let action = self.taxonomy.resolve(input.action);
        let (request, entities) = match self.prepare(input, &action, store) {
            Ok(x) => x,
            Err(message) => {
                return outcome(
                    action,
                    BTreeSet::new(),
                    BTreeMap::new(),
                    Some(message),
                    &self.meta,
                );
            }
        };
        let mut sets: Vec<&PolicySet> = Vec::new();
        if partitioned {
            let group = schema::group(action.as_str()).and_then(|g| self.by_group.get(g));
            for p in std::iter::once(&self.unscoped).chain(group) {
                sets.push(&p.ungated);
                sets.extend(
                    input
                        .labels
                        .iter()
                        .filter_map(|l| p.by_label.get(l.as_str())),
                );
            }
        } else {
            sets.push(&self.full);
        }
        let mut fired: BTreeSet<String> = BTreeSet::new();
        let mut errors: BTreeMap<String, String> = BTreeMap::new();
        for set in sets {
            if set.is_empty() {
                continue;
            }
            let resp = self.authorizer.is_authorized(&request, set, &entities);
            fired.extend(resp.diagnostics().reason().map(PolicyId::to_string));
            for e in resp.diagnostics().errors() {
                let AuthorizationError::PolicyEvaluationError(pe) = e;
                errors.insert(pe.policy_id().to_string(), e.to_string());
            }
        }
        outcome(action, fired, errors, None, &self.meta)
    }

    /// The Cedar request and the call's small entity set: principal, its
    /// groups, the resource, and the action with its ancestors (S5).
    fn prepare(
        &self,
        input: &PolicyInput<'_>,
        action: &ActionClass,
        store: &EntityStore,
    ) -> Result<(Request, Entities), String> {
        let action_name = action.as_str();
        let mut list: Vec<Entity> = Vec::new();

        // Action chain: payment.initiate → payment → any.
        let mut name = action_name;
        loop {
            let parent = schema::parent(name);
            let me = uid("Action", name).ok_or("bad action")?;
            let up = uid("Action", parent).ok_or("bad action")?;
            list.push(Entity::new_no_attrs(me, [up].into_iter().collect()));
            if parent == schema::ANY {
                list.push(Entity::new_no_attrs(
                    uid("Action", schema::ANY).ok_or("bad action")?,
                    BTreeSet::new().into_iter().collect(),
                ));
                break;
            }
            name = parent;
        }

        // Principal and groups (ids are data, never formatted into Cedar text).
        let groups: Vec<EntityUid> = input
            .agent
            .groups
            .iter()
            .filter_map(|g| uid("AgentGroup", g))
            .collect();
        for g in &groups {
            list.push(Entity::new_no_attrs(
                g.clone(),
                BTreeSet::new().into_iter().collect(),
            ));
        }
        let principal = uid("Agent", &input.agent.id.to_string()).ok_or("bad agent id")?;
        list.push(entity(
            principal.clone(),
            vec![
                ("owner", s(&input.agent.owner)),
                ("trust", s(trust_str(input.agent.trust))),
                ("environment", s(&input.agent.environment)),
                ("containment", s(containment_str(input.agent.containment))),
            ],
            groups,
        )?);

        // Resource: list entities come from the store; an unknown one has no
        // attributes, so a guardrail reading them errors (→ deny).
        let (resource, stored) = match input.resource {
            ResourceRef::Vendor(id) => (uid("Vendor", id), store.entities.get(&(0, id.clone()))),
            ResourceRef::Host(h) => (uid("Host", h), store.entities.get(&(1, h.clone()))),
            ResourceRef::Repo(r) => (uid("Repo", r), store.entities.get(&(2, r.clone()))),
            ResourceRef::Generic(kind) => {
                let u = uid("Resource", kind).ok_or("bad resource")?;
                list.push(entity(u.clone(), vec![("kind", s(kind))], vec![])?);
                (Some(u), None)
            }
        };
        let resource = resource.ok_or("bad resource id")?;
        if let Some(e) = stored {
            list.push(e.clone());
        }
        let entities = Entities::from_entities(list, None).map_err(|e| format!("entities: {e}"))?;

        // Context.
        let set = |items: Vec<String>| {
            RestrictedExpression::new_set(items.into_iter().map(RestrictedExpression::new_string))
        };
        let mut counters = Vec::new();
        for (k, v) in [
            ("spend_24h_minor", input.counters.spend_24h_minor),
            ("calls_1m", input.counters.calls_1m),
            ("external_sends_1h", input.counters.external_sends_1h),
        ] {
            if let Some(v) = v {
                counters.push((k.to_owned(), RestrictedExpression::new_long(v)));
            }
        }
        let mut pairs = vec![
            (
                "labels".to_owned(),
                set(input.labels.iter().map(|l| l.as_str().to_owned()).collect()),
            ),
            (
                "taint".to_owned(),
                set(taint_strs(input.taint)
                    .into_iter()
                    .map(str::to_owned)
                    .collect()),
            ),
            (
                "counters".to_owned(),
                RestrictedExpression::new_record(counters).map_err(|e| e.to_string())?,
            ),
            (
                "coverage_complete".to_owned(),
                RestrictedExpression::new_bool(input.coverage_complete),
            ),
            ("surface".to_owned(), s(surface_str(input.surface))),
            ("mode".to_owned(), s(input.mode.as_str())),
            (
                "hour_utc".to_owned(),
                RestrictedExpression::new_long(i64::from(input.hour_utc)),
            ),
            (
                "risk_bp".to_owned(),
                RestrictedExpression::new_long(i64::from(input.risk_bp)),
            ),
        ];
        if let Some(m) = &input.amount {
            pairs.push((
                "amount".to_owned(),
                RestrictedExpression::new_record([
                    ("minor".to_owned(), RestrictedExpression::new_long(m.minor)),
                    ("currency".to_owned(), s(&m.currency)),
                ])
                .map_err(|e| e.to_string())?,
            ));
        }
        if let Some(n) = input.recipients_external {
            pairs.push((
                "recipients_external".to_owned(),
                RestrictedExpression::new_long(n),
            ));
        }
        let context = Context::from_pairs(pairs).map_err(|e| format!("context: {e}"))?;
        let action = uid("Action", action_name).ok_or("bad action")?;
        let request = Request::new(principal, action, resource, context, Some(&self.schema))
            .map_err(|e| format!("request: {e}"))?;
        Ok((request, entities))
    }

    fn run_inline_test(&self, id: &str, t: &TestSpec) -> Result<(), String> {
        let expect = match t.expect.as_str() {
            "no_match" => None,
            "allow" => {
                return Err(
                    "expect = \"allow\" is not used: the call may still be held or denied \
                            by another guardrail or the posture; write expect = \"no_match\""
                        .into(),
                );
            }
            other => Some(Effect::parse(other).ok_or_else(|| {
                format!(
                    "expect {other:?} must be no_match or an effect \
                     (deny, hold, narrow, throttle, redact, observe)"
                )
            })?),
        };
        let case = inline::Case::parse(t)?;
        let store = self.store(&case.store)?;
        let input = case.input();
        for (path, partitioned) in [("partitioned", true), ("reference", false)] {
            let o = self.run(&input, &store, partitioned);
            if let Some(m) = &o.invalid_input {
                return Err(format!("invalid input: {m}"));
            }
            if let Some(f) = o.errors.iter().find(|f| f.rule.as_str() == id) {
                return Err(format!("{path} path: the guardrail errored: {}", f.message));
            }
            let got = o
                .fired
                .iter()
                .find(|f| f.rule.as_str() == id)
                .map(|f| f.effect);
            if got != expect {
                return Err(format!(
                    "{path} path: expected {}, got {} (action {}, context {:?})",
                    t.expect,
                    got.map_or("no_match", Effect::as_str),
                    t.action,
                    t.context
                ));
            }
        }
        Ok(())
    }
}

fn outcome(
    action: ActionClass,
    fired: BTreeSet<String>,
    errors: BTreeMap<String, String>,
    invalid_input: Option<String>,
    meta: &BTreeMap<String, Meta>,
) -> PolicyOutcome {
    let fired: Vec<Fired> = fired
        .iter()
        .filter_map(|id| meta.get(id))
        .map(|m| Fired {
            rule: m.rule.clone(),
            effect: m.effect,
            obligations: m.obligations.clone(),
            reason: m.reason.clone(),
            corrective: m.corrective.clone(),
        })
        .collect();
    let errors: Vec<Fault> = errors
        .into_iter()
        .filter_map(|(id, message)| {
            meta.get(&id).map(|m| Fault {
                rule: m.rule.clone(),
                message,
            })
        })
        .collect();
    let strongest = fired.iter().map(|f| f.effect).max();
    let failed = invalid_input.is_some() || !errors.is_empty();
    let mut reasons = Vec::new();
    if failed {
        reasons.push(ReasonCode::PolicyError);
    }
    let verdict = match strongest {
        _ if failed => {
            if strongest == Some(Effect::Deny) {
                reasons.push(ReasonCode::PolicyDeny);
            }
            Verdict::Deny
        }
        Some(Effect::Deny) => {
            reasons.push(ReasonCode::PolicyDeny);
            Verdict::Deny
        }
        Some(Effect::Hold) => {
            reasons.push(ReasonCode::ApprovalRequired);
            Verdict::Hold
        }
        Some(Effect::Narrow | Effect::Throttle | Effect::Redact) => Verdict::AllowWithObligations,
        Some(Effect::Observe) | None => Verdict::Allow,
    };
    PolicyOutcome {
        verdict,
        reasons,
        fired,
        errors,
        invalid_input,
        action,
    }
}

mod inline {
    //! Inline `[[guardrail.test]]` cases → typed input.

    use super::*;

    pub(super) struct Case {
        action: ActionClass,
        agent: AgentRef,
        resource: ResourceRef,
        labels: BTreeSet<Label>,
        taint: BTreeSet<TaintFlag>,
        amount: Option<Money>,
        recipients_external: Option<i64>,
        counters: Counters,
        coverage_complete: bool,
        surface: Surface,
        mode: Mode,
        hour_utc: u8,
        risk_bp: u16,
        pub(super) store: StoreInput,
    }

    const TEST_AGENT: &str = "agt_00000000000070008000000000000000";

    fn strs(v: Option<&toml::Value>, key: &str) -> Result<Vec<String>, String> {
        match v {
            None => Ok(vec![]),
            Some(toml::Value::Array(a)) => a
                .iter()
                .map(|x| {
                    x.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("{key}: strings only"))
                })
                .collect(),
            Some(_) => Err(format!("{key} must be a list of strings")),
        }
    }

    fn int(t: &toml::Table, key: &str) -> Result<Option<i64>, String> {
        t.get(key)
            .map(|v| {
                v.as_integer()
                    .ok_or_else(|| format!("{key} must be an integer"))
            })
            .transpose()
    }

    fn text<'a>(t: &'a toml::Table, key: &str) -> Result<Option<&'a str>, String> {
        t.get(key)
            .map(|v| v.as_str().ok_or_else(|| format!("{key} must be a string")))
            .transpose()
    }

    fn check_keys(t: &toml::Table, allowed: &[&str], what: &str) -> Result<(), String> {
        match t.keys().find(|k| !allowed.contains(&k.as_str())) {
            Some(k) => Err(format!("{what}: unknown key {k:?}")),
            None => Ok(()),
        }
    }

    impl Case {
        pub(super) fn parse(t: &TestSpec) -> Result<Self, String> {
            let action = ActionClass::from_str(&t.action)
                .map_err(|_| format!("bad action {:?}", t.action))?;
            let c = &t.context;
            check_keys(
                c,
                &[
                    "labels",
                    "taint",
                    "amount",
                    "recipients_external",
                    "counters",
                    "coverage_complete",
                    "surface",
                    "mode",
                    "hour_utc",
                    "risk_bp",
                ],
                "context",
            )?;
            let labels = strs(c.get("labels"), "labels")?
                .iter()
                .map(|l| Label::from_str(l).map_err(|_| format!("bad label {l:?}")))
                .collect::<Result<_, _>>()?;
            let taint = strs(c.get("taint"), "taint")?
                .iter()
                .map(|x| match x.as_str() {
                    "untrusted_input" => Ok(TaintFlag::UntrustedInput),
                    "confidential_read" => Ok(TaintFlag::ConfidentialRead),
                    "external_contact" => Ok(TaintFlag::ExternalContact),
                    "financial_context" => Ok(TaintFlag::FinancialContext),
                    "injection_seen" => Ok(TaintFlag::InjectionSeen),
                    other => Err(format!("bad taint {other:?}")),
                })
                .collect::<Result<_, _>>()?;
            let amount = match c.get("amount") {
                None => None,
                Some(toml::Value::Table(a)) => {
                    check_keys(a, &["minor", "currency"], "amount")?;
                    Some(Money {
                        minor: int(a, "minor")?.ok_or("amount.minor is required")?,
                        currency: text(a, "currency")?
                            .ok_or("amount.currency is required")?
                            .to_owned(),
                    })
                }
                Some(_) => return Err("amount must be a table".into()),
            };
            let counters = match c.get("counters") {
                None => Counters::default(),
                Some(toml::Value::Table(k)) => {
                    check_keys(
                        k,
                        &["spend_24h_minor", "calls_1m", "external_sends_1h"],
                        "counters",
                    )?;
                    Counters {
                        spend_24h_minor: int(k, "spend_24h_minor")?,
                        calls_1m: int(k, "calls_1m")?,
                        external_sends_1h: int(k, "external_sends_1h")?,
                    }
                }
                Some(_) => return Err("counters must be a table".into()),
            };
            let surface = match text(c, "surface")?.unwrap_or("proxy") {
                "hook" => Surface::Hook {
                    tool: crate::contracts::request::HookTool::Unspecified,
                },
                "proxy" => Surface::Proxy,
                "mcp" => Surface::Mcp,
                "ci" => Surface::Ci,
                other => return Err(format!("bad surface {other:?}")),
            };
            let mode = match text(c, "mode")?.unwrap_or("server") {
                "laptop_dev" => Mode::LaptopDev,
                "managed" => Mode::Managed,
                "ci" => Mode::Ci,
                "server" => Mode::Server,
                other => return Err(format!("bad mode {other:?}")),
            };
            let hour_utc = u8::try_from(int(c, "hour_utc")?.unwrap_or(12))
                .map_err(|_| "hour_utc out of range")?;
            let risk_bp = int(c, "risk_bp")?.unwrap_or(0).clamp(0, 10_000);
            let risk_bp = u16::try_from(risk_bp).map_err(|_| "risk_bp out of range")?;
            let coverage_complete = match c.get("coverage_complete") {
                None => true,
                Some(v) => v.as_bool().ok_or("coverage_complete must be a bool")?,
            };

            let mut agent = AgentRef {
                id: AgentId::from_str(TEST_AGENT).map_err(|e| e.to_string())?,
                groups: vec![],
                owner: "test".into(),
                trust: TrustLevel::Standard,
                environment: "test".into(),
                containment: Level::Observe,
            };
            if let Some(a) = &t.agent {
                check_keys(
                    a,
                    &["groups", "owner", "trust", "environment", "containment"],
                    "agent",
                )?;
                agent.groups = strs(a.get("groups"), "groups")?;
                if let Some(o) = text(a, "owner")? {
                    o.clone_into(&mut agent.owner);
                }
                if let Some(e) = text(a, "environment")? {
                    e.clone_into(&mut agent.environment);
                }
                if let Some(tr) = text(a, "trust")? {
                    agent.trust = match tr {
                        "untrusted" => TrustLevel::Untrusted,
                        "standard" => TrustLevel::Standard,
                        "elevated" => TrustLevel::Elevated,
                        other => return Err(format!("bad trust {other:?}")),
                    };
                }
                if let Some(cn) = text(a, "containment")? {
                    agent.containment = match cn {
                        "observe" => Level::Observe,
                        "narrow" => Level::Narrow,
                        "throttle" => Level::Throttle,
                        "hold" => Level::Hold,
                        "suspend" => Level::Suspend,
                        "quarantine" => Level::Quarantine,
                        "killed" => Level::Killed,
                        "recovering" => Level::Recovering,
                        other => return Err(format!("bad containment {other:?}")),
                    };
                }
            }
            let resource = match &t.resource {
                None => ResourceRef::Generic("tool".into()),
                Some(r) => {
                    check_keys(r, &["vendor", "host", "repo", "kind"], "resource")?;
                    match (
                        text(r, "vendor")?,
                        text(r, "host")?,
                        text(r, "repo")?,
                        text(r, "kind")?,
                    ) {
                        (Some(v), None, None, None) => ResourceRef::Vendor(v.to_owned()),
                        (None, Some(h), None, None) => ResourceRef::Host(h.to_owned()),
                        (None, None, Some(r), None) => ResourceRef::Repo(r.to_owned()),
                        (None, None, None, Some(k)) => ResourceRef::Generic(k.to_owned()),
                        _ => {
                            return Err(
                                "resource needs exactly one of vendor, host, repo, kind".into()
                            );
                        }
                    }
                }
            };
            let mut store = StoreInput::default();
            for v in &t.vendors {
                check_keys(
                    v,
                    &["id", "approved", "country", "bank_changed_days_ago"],
                    "vendor",
                )?;
                store.vendors.push(Vendor {
                    id: text(v, "id")?.ok_or("vendor.id is required")?.to_owned(),
                    approved: v
                        .get("approved")
                        .and_then(toml::Value::as_bool)
                        .ok_or("vendor.approved is required")?,
                    country: text(v, "country")?.unwrap_or("").to_owned(),
                    bank_changed_days_ago: int(v, "bank_changed_days_ago")?.unwrap_or(0),
                });
            }
            for h in &t.hosts {
                check_keys(h, &["name", "approved", "internal"], "host")?;
                store.hosts.push(Host {
                    name: text(h, "name")?.ok_or("host.name is required")?.to_owned(),
                    approved: h
                        .get("approved")
                        .and_then(toml::Value::as_bool)
                        .ok_or("host.approved is required")?,
                    internal: h
                        .get("internal")
                        .and_then(toml::Value::as_bool)
                        .unwrap_or(false),
                });
            }
            Ok(Self {
                action,
                agent,
                resource,
                labels,
                taint,
                amount,
                recipients_external: int(c, "recipients_external")?,
                counters,
                coverage_complete,
                surface,
                mode,
                hour_utc,
                risk_bp,
                store,
            })
        }

        pub(super) fn input(&self) -> PolicyInput<'_> {
            PolicyInput {
                agent: &self.agent,
                action: &self.action,
                resource: &self.resource,
                labels: &self.labels,
                taint: &self.taint,
                amount: self.amount.clone(),
                recipients_external: self.recipients_external,
                counters: self.counters,
                coverage_complete: self.coverage_complete,
                surface: self.surface,
                mode: self.mode,
                hour_utc: self.hour_utc,
                risk_bp: self.risk_bp,
            }
        }
    }
}
