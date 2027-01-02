//! The engine facade and stage scheduler (doc 01 §12). `decide` is a pure,
//! total function of the bundle and the input.

pub mod response;

use std::collections::BTreeSet;
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::bundle::{Bundle, Posture, Profile};
use crate::containment;
use crate::contracts::approval::{ApprovalSpec, RedactedSummary, SodPolicy};
use crate::contracts::binding::CallBinding;
use crate::contracts::containment::Level;
use crate::contracts::decision::{
    BundleDigest, Corrective, Coverage, Decision, DecisionId, Finding, Obligation,
    ProposedTransition, Reason, ReasonCode, Severity, Skip, SkipReason, Stage, StageRun, Verdict,
};
use crate::contracts::input::DecisionInput;
use crate::contracts::primitives::{
    ActionClass, AgentId, ApprovalId, BoundedString, FieldPath, Label, RequestId, RuleId, Scope,
    TenantId, Timestamp, WireVersion,
};
use crate::contracts::request::Surface;
use crate::contracts::session::{AgentKey, Baseline, SessionState};
use crate::detect::{DetectInput, Phase};
use crate::extract::{self, Context, ExtractSpec, Fact, FactEntry, FactValue, Facts};
use crate::policy::{self, AgentRef, Effect, PolicyInput, ResourceRef};
use crate::session::{self, Call, Event, EventKind, Observed};

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;

/// The engine for one bundle. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Engine {
    bundle: Arc<Bundle>,
}

/// A decision and what `observe` needs afterwards.
#[derive(Debug, Clone, PartialEq)]
pub struct Decided {
    /// The decision.
    pub decision: Decision,
    /// Input for [`Engine::observe`].
    pub trace: Trace,
    /// For a hold: exceptions that would let this exact call through
    /// (`clampd approve --remember`, doc 10 §7.2). Each names one hold
    /// guardrail and one exemptable detector, and is listed only if the
    /// guardrail would not fire without that detector's labels.
    pub remember: Vec<ExceptionDraft>,
    /// A hold whose every reason is a guardrail with `@first("refuse")`:
    /// the hook refuses the first attempt with the hint and holds only the
    /// same call again (doc 24). A hold from posture, coverage, containment
    /// or any other guardrail is never refused first.
    pub refuse_first: bool,
    /// A refusal that stands in observe mode too: a detector marked
    /// `refused_in_observe` found something in a call that is not allowed
    /// (doc 16 N5). Only the refusal: a suspension it proposes is recorded
    /// as any other in observe mode.
    pub refused_in_observe: bool,
}

/// An exception the user may write for a held call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExceptionDraft {
    /// The guardrail it suppresses.
    pub guardrail: String,
    /// Its tier (`guard`, `watch`), when it is a tier guardrail: a CI
    /// exception names the tier (doc 11 §8.4).
    pub tier: Option<String>,
    /// The detector whose finding made it fire.
    pub detector: String,
    /// `(fact name, value)` pairs the detector matched, exactly; with
    /// `hashed`, each value is its `sha256:` hash instead.
    pub matches: Vec<(String, String)>,
    /// The detector finds secrets (a `secret.` label): the values are
    /// hashes, so an exception never stores the secret (doc 26 V2).
    pub hashed: bool,
}

/// What `observe` needs that the [`Decision`] does not carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// Request.
    pub request_id: RequestId,
    /// Tenant.
    pub tenant: TenantId,
    /// Agent.
    pub agent: AgentId,
    /// Surface.
    pub surface: Surface,
    /// The class evaluated (`unknown` for unmapped actions).
    pub action: ActionClass,
    /// Every label: detectors, sequences, anomalies.
    pub labels: BTreeSet<Label>,
    /// Risk input of the strongest finding.
    pub finding_risk_bp: u16,
    /// Containment level at decision time.
    pub containment: Level,
    /// A guardrail refused the call: `observe` records when, for the
    /// probing trigger (doc 21 §9).
    pub refusal: bool,
}

impl Engine {
    /// An engine for a compiled bundle.
    #[must_use]
    pub fn new(bundle: Bundle) -> Self {
        Self {
            bundle: Arc::new(bundle),
        }
    }

    /// The bundle digest.
    #[must_use]
    pub fn digest(&self) -> BundleDigest {
        self.bundle.digest
    }

    /// The bundle.
    #[must_use]
    pub fn bundle(&self) -> &Bundle {
        &self.bundle
    }

    /// Fold a decided call into the session and the agent's baseline.
    #[must_use]
    pub fn observe(
        &self,
        state: SessionState,
        baseline: Option<Baseline>,
        trace: &Trace,
        verdict: Verdict,
        at: Timestamp,
    ) -> Observed {
        let baseline = baseline.unwrap_or_else(|| {
            session::new_baseline(
                AgentKey {
                    tenant: trace.tenant,
                    agent: trace.agent,
                    surface: trace.surface,
                },
                at,
            )
        });
        let event = Event {
            request_id: trace.request_id,
            kind: EventKind::Call(verdict),
            action: &trace.action,
            labels: &trace.labels,
            at,
            finding_risk_bp: trace.finding_risk_bp,
            containment: trace.containment,
        };
        let mut observed = session::observe(
            state,
            baseline,
            &event,
            &self.bundle.session,
            &self.bundle.profile.session,
        );
        if trace.refusal {
            let refused = &mut observed.state.refused;
            refused.push(at);
            if refused.len() > containment::MAX_REFUSED {
                let excess = refused.len() - containment::MAX_REFUSED;
                refused.drain(..excess);
            }
        }
        observed
    }

    /// Decide one call.
    #[must_use]
    pub fn decide(&self, input: &DecisionInput) -> Decided {
        let b = &*self.bundle;
        let req = &input.request;
        let action = b.taxonomy.resolve(&req.action);
        let level = input.containment.level.effective();
        let mut trace = Trace {
            request_id: req.id,
            tenant: input.principal.tenant,
            agent: input.principal.agent,
            surface: req.surface,
            action: action.clone(),
            labels: BTreeSet::new(),
            finding_risk_bp: 0,
            containment: level,
            refusal: false,
        };
        let mut out = Building::new(self, input);

        // 0–2: platform invariants; a failure short-circuits.
        let invariant = validate(input)
            .err()
            .or_else(|| level.blocks_all_calls().then(|| contained(level)))
            .or_else(|| {
                (b.profile.scopes_enforce && !scopes_cover(input, &action)).then(|| Deny {
                    code: ReasonCode::ScopeDenied,
                    key: "invariant.scope".into(),
                    hint: format!("This agent has no scope for {action}. Ask for the scope or use another tool."),
                })
            });
        out.stage(Stage::Invariants, 3);
        if let Some(d) = invariant {
            out.add(Posture::Deny, d.code, d.key, Some(d.hint));
            for s in [
                Stage::Extract,
                Stage::Detect,
                Stage::Session,
                Stage::Guardrails,
            ] {
                out.skip(s, SkipReason::ShortCircuit, None);
            }
            return Decided {
                decision: out.finish(&action, Vec::new(), Vec::new()).decision,
                trace,
                remember: Vec::new(),
                refuse_first: false,
                refused_in_observe: false,
            };
        }

        // 3: extract.
        let facts = facts(
            b.extractors.for_call(req.tool.name.as_str(), &action),
            input,
            &b.profile,
        );
        out.stage(
            Stage::Extract,
            u32::try_from(facts.entries.len()).unwrap_or(u32::MAX),
        );
        for r in &facts.skipped {
            out.skip(Stage::Extract, *r, None);
        }
        for f in &facts.failures {
            out.skip(Stage::Extract, SkipReason::Unsupported, field(&f.source));
        }

        // 4: detect.
        let programs = facts.programs();
        let detection = b.detectors.detect(
            &DetectInput {
                action: &action,
                phase: Phase::Request,
                limits: b.profile.normalize,
                programs: &programs,
            },
            &facts,
        );
        out.stage(
            Stage::Detect,
            u32::try_from(detection.findings.len()).unwrap_or(u32::MAX),
        );
        for r in &detection.skipped {
            out.skip(Stage::Normalize, *r, None);
        }
        let mut labels: BTreeSet<Label> = detection
            .findings
            .iter()
            .flat_map(|f| f.labels.iter().cloned())
            .collect();
        trace.finding_risk_bp = session::finding_risk_bp(&detection.findings);

        // 5: session.
        let view = session::assess(
            &input.session,
            input.baseline.as_ref(),
            &Call {
                action: &action,
                labels: &labels,
                at: input.now,
            },
            &b.session,
            &b.profile.session,
        );
        out.stage(
            Stage::Session,
            u32::try_from(view.labels.len()).unwrap_or(u32::MAX),
        );
        labels.extend(view.labels.iter().cloned());

        // 6: guardrails.
        let agent = AgentRef {
            id: input.principal.agent,
            groups: input
                .agent
                .groups
                .iter()
                .map(|g| g.as_str().to_owned())
                .collect(),
            owner: input.agent.owner.as_str().to_owned(),
            trust: input.principal.trust,
            environment: input.agent.environment.as_str().to_owned(),
            containment: level,
        };
        let resource = resource(input, &action, &facts);
        let complete = out.complete();
        let evaluate = |labels: &BTreeSet<Label>| {
            b.guardrails.evaluate(
                &PolicyInput {
                    agent: &agent,
                    action: &action,
                    resource: &resource,
                    labels,
                    taint: &view.taint,
                    amount: None,
                    recipients_external: None,
                    counters: input.counters,
                    coverage_complete: complete,
                    surface: req.surface,
                    mode: b.profile.mode,
                    hour_utc: u8::try_from(input.now.0.rem_euclid(DAY_MS) / HOUR_MS).unwrap_or(0),
                    risk_bp: view.risk_bp,
                },
                &b.store,
            )
        };
        let outcome = evaluate(&labels);

        // 6b: exceptions (doc 10 §7.2.1, OI-58). An exception drops one
        // hold-or-weaker guardrail only if it would not fire without its
        // detector's labels; nothing else changes.
        let mut excepted: Vec<(String, String)> = Vec::new();
        for e in b.exceptions.active(req.tool.name.as_str(), input.now.0) {
            let fired = outcome
                .fired
                .iter()
                // A tier exception may name the unattended guard guardrail,
                // which denies (doc 11 §8.4); the compiler allows no other.
                .any(|f| {
                    f.rule.as_str() == e.guardrail && (f.effect != Effect::Deny || e.tier.is_some())
                });
            let found = detection
                .findings
                .iter()
                .any(|f| f.detector.as_str() == e.detector && f.exemptable);
            if !fired
                || !found
                || excepted.iter().any(|(g, _)| *g == e.guardrail)
                || !e.matches(&facts)
            {
                continue;
            }
            let mut without: BTreeSet<Label> = detection
                .findings
                .iter()
                .filter(|f| f.detector.as_str() != e.detector)
                .flat_map(|f| f.labels.iter().cloned())
                .collect();
            without.extend(view.labels.iter().cloned());
            let again = evaluate(&without);
            if !again.fired.iter().any(|f| f.rule.as_str() == e.guardrail) {
                excepted.push((e.guardrail.clone(), e.id.clone()));
            }
        }

        // Drafts for `--remember`: for guardrails that hold this call, and
        // for the guard and watch tiers' denies when nothing else denies it
        // (a CI maintainer's `tier` exception, doc 11 §8.3).
        let tier_of = |rule: &str| {
            crate::bundle::Tiers::GUARDRAILS
                .iter()
                .find(|(t, ids)| *t != "block" && ids.contains(&rule))
                .map(|(t, _)| (*t).to_owned())
        };
        let left = |f: &&crate::policy::Fired| !excepted.iter().any(|(g, _)| g == f.rule.as_str());
        let only_tier_denies = outcome
            .fired
            .iter()
            .filter(left)
            .filter(|f| f.effect == Effect::Deny)
            .all(|f| tier_of(f.rule.as_str()).is_some());
        let mut remember = Vec::new();
        for f in outcome.fired.iter().filter(left).filter(|f| {
            f.effect == Effect::Hold
                || (f.effect == Effect::Deny
                    && only_tier_denies
                    && tier_of(f.rule.as_str()).is_some())
        }) {
            for d in detection.findings.iter().filter(|d| d.exemptable) {
                let mut without: BTreeSet<Label> = detection
                    .findings
                    .iter()
                    .filter(|x| x.detector != d.detector)
                    .flat_map(|x| x.labels.iter().cloned())
                    .collect();
                without.extend(view.labels.iter().cloned());
                if evaluate(&without).fired.iter().any(|g| g.rule == f.rule) {
                    continue;
                }
                let hashed = d.labels.iter().any(|l| l.as_str().starts_with("secret."));
                let mut matches: Vec<(String, String)> = Vec::new();
                for hit in &d.hits {
                    for e in facts
                        .entries
                        .iter()
                        .filter(|e| e.fact == hit.fact && e.source == hit.source)
                    {
                        if let FactValue::Str(v) = &e.value {
                            let name = e.fact.name();
                            let name = name.strip_suffix("[*]").unwrap_or(name);
                            let v = if hashed {
                                crate::bundle::exceptions::value_hash(v)
                            } else {
                                v.clone()
                            };
                            let m = (name.to_owned(), v);
                            if !matches.contains(&m) {
                                matches.push(m);
                            }
                        }
                    }
                }
                if !matches.is_empty() {
                    remember.push(ExceptionDraft {
                        guardrail: f.rule.as_str().to_owned(),
                        tier: tier_of(f.rule.as_str()),
                        detector: d.detector.as_str().to_owned(),
                        matches,
                        hashed,
                    });
                }
            }
        }
        out.stage(
            Stage::Guardrails,
            u32::try_from(outcome.fired.len() + outcome.errors.len()).unwrap_or(u32::MAX),
        );

        // 7: combine.
        // Probing and runaway judge the agent's own calls: the proxy's
        // connections come from every process of the job (package managers,
        // build tools), whose refusals and bursts are not the agent's.
        let cfg = &b.profile.containment;
        let agent_call = req.surface != Surface::Proxy;
        let runaway = cfg.runaway
            && agent_call
            && view
                .anomalies
                .iter()
                .any(|a| a.kind == session::AnomalyKind::Velocity && a.severity == Severity::High);
        if runaway {
            out.add(
                Posture::Deny,
                ReasonCode::Contained,
                "containment.runaway".into(),
                Some("Tool calls are coming far faster than this session's normal rate. Stop and tell the user what you were doing.".into()),
            );
        }
        let mut obligations = Vec::new();
        if level == Level::Hold && b.profile.is_sensitive(&action) {
            out.add(
                Posture::Hold,
                ReasonCode::Contained,
                "containment.hold".into(),
                Some("This agent is on hold: sensitive actions need an approval.".into()),
            );
        }
        if level == Level::Narrow
            && let Some(cap) = &input.containment.scope_cap
        {
            obligations.push(Obligation::NarrowScope {
                scopes: cap.clone(),
            });
        }
        if level == Level::Throttle
            && let Some(rate) = input.containment.rate
        {
            obligations.push(Obligation::Throttle { rate });
        }
        let mut approval = None;
        for e in &outcome.errors {
            out.add(
                Posture::Deny,
                ReasonCode::PolicyError,
                format!("policy.{}", e.rule),
                None,
            );
        }
        if outcome.invalid_input.is_some() {
            out.add(
                Posture::Deny,
                ReasonCode::PolicyError,
                "policy.invalid_input".into(),
                None,
            );
        }
        for (_, id) in &excepted {
            out.add(
                Posture::Allow,
                ReasonCode::ExceptionApplied,
                format!("exception.{id}"),
                None,
            );
        }
        for f in outcome
            .fired
            .iter()
            .filter(|f| !excepted.iter().any(|(g, _)| g == f.rule.as_str()))
        {
            let key = format!("policy.{}", f.rule);
            match f.effect {
                Effect::Deny => out.add(
                    Posture::Deny,
                    ReasonCode::PolicyDeny,
                    key,
                    f.corrective.clone(),
                ),
                Effect::Hold => out.add(
                    Posture::Hold,
                    ReasonCode::ApprovalRequired,
                    key,
                    f.corrective.clone(),
                ),
                Effect::Throttle => out.add(
                    Posture::Allow,
                    ReasonCode::RateLimited,
                    key,
                    f.corrective.clone(),
                ),
                Effect::Narrow | Effect::Redact | Effect::Observe => {}
            }
            for o in &f.obligations {
                match o {
                    policy::Obligation::Approval {
                        group,
                        sod,
                        expires_ms,
                        ..
                    } => {
                        approval.get_or_insert((group.clone(), *sod, *expires_ms));
                    }
                    policy::Obligation::Throttle(rate) => {
                        obligations.push(Obligation::Throttle { rate: *rate })
                    }
                    policy::Obligation::Narrow(remove) => {
                        obligations.push(Obligation::NarrowScope {
                            scopes: remaining(&input.principal.granted_scopes, remove),
                        })
                    }
                    policy::Obligation::Redact(fields) => {
                        obligations.push(Obligation::Redact {
                            fields: fields.clone(),
                        });
                    }
                }
            }
        }
        match b.profile.posture_for(&action) {
            Posture::Allow => {}
            Posture::Hold => out.add(Posture::Hold, ReasonCode::ApprovalRequired, format!("posture.{action}"), None),
            Posture::Deny => out.add(
                Posture::Deny,
                ReasonCode::PostureDeny,
                format!("posture.{action}"),
                Some(format!("{action} is not allowed in this profile. Use an allowed tool or ask an operator.")),
            ),
        }
        if !complete {
            let p = if b.profile.is_sensitive(&action) {
                b.profile.coverage_sensitive
            } else {
                b.profile.coverage_other
            };
            if p != Posture::Allow {
                out.add(p, ReasonCode::CoverageIncomplete, "coverage.incomplete".into(), Some(
                    "The call could not be inspected completely. Send smaller or simpler arguments.".into(),
                ));
            }
        }
        if out.correctives_missing() {
            let hint = detection
                .findings
                .iter()
                .find_map(|f| b.detectors.corrective(&f.detector).map(|c| c.hint.clone()));
            out.fill_corrective(hint);
        }
        if out.correctives_missing() {
            let generic = match out.verdict_posture() {
                Posture::Hold => {
                    "This call needs a human approval. It runs once approved; do not retry it with other arguments."
                }
                _ => {
                    "This call is blocked by policy. Do not retry it with other arguments; explain to the user what you were trying to do."
                }
            };
            out.fill_corrective(Some(generic.to_owned()));
        }
        dedup(&mut obligations);
        let first_refuse: Vec<String> = outcome
            .fired
            .iter()
            .filter(left)
            .filter(|f| {
                f.obligations.iter().any(|o| {
                    matches!(
                        o,
                        policy::Obligation::Approval {
                            first_refuse: true,
                            ..
                        }
                    )
                })
            })
            .map(|f| format!("policy.{}", f.rule))
            .collect();
        let refuse_first = out.verdict_posture() == Posture::Hold
            && out.holds().all(|k| first_refuse.iter().any(|r| r == k));
        let findings = detection.findings.iter().map(finding).collect();
        trace.labels = labels;
        let mut decision = out
            .finish(&action, obligations, findings)
            .with_approval(approval, input, &action, b);
        trace.refusal = agent_call
            && decision.verdict == Verdict::Deny
            && decision
                .reasons
                .iter()
                .any(|r| r.code == ReasonCode::PolicyDeny);
        decision.transition = transition(
            &decision,
            &input.session.refused,
            input.now,
            runaway,
            cfg,
            trace.refusal,
        );
        // Drafts are kept for a hold, and for a deny only when nothing but a
        // guard or watch tier guardrail denies it (doc 11 §8.3): any other
        // reason (block, posture, taint, containment, errors) means no
        // exception would release the call.
        let tier_deny_only = decision.verdict == Verdict::Deny
            && decision.reasons.iter().all(|r| match r.code {
                ReasonCode::ApprovalRequired | ReasonCode::ExceptionApplied => true,
                ReasonCode::PolicyDeny => r
                    .message_key
                    .as_str()
                    .strip_prefix("policy.")
                    .and_then(tier_of)
                    .is_some(),
                _ => false,
            });
        if decision.verdict != Verdict::Hold && !tier_deny_only {
            remember.clear();
        }
        let refused_in_observe = decision.verdict.effective() != Verdict::Allow
            && detection.findings.iter().any(|f| f.refused_in_observe);
        Decided {
            decision,
            trace,
            remember,
            refuse_first,
            refused_in_observe,
        }
    }
}

/// The suspension a refused call triggers, if any (doc 21 §4): an attack
/// rule's refusal, the session's runaway rate, or the n-th guardrail
/// refusal within the window. A hold never suspends: the user is asked.
fn transition(
    d: &Decision,
    refused: &[Timestamp],
    now: Timestamp,
    runaway: bool,
    cfg: &containment::ContainmentConfig,
    refusal: bool,
) -> Option<ProposedTransition> {
    if d.verdict != Verdict::Deny {
        return None;
    }
    let attack = d.reasons.iter().find_map(|r| {
        let rule = r.message_key.as_str().strip_prefix("policy.")?;
        (r.code == ReasonCode::PolicyDeny
            && cfg.suspend_on.iter().any(|p| containment::covers(p, rule)))
        .then_some(rule)
    });
    let probing = cfg.probing.is_some_and(|p| {
        refusal && containment::refusals_with(refused, now, p.within) >= usize::from(p.refusals)
    });
    let trigger = attack
        .or(runaway.then_some(containment::RUNAWAY))
        .or(probing.then_some(containment::PROBING))?;
    Some(ProposedTransition {
        to: Level::Suspend,
        trigger: trigger.parse::<RuleId>().ok()?,
        subtree: false,
        duration: None,
    })
}

struct Deny {
    code: ReasonCode,
    key: String,
    hint: String,
}

fn contained(level: Level) -> Deny {
    Deny {
        code: ReasonCode::Contained,
        key: format!("containment.{}", level_name(level)),
        hint: "This agent is contained and cannot run tools. Ask an operator to review it.".into(),
    }
}

fn level_name(level: Level) -> &'static str {
    match level {
        Level::Observe => "observe",
        Level::Narrow => "narrow",
        Level::Throttle => "throttle",
        Level::Hold => "hold",
        Level::Suspend => "suspend",
        Level::Quarantine => "quarantine",
        Level::Killed => "killed",
        Level::Recovering => "recovering",
        Level::Unspecified => "unspecified",
    }
}

/// Stage 0: the input is consistent with itself.
fn validate(input: &DecisionInput) -> Result<(), Deny> {
    let bad = |what: &str| Deny {
        code: ReasonCode::InputInvalid,
        key: format!("invariant.input.{what}"),
        hint: "The request is inconsistent and was refused.".into(),
    };
    let p = &input.principal;
    if input.containment.key.tenant != p.tenant || input.containment.key.agent != p.agent {
        return Err(bad("containment"));
    }
    if input.session.key.tenant != p.tenant || input.session.key.agent != p.agent {
        return Err(bad("session"));
    }
    if let Some(bl) = &input.baseline
        && (bl.key.tenant != p.tenant || bl.key.agent != p.agent)
    {
        return Err(bad("baseline"));
    }
    let req = &input.request;
    let tool_id = match &req.target {
        Some(t) => format!("{} {}", t.method.as_str(), t.path_template.as_str()),
        None => req.tool.name.as_str().to_owned(),
    };
    if CallBinding::compute(&tool_id, &req.args).is_err() {
        return Err(Deny {
            code: ReasonCode::BindingUnrepresentable,
            key: "invariant.binding.unrepresentable".into(),
            hint: "The arguments have no exact canonical form (for example a number too large to represent).".into(),
        });
    }
    if !req.binding.matches(&tool_id, &req.args) {
        return Err(Deny {
            code: ReasonCode::BindingMismatch,
            key: "invariant.binding.mismatch".into(),
            hint: "The call does not match its binding.".into(),
        });
    }
    let chain = &p.chain;
    let mut expect = chain.root;
    for hop in &chain.hops {
        if hop.parent != expect || hop.iat > input.now || hop.exp <= input.now {
            return Err(Deny {
                code: ReasonCode::DelegationInvalid,
                key: "invariant.delegation".into(),
                hint: "The delegation chain is broken or expired. Ask the parent agent to delegate again.".into(),
            });
        }
        expect = hop.child;
    }
    if expect != p.agent {
        return Err(Deny {
            code: ReasonCode::DelegationInvalid,
            key: "invariant.delegation".into(),
            hint: "The delegation chain does not end at this agent.".into(),
        });
    }
    Ok(())
}

/// A scope covers an action class the way taxonomy groups do: `*`, the
/// class itself, an ancestor, or `ancestor.*`. Resource-qualified scopes
/// (`a:b`) cover nothing yet.
fn scope_covers(scope: &Scope, action: &ActionClass) -> bool {
    let s = scope.as_str();
    let a = action.as_str();
    if s.contains(':') {
        return false;
    }
    if s == "*" || s == a {
        return true;
    }
    let base = s.strip_suffix(".*").unwrap_or(s);
    a.strip_prefix(base)
        .is_some_and(|rest| rest.starts_with('.'))
}

/// Stage 2: granted ∩ every hop ∩ containment cap covers the action.
fn scopes_cover(input: &DecisionInput, action: &ActionClass) -> bool {
    let any = |list: &[Scope]| list.iter().any(|s| scope_covers(s, action));
    any(&input.principal.granted_scopes)
        && input.principal.chain.hops.iter().all(|h| any(&h.scopes))
        && input
            .containment
            .scope_cap
            .as_ref()
            .is_none_or(|cap| any(cap))
}

/// Granted scopes minus those a narrow obligation removes.
fn remaining(granted: &[Scope], remove: &[Scope]) -> Vec<Scope> {
    granted
        .iter()
        .filter(|g| {
            !remove.iter().any(|r| {
                let (g, r) = (g.as_str(), r.as_str());
                g == r
                    || g.strip_prefix(r)
                        .is_some_and(|rest| rest.starts_with(['.', ':']))
            })
        })
        .cloned()
        .collect()
}

/// Stage 3: facts from the bound arguments, plus the request's text fields.
fn facts(spec: Option<&ExtractSpec>, input: &DecisionInput, profile: &Profile) -> Facts {
    let empty = ExtractSpec::default();
    let w = &input.workspace;
    let extra: Vec<&str> = w
        .extra_roots
        .iter()
        .take(8)
        .map(BoundedString::as_str)
        .collect();
    let links: Vec<(String, String)> = input
        .request
        .text_fields
        .iter()
        .filter_map(|t| {
            let link = t.path.as_str().strip_prefix(extract::FS_LINK)?;
            Some((link.to_owned(), t.text.clone()))
        })
        .collect();
    let control: Vec<String> = input
        .request
        .text_fields
        .iter()
        .filter_map(|t| t.path.as_str().strip_prefix(extract::FS_CONTROL))
        .filter(|c| c.starts_with('/'))
        .map(str::to_owned)
        .collect();
    let ctx = Context {
        cwd: w.cwd.as_ref().map(BoundedString::as_str),
        home: w.home.as_ref().map(BoundedString::as_str),
        workspace: w.root.as_ref().map(BoundedString::as_str),
        extra_roots: &extra,
        links: &links,
        control: &control,
    };
    let mut facts = extract::extract(
        spec.unwrap_or(&empty),
        &input.request.args,
        &ctx,
        &profile.extract,
    );
    // Each script is parsed with the variables its caller gives it (OI-156).
    let mut envs = extract::ScriptEnvs::default();
    envs.add(&facts);
    for t in &input.request.text_fields {
        let path = t.path.as_str();
        if path.starts_with(extract::FS_LINK) || path.starts_with(extract::FS_CONTROL) {
            continue;
        }
        let script = path
            .strip_prefix(extract::SCRIPT_SHELL)
            .map(|p| (true, p))
            .or_else(|| path.strip_prefix(extract::SCRIPT_CODE).map(|p| (false, p)));
        if let Some((shell, file)) = script {
            for env in envs.of(file) {
                let mut s = extract::script_with_env(shell, file, &t.text, &ctx, &env);
                envs.add(&s);
                facts.entries.append(&mut s.entries);
                facts.failures.append(&mut s.failures);
                for r in s.skipped {
                    if !facts.skipped.contains(&r) {
                        facts.skipped.push(r);
                    }
                }
            }
            continue;
        }
        facts.entries.push(FactEntry {
            fact: Fact::of_text_field(t.path.as_str()),
            value: FactValue::Str(t.text.clone()),
            source: t.path.as_str().to_owned(),
        });
    }
    if envs.overflow && !facts.skipped.contains(&SkipReason::BudgetExhausted) {
        facts.skipped.push(SkipReason::BudgetExhausted);
    }
    facts
}

/// The resource guardrails see: the target host or first URL host, else
/// the action group.
fn resource(input: &DecisionInput, action: &ActionClass, facts: &Facts) -> ResourceRef {
    if let Some(t) = &input.request.target {
        return ResourceRef::Host(t.host.as_str().to_ascii_lowercase());
    }
    if let Some(h) = facts.values(Fact::UrlHost).find_map(FactValue::as_str) {
        return ResourceRef::Host(h.to_ascii_lowercase());
    }
    let a = action.as_str();
    ResourceRef::Generic(a.split('.').next().unwrap_or(a).to_owned())
}

fn field(s: &str) -> Option<FieldPath> {
    Some(FieldPath::truncated(s))
}

fn finding(f: &crate::detect::Finding) -> Finding {
    let hit = f.hits.first();
    Finding {
        rule: f.detector.clone(),
        severity: f.severity,
        field: FieldPath::truncated(hit.map_or("", |h| h.source.as_str())),
        via: hit.map(|h| h.via.clone()).unwrap_or_default(),
        labels: f.labels.clone(),
    }
}

fn dedup<T: PartialEq + Clone>(v: &mut Vec<T>) {
    let mut out: Vec<T> = Vec::with_capacity(v.len());
    for x in v.drain(..) {
        if !out.contains(&x) {
            out.push(x);
        }
    }
    *v = out;
}

/// The decision being assembled.
struct Building<'a> {
    engine: &'a Engine,
    input: &'a DecisionInput,
    reasons: Vec<(Posture, usize, Reason)>,
    stages: Vec<StageRun>,
    skipped: Vec<Skip>,
}

impl<'a> Building<'a> {
    fn new(engine: &'a Engine, input: &'a DecisionInput) -> Self {
        Self {
            engine,
            input,
            reasons: Vec::new(),
            stages: Vec::new(),
            skipped: Vec::new(),
        }
    }

    fn stage(&mut self, stage: Stage, steps: u32) {
        self.stages.push(StageRun { stage, steps });
    }

    fn skip(&mut self, stage: Stage, reason: SkipReason, field: Option<FieldPath>) {
        let s = Skip {
            stage,
            reason,
            field,
        };
        if !self.skipped.contains(&s) {
            self.skipped.push(s);
        }
    }

    /// Coverage is complete unless something other than a short circuit was skipped.
    fn complete(&self) -> bool {
        self.skipped
            .iter()
            .all(|s| s.reason == SkipReason::ShortCircuit)
    }

    fn add(&mut self, severity: Posture, code: ReasonCode, key: String, hint: Option<String>) {
        let key = BoundedString::truncated(&key);
        if self
            .reasons
            .iter()
            .any(|(_, _, r)| r.code == code && r.message_key == key)
        {
            return;
        }
        let corrective = hint.map(|h| Corrective {
            message: BoundedString::truncated(&h),
        });
        let order = self.reasons.len();
        self.reasons.push((
            severity,
            order,
            Reason {
                code,
                message_key: key,
                corrective,
            },
        ));
    }

    fn verdict_posture(&self) -> Posture {
        self.reasons
            .iter()
            .map(|(p, _, _)| *p)
            .max()
            .unwrap_or(Posture::Allow)
    }

    /// The keys of the reasons that hold the call.
    fn holds(&self) -> impl Iterator<Item = &str> {
        self.reasons
            .iter()
            .filter(|(p, _, _)| *p == Posture::Hold)
            .map(|(_, _, r)| r.message_key.as_str())
    }

    fn correctives_missing(&self) -> bool {
        let top = self.verdict_posture();
        top != Posture::Allow
            && self
                .reasons
                .iter()
                .filter(|(p, _, _)| *p == top)
                .all(|(_, _, r)| r.corrective.is_none())
    }

    fn fill_corrective(&mut self, hint: Option<String>) {
        let top = self.verdict_posture();
        if let (Some(h), Some((_, _, r))) =
            (hint, self.reasons.iter_mut().find(|(p, _, _)| *p == top))
        {
            r.corrective = Some(Corrective {
                message: BoundedString::truncated(&h),
            });
        }
    }

    fn finish(
        mut self,
        _action: &ActionClass,
        obligations: Vec<Obligation>,
        findings: Vec<Finding>,
    ) -> Partial {
        let top = self.verdict_posture();
        let verdict = match top {
            Posture::Deny => Verdict::Deny,
            Posture::Hold => Verdict::Hold,
            Posture::Allow if !obligations.is_empty() => Verdict::AllowWithObligations,
            Posture::Allow => Verdict::Allow,
        };
        // Strongest first, then in the order the sources were consulted.
        self.reasons
            .sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let complete = self.complete();
        let input = self.input;
        let digest = self.engine.digest();
        let id = decision_id(&digest, input);
        Partial {
            decision: Decision {
                v: WireVersion::default(),
                id,
                verdict,
                obligations: if verdict == Verdict::Deny {
                    Vec::new()
                } else {
                    obligations
                },
                findings,
                coverage: Coverage {
                    complete,
                    stages: self.stages,
                    skipped: self.skipped,
                },
                reasons: self.reasons.into_iter().map(|(_, _, r)| r).collect(),
                epoch: input.containment.epoch,
                bundle: digest,
                transition: None,
                mode: self.engine.bundle.profile.enforce,
            },
        }
    }
}

/// A decision before its approval obligation is attached.
struct Partial {
    decision: Decision,
}

impl Partial {
    fn with_approval(
        self,
        approval: Option<(String, bool, Option<u64>)>,
        input: &DecisionInput,
        action: &ActionClass,
        bundle: &Bundle,
    ) -> Decision {
        let mut d = self.decision;
        if d.verdict != Verdict::Hold {
            return d;
        }
        let p = &bundle.profile;
        let (group, sod, expires) =
            approval.unwrap_or((p.approval_group.clone(), p.approval_sod, None));
        let expires = expires.unwrap_or(p.approval_expires.0);
        let req = &input.request;
        let Some(id) = approval_id(&d.id, input.now) else {
            // Unreachable (the version bits are set); fail closed, never panic.
            d.verdict = Verdict::Deny;
            d.obligations.clear();
            d.reasons.insert(
                0,
                Reason {
                    code: ReasonCode::EngineError,
                    message_key: BoundedString::truncated("engine.approval_id"),
                    corrective: None,
                },
            );
            return d;
        };
        let spec = ApprovalSpec {
            v: WireVersion::default(),
            id,
            tenant: input.principal.tenant,
            agent: input.principal.agent,
            binding: req.binding,
            epoch: input.containment.epoch,
            action: action.clone(),
            summary: RedactedSummary {
                title: BoundedString::truncated(&format!("{} ({action})", req.tool.name.as_str())),
                lines: Vec::new(),
            },
            reasons: d.reasons.iter().map(|r| r.code).collect(),
            requested_at: input.now,
            expires_at: Timestamp(
                input
                    .now
                    .0
                    .saturating_add(i64::try_from(expires).unwrap_or(i64::MAX)),
            ),
            sod: SodPolicy {
                allow_owner: !sod,
                approvers: 1,
            },
            group: BoundedString::truncated(&group),
        };
        d.obligations.insert(
            0,
            Obligation::RequireApproval {
                spec: Box::new(spec),
            },
        );
        d
    }
}

/// `SHA-256(framed: digest, binding, tenant, agent, epoch, nonce)`.
fn decision_id(digest: &BundleDigest, input: &DecisionInput) -> DecisionId {
    let mut h = Sha256::new();
    h.update(b"clampd/decision/v1\0");
    let binding = input.request.binding.to_string();
    for field in [
        &digest.0[..],
        binding.as_bytes(),
        &input.principal.tenant.as_bytes()[..],
        &input.principal.agent.as_bytes()[..],
        &input.containment.epoch.get().to_be_bytes(),
        &input.nonce.0[..],
    ] {
        h.update((field.len() as u64).to_be_bytes());
        h.update(field);
    }
    DecisionId(h.finalize().into())
}

/// A UUIDv7 for the approval: decision time, then bits of the decision id.
fn approval_id(id: &DecisionId, now: Timestamp) -> Option<ApprovalId> {
    let mut b = [0u8; 16];
    let ms = u64::try_from(now.0).unwrap_or(0).to_be_bytes();
    for (dst, src) in b.iter_mut().zip(ms.iter().skip(2)) {
        *dst = *src;
    }
    for (dst, src) in b.iter_mut().skip(6).zip(id.0.iter()) {
        *dst = *src;
    }
    if let Some(v) = b.get_mut(6) {
        *v = (*v & 0x0f) | 0x70;
    }
    if let Some(v) = b.get_mut(8) {
        *v = (*v & 0x3f) | 0x80;
    }
    ApprovalId::from_bytes(b).ok()
}
