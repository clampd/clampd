//! A compiled bundle: everything `decide` needs, compiled once (doc 01 §12.1).

pub mod exceptions;
mod extractors;
mod lists;
mod manifest;
mod profile;
mod tools;

use sha2::{Digest, Sha256};

use crate::contracts::decision::BundleDigest;
use crate::contracts::primitives::Sha256Digest;
use std::collections::BTreeSet;

use crate::detect::{self, DetectorSet};
use crate::pack::{CompileError, CompileWarning, Source, Strictness};
use crate::policy::{self, EntityStore, Guardrails, PolicyOptions, Taxonomy};
use crate::session::{self, SessionRules};

pub use exceptions::{Exception, Exceptions};
pub use extractors::Extractors;
pub use manifest::{ENGINE_VERSION, Manifest, PackStatus};
pub use profile::{LIMIT_RANGES, Posture, Profile, Tiers, masking};
pub use tools::{CLIENTS, ToolMap};

use crate::contracts::primitives::ActionClass;
use std::str::FromStr;

/// The text of a bundle, by kind. Names are only for messages and the digest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleSources {
    /// `pack.toml` of each pack.
    pub manifests: Vec<Source>,
    /// Classes added to the embedded taxonomy.
    pub taxonomy: Vec<Source>,
    /// `[[tool]]` maps.
    pub tools: Vec<Source>,
    /// `profile.toml`; required.
    pub profile: Option<Source>,
    /// `[[extractor]]` files.
    pub extractors: Vec<Source>,
    /// `[[detector]]` files.
    pub detectors: Vec<Source>,
    /// `[[guardrail]]` files.
    pub guardrails: Vec<Source>,
    /// `[[vendor]]` / `[[host]]` / `[[repo]]` / `[[host_list]]` /
    /// `[[name_list]]` files.
    pub lists: Vec<Source>,
    /// `lists/*.txt`: the entries a `[[name_list]]` names with `file`, one
    /// per line, plain text so a call that reads no list parses none.
    pub names: Vec<Source>,
    /// `[[taint]]` / `[[sequence]]` files.
    pub session: Vec<Source>,
    /// `[[exception]]` files (doc 10 §7.2): the user's and a trusted
    /// repository's, not part of any pack.
    pub exceptions: Vec<Source>,
}

impl BundleSources {
    /// Sources with just a profile.
    #[must_use]
    pub fn with_profile(profile: Source) -> Self {
        Self {
            profile: Some(profile),
            ..Self::default()
        }
    }

    /// Add one pack, given as `(path, text)` pairs relative to the pack
    /// directory (doc 08 §2). Source names become `<pack id>/<path>`.
    /// `fixtures/` and Markdown files are not part of a bundle and are
    /// skipped; any other unknown file is an error.
    pub fn add_pack(&mut self, files: &[(&str, &str)]) -> Result<(), Vec<CompileError>> {
        let err = |path: &str, message: String| CompileError {
            source: path.to_owned(),
            rule: None,
            message,
        };
        let Some((_, manifest)) = files.iter().find(|(p, _)| *p == "pack.toml") else {
            return Err(vec![err("pack.toml", "a pack needs a pack.toml".into())]);
        };
        let id = manifest::parse(manifest, ENGINE_VERSION)
            .map_err(|m| vec![err("pack.toml", m)])?
            .id;
        let mut sorted: Vec<&(&str, &str)> = files.iter().collect();
        sorted.sort_by_key(|(p, _)| *p);
        let mut errors = Vec::new();
        for (path, text) in sorted {
            let source = Source {
                name: format!("{id}/{path}"),
                toml: (*text).to_owned(),
            };
            let in_dir_as = |d: &str, ext: &str| {
                path.strip_prefix(d)
                    .is_some_and(|r| r.ends_with(ext) && !r.contains('/'))
            };
            let in_dir = |d: &str| in_dir_as(d, ".toml");
            match *path {
                "pack.toml" => self.manifests.push(source),
                "taxonomy.toml" => self.taxonomy.push(source),
                "tools.toml" => self.tools.push(source),
                "extractors.toml" => self.extractors.push(source),
                "session.toml" => self.session.push(source),
                _ if in_dir("detectors/") => self.detectors.push(source),
                _ if in_dir("guardrails/") => self.guardrails.push(source),
                _ if in_dir("lists/") => self.lists.push(source),
                _ if in_dir_as("lists/", ".txt") => self.names.push(source),
                p if p.starts_with("fixtures/") || p.ends_with(".md") => {}
                p => errors.push(err(
                    &format!("{id}/{p}"),
                    "not a pack file (doc 08 §2)".into(),
                )),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

/// What a bundle's parts read and produce, for `clampd policy lint`
/// (doc 09 §5). Read-only; built on request.
#[derive(Debug, Clone)]
pub struct Description {
    /// Detectors, in compile order.
    pub detectors: Vec<crate::detect::DetectorInfo>,
    /// Guardrails, in id order.
    pub guardrails: Vec<crate::policy::GuardrailInfo>,
    /// Taint rules and sequences.
    pub session: Vec<crate::session::SessionRuleInfo>,
    /// Labels the engine itself adds (session anomalies).
    pub engine_labels: Vec<&'static str>,
    /// Tool map entries: `(client, name or pattern, is pattern, class)`.
    pub tools: Vec<(String, String, bool, ActionClass)>,
    /// Extractor bindings: `(tool, action class, parsers)`.
    pub extractors: Vec<(
        Option<String>,
        Option<ActionClass>,
        Vec<crate::extract::Parser>,
    )>,
}

/// A compiled bundle.
#[derive(Debug)]
pub struct Bundle {
    pub(crate) digest: BundleDigest,
    pub(crate) manifests: Vec<Manifest>,
    pub(crate) unknown: ActionClass,
    pub(crate) tools: ToolMap,
    pub(crate) taxonomy: Taxonomy,
    pub(crate) profile: Profile,
    pub(crate) extractors: Extractors,
    pub(crate) detectors: DetectorSet,
    pub(crate) guardrails: Guardrails,
    pub(crate) store: EntityStore,
    pub(crate) session: SessionRules,
    pub(crate) exceptions: Exceptions,
    warnings: Vec<CompileWarning>,
}

impl Bundle {
    /// Compile strictly.
    pub fn compile(sources: &BundleSources) -> Result<Self, Vec<CompileError>> {
        Self::compile_with(sources, Strictness::Strict)
    }

    /// Compile with the given strictness. Every error of every part is reported.
    pub fn compile_with(
        sources: &BundleSources,
        strictness: Strictness,
    ) -> Result<Self, Vec<CompileError>> {
        Self::compile_opts(sources, strictness, false)
    }

    /// Compile sources whose [`digest`] already passed a full compile with
    /// this engine (doc 10 §5.3, OI-46, OI-89): no inline tests, no strict
    /// schema validation, and regexes built on first use. The digest covers
    /// every source, so any change runs the full compile again.
    pub fn compile_verified(sources: &BundleSources) -> Result<Self, Vec<CompileError>> {
        Self::compile_opts(sources, Strictness::Strict, true)
    }

    fn compile_opts(
        sources: &BundleSources,
        strictness: Strictness,
        verified: bool,
    ) -> Result<Self, Vec<CompileError>> {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        let err = |src: &str, rule: Option<String>, message: String| CompileError {
            source: src.to_owned(),
            rule,
            message,
        };

        let mut manifests = Vec::new();
        for s in &sources.manifests {
            match manifest::parse(&s.toml, ENGINE_VERSION) {
                Ok(m) if manifests.iter().any(|x: &Manifest| x.id == m.id) => {
                    errors.push(err(&s.name, None, format!("pack {} is loaded twice", m.id)));
                }
                Ok(m) => manifests.push(m),
                Err(m) => errors.push(err(&s.name, None, m)),
            }
        }
        for m in manifests.iter().filter(|m| m.status == PackStatus::Stable) {
            let prefix = format!("{}/", m.id);
            for (kind, list) in [
                ("detector", &sources.detectors),
                ("guardrail", &sources.guardrails),
            ] {
                for s in list.iter().filter(|s| s.name.starts_with(&prefix)) {
                    errors.extend(
                        require_tests(kind, s)
                            .into_iter()
                            .map(|(r, m)| err(&s.name, Some(r), m)),
                    );
                }
            }
        }
        let mut taxonomy = Taxonomy::baseline();
        for s in &sources.taxonomy {
            match taxonomy.extended(&s.toml) {
                Ok(t) => taxonomy = t,
                Err(m) => return Err(vec![err(&s.name, None, m)]),
            }
        }
        let Ok(unknown) = ActionClass::from_str(policy::UNKNOWN) else {
            return Err(vec![err(
                "taxonomy",
                None,
                "`unknown` is not a valid class".into(),
            )]);
        };
        let mut tool_map = ToolMap::default();
        for s in &sources.tools {
            if let Err(es) = tools::parse(&s.toml, &taxonomy, &mut tool_map) {
                errors.extend(es.into_iter().map(|m| err(&s.name, None, m)));
            }
        }
        let profile = match &sources.profile {
            None => {
                errors.push(err("profile.toml", None, "a bundle needs a profile".into()));
                None
            }
            Some(s) => profile::parse(&s.toml, &taxonomy)
                .map_err(|m| errors.push(err(&s.name, None, m)))
                .ok(),
        };
        if let (Some(p), Some(s)) = (&profile, &sources.profile) {
            for id in p
                .packs
                .iter()
                .filter(|id| !manifests.iter().any(|m| &m.id == *id))
            {
                errors.push(err(
                    &s.name,
                    None,
                    format!("profile: packs: {id} is not a built-in pack (doc 23 D1)"),
                ));
            }
        }
        let mut ex = Extractors::default();
        for s in &sources.extractors {
            if let Err(es) = extractors::parse(&s.toml, &taxonomy, &mut ex) {
                errors.extend(es.into_iter().map(|(rule, m)| err(&s.name, rule, m)));
            }
        }
        let list_texts: Vec<(&str, &str)> = sources
            .lists
            .iter()
            .map(|s| (s.name.as_str(), s.toml.as_str()))
            .collect();
        let name_files: Vec<(&str, &str)> = sources
            .names
            .iter()
            .map(|s| (s.name.as_str(), s.toml.as_str()))
            .collect();
        let (parsed, list_errors) = lists::parse_all(&list_texts, &name_files, verified);
        errors.extend(
            list_errors
                .into_iter()
                .map(|(src, m)| err(src.as_str(), None, m)),
        );
        let lists::Parsed {
            store: lists,
            hosts: host_lists,
            names: name_lists,
            values: value_lists,
        } = parsed;
        let detectors = detect::compile_with(
            &sources.detectors,
            detect::CompileOptions {
                strictness,
                host_lists,
                name_lists,
                value_lists,
                verified,
            },
        )
        .map(|c| {
            warnings.extend(c.warnings);
            c.set
        })
        .map_err(|e| errors.extend(e))
        .ok();
        // Detector scopes name taxonomy classes; an exact group name would
        // silently match nothing, since calls carry leaf classes.
        if let Some(set) = &detectors {
            for (id, globs) in set.action_scopes() {
                for (class, under) in globs {
                    let known = ActionClass::from_str(&class).is_ok_and(|c| taxonomy.contains(&c));
                    let prefix = format!("{class}.");
                    let group = taxonomy.classes().any(|c| c.starts_with(&prefix));
                    let message = if !known {
                        Some(format!(
                            "applies_to.actions: {class:?} is not in the taxonomy"
                        ))
                    } else if group && !under {
                        Some(format!(
                            "applies_to.actions: {class:?} is a group; write \"{class}.*\" to cover its classes"
                        ))
                    } else {
                        None
                    };
                    if let Some(m) = message {
                        errors.push(err("detectors", Some(id.as_str().to_owned()), m));
                    }
                }
            }
        }
        let opts = PolicyOptions {
            verified,
            strictness,
            ..PolicyOptions::default()
        };
        // Profile and pack `[tiers]` add labels to the tier guardrails' sets.
        let mut overrides = policy::Overrides::default();
        let raised = profile
            .iter()
            .map(|p| &p.tiers)
            .chain(manifests.iter().map(|m| &m.tiers));
        for t in raised {
            for (tier, ids) in Tiers::GUARDRAILS {
                let labels = t.labels(tier);
                if !labels.is_empty() {
                    for id in ids {
                        overrides.add_to_set(id, "labels", labels);
                    }
                }
            }
        }
        let guardrails = policy::compile_with(&sources.guardrails, &taxonomy, &opts, &overrides)
            .map(|c| {
                warnings.extend(c.warnings);
                c.set
            })
            .map_err(|e| errors.extend(e))
            .ok();
        let session = session::compile_with(&sources.session, &taxonomy, strictness)
            .map(|c| {
                warnings.extend(c.warnings);
                c.rules
            })
            .map_err(|e| errors.extend(e))
            .ok();
        let store = guardrails.as_ref().and_then(|g| {
            g.store(&lists)
                .map_err(|m| errors.push(err("lists", None, m)))
                .ok()
        });
        if let (Some(p), Some(d), Some(g)) = (&profile, &detectors, &guardrails) {
            let name = sources
                .profile
                .as_ref()
                .map_or("profile.toml", |s| s.name.as_str());
            errors.extend(
                check_tiers(&p.tiers, d, g)
                    .into_iter()
                    .map(|m| err(name, None, m)),
            );
        }
        if let (Some(d), Some(g)) = (&detectors, &guardrails) {
            for m in &manifests {
                errors.extend(
                    check_tiers(&m.tiers, d, g)
                        .into_iter()
                        .map(|e| err(&format!("{} pack.toml", m.id), None, e)),
                );
            }
        }
        let mut exceptions = Exceptions::default();
        if let (Some(d), Some(g)) = (&detectors, &guardrails) {
            let detector_ids: std::collections::BTreeMap<String, bool> = d
                .describe()
                .into_iter()
                .map(|x| {
                    let ok = d.exemptable(&x.id).unwrap_or(false);
                    (x.id, ok)
                })
                .collect();
            let info = g.describe();
            let all: BTreeSet<String> = info.iter().map(|x| x.id.clone()).collect();
            let suppressible: BTreeSet<String> = info
                .iter()
                .filter(|x| x.effect != policy::Effect::Deny)
                .map(|x| x.id.clone())
                .collect();
            let known = exceptions::Known {
                detectors: &detector_ids,
                suppressible: &suppressible,
                guardrails: &all,
            };
            for s in &sources.exceptions {
                if let Err(es) = exceptions::parse(&s.toml, &known, &mut exceptions) {
                    errors.extend(es.into_iter().map(|(r, m)| err(&s.name, r, m)));
                }
            }
        }
        match (profile, detectors, guardrails, store, session) {
            (Some(profile), Some(detectors), Some(guardrails), Some(store), Some(session))
                if errors.is_empty() =>
            {
                Ok(Self {
                    digest: digest(sources),
                    manifests,
                    unknown,
                    tools: tool_map,
                    taxonomy,
                    profile,
                    extractors: ex,
                    detectors,
                    guardrails,
                    store,
                    session,
                    exceptions,
                    warnings,
                })
            }
            _ => Err(errors),
        }
    }

    /// SHA-256 of the sources (see [`digest`]).
    #[must_use]
    pub fn digest(&self) -> BundleDigest {
        self.digest
    }

    /// Warnings (lenient compiles only).
    #[must_use]
    pub fn warnings(&self) -> &[CompileWarning] {
        &self.warnings
    }

    /// The compiled profile.
    #[must_use]
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// What each part reads and produces (doc 09 §5).
    #[must_use]
    pub fn describe(&self) -> Description {
        Description {
            detectors: self.detectors.describe(),
            guardrails: self.guardrails.describe(),
            session: self.session.describe(),
            engine_labels: crate::session::AnomalyKind::ALL
                .iter()
                .map(|k| k.label())
                .collect(),
            tools: self.tools.describe(),
            extractors: self.extractors.describe(),
        }
    }

    /// The packs this bundle was built from, in load order.
    #[must_use]
    pub fn packs(&self) -> &[Manifest] {
        &self.manifests
    }

    /// The action class for a tool, from the packs' tool maps; `unknown`
    /// when no entry matches (doc 08 §3.2).
    #[must_use]
    pub fn classify(&self, client: &str, tool: &str) -> ActionClass {
        self.tools
            .lookup(client, tool)
            .unwrap_or_else(|| self.unknown.clone())
    }

    /// The facts this bundle's extractors take from one call's arguments,
    /// without deciding. The hook uses them to find the scripts a command
    /// runs and the files a tool wrote (doc 22 §5.2). Pure, like a decision.
    #[must_use]
    pub fn extract_call(
        &self,
        client: &str,
        tool: &str,
        args: &serde_json::Value,
        ctx: &crate::extract::Context<'_>,
    ) -> (ActionClass, crate::extract::Facts) {
        let action = self.classify(client, tool);
        let empty = crate::extract::ExtractSpec::default();
        let spec = self.extractors.for_call(tool, &action).unwrap_or(&empty);
        let facts = crate::extract::extract(spec, args, ctx, &self.profile.extract);
        (action, facts)
    }

    /// The detectors that match one text as `fact`, for a call of class
    /// `action`: the MCP wrapper scans a tool's description when the server
    /// lists it, before any call (doc 15 §4). Pure, like a decision.
    #[must_use]
    pub fn scan(
        &self,
        action: &ActionClass,
        fact: crate::extract::Fact,
        text: &str,
    ) -> Vec<detect::Finding> {
        let facts = crate::extract::Facts {
            entries: vec![crate::extract::FactEntry {
                fact,
                value: crate::extract::FactValue::Str(text.to_owned()),
                source: fact.name().to_owned(),
            }],
            failures: Vec::new(),
            skipped: Vec::new(),
            script_env: Vec::new(),
        };
        self.detectors
            .detect(
                &detect::DetectInput {
                    action,
                    phase: detect::Phase::Request,
                    limits: self.profile.normalize,
                    programs: &[],
                },
                &facts,
            )
            .findings
    }

    /// The taxonomy.
    #[must_use]
    pub fn taxonomy(&self) -> &Taxonomy {
        &self.taxonomy
    }

    /// The exceptions, expired ones included.
    #[must_use]
    pub fn exceptions(&self) -> &Exceptions {
        &self.exceptions
    }
}

/// Profile `[tiers]` (doc 10 §10, OI-59): every label must come from a
/// detector, and a profile can only raise one. A label the baseline puts in
/// a stricter tier than the profile lists it in is an error.
fn check_tiers(tiers: &Tiers, detectors: &DetectorSet, guardrails: &Guardrails) -> Vec<String> {
    if tiers.is_empty() {
        return Vec::new();
    }
    let emitted: BTreeSet<String> = detectors
        .describe()
        .into_iter()
        .flat_map(|d| d.labels)
        .collect();
    let info = guardrails.describe();
    let reads = |id: &str| {
        info.iter()
            .find(|g| g.id == id)
            .map(|g| g.labels_read.clone())
            .unwrap_or_default()
    };
    let mut out = Vec::new();
    for (i, (tier, _)) in Tiers::GUARDRAILS.iter().enumerate() {
        for label in tiers.labels(tier) {
            if !emitted.contains(label) {
                out.push(format!(
                    "[tiers] {tier}: no detector adds the label {label:?}"
                ));
            }
            for (stricter, ids) in Tiers::GUARDRAILS.iter().take(i) {
                let in_stricter = ids.iter().any(|id| reads(id).contains(label));
                if in_stricter && !tiers.labels(stricter).contains(label) {
                    out.push(format!(
                        "[tiers] {tier}: {label:?} is already in the {stricter} tier; a profile can only raise a label"
                    ));
                }
            }
        }
    }
    out
}

/// A stable pack's detectors need a `match` and a `no_match` test; its
/// guardrails a test expecting their effect and a `no_match` test.
fn require_tests(kind: &str, s: &Source) -> Vec<(String, String)> {
    let Ok(table) = s.toml.parse::<toml::Table>() else {
        return Vec::new(); // the part's own compiler reports the syntax error
    };
    let mut out = Vec::new();
    for item in table
        .get(kind)
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let id = item
            .get("id")
            .and_then(toml::Value::as_str)
            .unwrap_or("?")
            .to_owned();
        let expects: Vec<&str> = item
            .get("test")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|t| t.get("expect").and_then(toml::Value::as_str))
            .collect();
        let hit = if kind == "detector" {
            "match"
        } else {
            item.get("effect")
                .and_then(toml::Value::as_str)
                .unwrap_or("deny")
        };
        for want in [hit, "no_match"] {
            if !expects.contains(&want) {
                out.push((
                    id.clone(),
                    format!("a stable pack's {kind} needs a test with expect = {want:?}"),
                ));
            }
        }
    }
    out
}

/// SHA-256 over every part in a fixed order, each framed by kind, name and
/// length, so different bundles cannot produce the same byte stream.
#[must_use]
pub fn digest(sources: &BundleSources) -> BundleDigest {
    let mut h = Sha256::new();
    h.update(b"clampd/bundle/v1\0");
    let mut part = |kind: &str, s: &Source| {
        for field in [kind.as_bytes(), s.name.as_bytes(), s.toml.as_bytes()] {
            h.update((field.len() as u64).to_be_bytes());
            h.update(field);
        }
    };
    if let Some(s) = &sources.profile {
        part("profile", s);
    }
    for (kind, list) in [
        ("manifest", &sources.manifests),
        ("taxonomy", &sources.taxonomy),
        ("tools", &sources.tools),
        ("extractors", &sources.extractors),
        ("detectors", &sources.detectors),
        ("guardrails", &sources.guardrails),
        ("lists", &sources.lists),
        ("names", &sources.names),
        ("session", &sources.session),
        ("exceptions", &sources.exceptions),
    ] {
        for s in list {
            part(kind, s);
        }
    }
    Sha256Digest(h.finalize().into())
}
