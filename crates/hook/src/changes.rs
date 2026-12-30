//! Policy changes the user makes from a terminal (doc 10 §5.2, §7.2, §10):
//! remembering an approval as an exception, trusting a repository's
//! `.clampd/`, and raising a rule's tier. Each change is compiled before it
//! is written, never makes an untrusted repository trusted as a side effect,
//! and is recorded as `policy_changed` evidence. Who may run them (a person
//! at a terminal) is checked by the binary.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use clampd_contracts::primitives::Sha256Digest;
use clampd_engine::bundle::Bundle;
use clampd_engine::pack::Source;
use clampd_local::evidence::Kind;
use clampd_local::{Approval, RememberDraft, Store};
use serde_json::{Map, json};

use crate::run::{Env, Local, user_mode_is_managed};
use crate::workspace::{self, Layer};

/// Longest an exception may last (the engine enforces it too).
pub const MAX_DAYS: u32 = 90;
/// Default lifetime of a remembered approval.
pub const DEFAULT_DAYS: u32 = 30;
const DAY_MS: i64 = 86_400_000;

/// Where a change is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The repository's `.clampd/` (reviewable in git; needs trust).
    Repository,
    /// `~/.config/clampd/`.
    User,
}

impl Scope {
    /// For messages and evidence.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Repository => "repository",
            Self::User => "user",
        }
    }
}

/// A change ready to be written.
#[derive(Debug, Clone)]
pub struct Plan {
    /// The file it changes.
    pub path: PathBuf,
    /// Its whole new text.
    pub text: String,
    /// What is added, for the confirmation.
    pub added: String,
    /// Where.
    pub scope: Scope,
    /// The repository root (repository scope).
    pub root: Option<PathBuf>,
    /// `.clampd/`'s hash before the change (repository scope): the write
    /// is refused if it changed since, and trust moves to the new hash.
    before: Option<Option<Sha256Digest>>,
    /// Evidence meta.
    meta: Map<String, serde_json::Value>,
}

/// `YYYY-MM-DD` (UTC) for Unix milliseconds.
#[must_use]
pub fn date(ms: i64) -> String {
    // Howard Hinnant's civil_from_days.
    let z = ms.div_euclid(DAY_MS) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn store(env: &Env) -> Result<Store, String> {
    Store::open(&env.state_dir.join("state.db")).map_err(|e| format!("state database: {e}"))
}

/// The repository's `.clampd/` hash, refusing when it exists and is not
/// trusted: writing into it and moving trust would trust everything else
/// in it too.
fn writable_repo(env: &Env, root: &Path) -> Result<Option<Sha256Digest>, String> {
    let hash = workspace::repo_hash(root, &env.state_dir).map_err(|e| e.to_string())?;
    if let Some(h) = &hash {
        let trusted = store(env)?
            .is_trusted(&root.display().to_string(), h)
            .map_err(|e| e.to_string())?;
        if !trusted {
            return Err(format!(
                "{}/.clampd/ is not trusted, and writing into it would trust everything else in it. Run `clampd trust` there first, or use --user.",
                root.display()
            ));
        }
    }
    Ok(hash)
}

/// `.clampd/` in `root`: `none`, `trusted` or `untrusted`.
///
/// # Errors
/// It cannot be read, or the trust list cannot be opened.
pub fn repo_state(env: &Env, root: &Path) -> Result<&'static str, String> {
    match workspace::repo_hash(root, &env.state_dir).map_err(|e| e.to_string())? {
        None => Ok("none"),
        Some(h)
            if store(env)?
                .is_trusted(&root.display().to_string(), &h)
                .unwrap_or(false) =>
        {
            Ok("trusted")
        }
        Some(_) => Ok("untrusted"),
    }
}

/// The layers a call in `root` uses, with `change` (a file and its new
/// text) applied when given.
fn compile_with(
    env: &Env,
    root: Option<&Path>,
    change: Option<(&Path, &str)>,
) -> Result<Bundle, String> {
    let patch = |layer: &mut Layer, path: &Path, text: &str| {
        let src = Source {
            name: path.display().to_string(),
            toml: text.to_owned(),
        };
        if path.file_name().is_some_and(|n| n == "exceptions.toml") {
            layer.exceptions = Some(src);
        } else {
            layer.profile = Some(src);
        }
    };
    let mut user = workspace::read_layer("user", &env.config_dir)?;
    if let Some((path, text)) = change
        && path.parent() == Some(env.config_dir.as_path())
    {
        patch(&mut user, path, text);
    }
    let mut layers = vec![user];
    if let Some(root) = root {
        let dot = root.join(".clampd");
        let hash = workspace::repo_hash(root, &env.state_dir).map_err(|e| e.to_string())?;
        let trusted = match &hash {
            None => true,
            Some(h) => store(env)?
                .is_trusted(&root.display().to_string(), h)
                .unwrap_or(false),
        };
        let mut repo = workspace::read_layer("repository", &dot)?;
        if let Some((path, text)) = change.filter(|(p, _)| p.starts_with(&dot)) {
            patch(&mut repo, path, text);
        } else if !trusted {
            repo = workspace::untrusted(repo);
        }
        layers.push(repo);
    }
    let refs: Vec<&Layer> = layers.iter().collect();
    workspace::policy(&refs, false).compile(None).map_err(|es| {
        es.iter()
            .map(|e| match &e.rule {
                Some(r) => format!("{}: {r}: {}", e.source, e.message),
                None => format!("{}: {}", e.source, e.message),
            })
            .collect::<Vec<_>>()
            .join("\n")
    })
}

fn read_or_empty(path: &Path) -> Result<String, String> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn target(
    env: &Env,
    scope: Scope,
    root: Option<&Path>,
    file: &str,
) -> Result<(PathBuf, Option<Option<Sha256Digest>>), String> {
    match scope {
        Scope::User => Ok((env.config_dir.join(file), None)),
        Scope::Repository => {
            let root = root.ok_or("the call had no workspace; use --user")?;
            if workspace::repo_dir(root, &env.state_dir).is_none() {
                return Err(format!(
                    "{} is your home folder, and its .clampd/ is Clampd's own state; use --user",
                    root.display()
                ));
            }
            let before = writable_repo(env, root)?;
            Ok((root.join(".clampd").join(file), Some(before)))
        }
    }
}

/// The exceptions that `clampd approve <code> --remember` writes.
///
/// # Errors
/// The hold cannot be remembered, the scope cannot be written, or the
/// result does not compile.
pub fn remember(
    env: &Env,
    a: &Approval,
    scope: Scope,
    pattern: Option<&str>,
    days: u32,
    reason: &str,
) -> Result<Plan, String> {
    let drafts: &[RememberDraft] = &a.request.remember;
    if drafts.is_empty() {
        return Err("this hold cannot be remembered: no single exemptable rule causes it. Approve it once instead.".into());
    }
    if !(1..=MAX_DAYS).contains(&days) {
        return Err(format!("--days must be 1 to {MAX_DAYS}"));
    }
    let reason = reason.trim();
    if reason.is_empty() {
        return Err("a reason is required".into());
    }
    if pattern.is_some() && (drafts.len() != 1 || drafts[0].matches.len() != 1) {
        return Err("--pattern needs a hold with exactly one matched value".into());
    }
    if pattern.is_some() && drafts.iter().any(|d| d.hashed) {
        return Err("--pattern cannot be used for a secret: the exception stores only its hash, so it matches exactly this value".into());
    }
    let root = a.request.root.as_deref().map(PathBuf::from);
    let (path, before) = target(env, scope, root.as_deref(), "exceptions.toml")?;
    let created = date(env.now);
    let expires = date(env.now + i64::from(days) * DAY_MS);
    let mut items = toml::value::Array::new();
    let mut ids = Vec::new();
    for (i, d) in drafts.iter().enumerate() {
        let mut id = format!("ex-{created}-{}", a.code.to_ascii_lowercase());
        if drafts.len() > 1 {
            id.push_str(&format!("-{}", i + 1));
        }
        let mut t = toml::Table::new();
        t.insert("id".into(), id.clone().into());
        t.insert("guardrail".into(), d.guardrail.clone().into());
        t.insert("detector".into(), d.detector.clone().into());
        t.insert("tool".into(), a.request.tool.clone().into());
        let mut m = toml::Table::new();
        for (fact, value) in &d.matches {
            m.insert(fact.clone(), pattern.unwrap_or(value).into());
        }
        let kind = match (pattern, d.hashed) {
            (Some(_), _) => "glob",
            (None, true) => "hash",
            (None, false) => "match",
        };
        t.insert(kind.into(), m.into());
        t.insert("created".into(), created.clone().into());
        t.insert("expires".into(), expires.clone().into());
        t.insert("reason".into(), reason.into());
        t.insert("created_by".into(), "user".into());
        items.push(toml::Value::Table(t));
        ids.push(id);
    }
    let mut doc = toml::Table::new();
    doc.insert("exception".into(), toml::Value::Array(items));
    let added = format!(
        "# Remembered with `clampd approve {}` on {created}.\n{}",
        a.code,
        toml::to_string(&doc).map_err(|e| e.to_string())?
    );
    let old = read_or_empty(&path)?;
    let text = if old.is_empty() {
        added.clone()
    } else {
        format!("{}\n{added}", old.trim_end())
    };
    compile_with(env, root.as_deref(), Some((&path, &text)))
        .map_err(|e| format!("the exception would not compile:\n{e}"))?;
    let mut meta = Map::new();
    meta.insert("change".into(), json!("exception"));
    meta.insert("ids".into(), json!(ids));
    meta.insert("approval".into(), json!(a.code));
    meta.insert("expires".into(), json!(expires));
    Ok(Plan {
        path,
        text,
        added,
        scope,
        root,
        before,
        meta,
    })
}

/// Tiers, weakest first (`note` has no guardrail).
pub const TIERS: [&str; 4] = ["note", "watch", "guard", "block"];

/// What `clampd enforce <rule>` would change.
#[derive(Debug, Clone)]
pub struct Raise {
    /// `(label, current tier, new tier)`.
    pub labels: Vec<(String, &'static str, &'static str)>,
    /// Other detectors that add one of these labels (raised with it).
    pub shared: Vec<String>,
    /// The change to write.
    pub plan: Plan,
}

/// Plan `clampd enforce`: raise each label of detector `rule` one tier, or
/// to `to`, in the user profile or (`Scope::Repository`) the trusted
/// repository profile.
///
/// # Errors
/// Unknown rule, nothing to raise, or the change cannot be written.
pub fn enforce(
    env: &Env,
    root: Option<&Path>,
    rule: &str,
    to: Option<&str>,
    scope: Scope,
) -> Result<Raise, String> {
    if let Some(t) = to
        && !["watch", "guard", "block"].contains(&t)
    {
        return Err("--to must be watch, guard or block".into());
    }
    let bundle = current(env, root)?;
    let d = bundle.describe();
    let Some(det) = d.detectors.iter().find(|x| x.id == rule) else {
        return Err(format!(
            "no detector {rule:?} in the policy in use (see `clampd policy lint`)"
        ));
    };
    let reads = |id: &str| {
        d.guardrails
            .iter()
            .find(|g| g.id == id)
            .map(|g| g.labels_read.clone())
            .unwrap_or_default()
    };
    let tier_of = |label: &String| -> usize {
        if reads("clampd.tier.block").contains(label) {
            3
        } else if reads("clampd.tier.guard_attended").contains(label) {
            2
        } else if reads("clampd.tier.watch_unattended").contains(label) {
            1
        } else {
            0
        }
    };
    let mut labels = Vec::new();
    for l in &det.labels {
        let now = tier_of(l);
        let want = match to {
            Some(t) => TIERS.iter().position(|x| *x == t).unwrap_or(0),
            None => now + 1,
        };
        if want > now && want < TIERS.len() {
            labels.push((l.clone(), TIERS[now], TIERS[want]));
        }
    }
    if labels.is_empty() {
        return Err(format!(
            "{rule}'s labels are already at that tier or stricter"
        ));
    }
    let shared: Vec<String> = d
        .detectors
        .iter()
        .filter(|x| {
            x.id != rule
                && x.labels
                    .iter()
                    .any(|l| labels.iter().any(|(r, _, _)| r == l))
        })
        .map(|x| x.id.clone())
        .collect();
    // One write per target tier; with --to there is only one.
    let mut by_tier: Vec<(&str, Vec<String>)> = Vec::new();
    for (l, _, t) in &labels {
        match by_tier.iter_mut().find(|(x, _)| x == t) {
            Some((_, v)) => v.push(l.clone()),
            None => by_tier.push((t, vec![l.clone()])),
        }
    }
    let (path, before) = target(env, scope, root, "profile.toml")?;
    let mut text = read_or_empty(&path)?;
    if text.trim().is_empty() {
        text = format!(
            "[profile]\nmode = \"{}\"\n",
            if user_mode_is_managed(&env.config_dir) {
                "managed"
            } else {
                "laptop_dev"
            }
        );
    }
    for (t, ls) in &by_tier {
        text = with_tier(&text, t, ls)?;
    }
    compile_with(env, root, Some((&path, &text)))
        .map_err(|e| format!("the change would not compile:\n{e}"))?;
    let mut meta = Map::new();
    meta.insert("change".into(), json!("enforce"));
    meta.insert("rule".into(), json!(rule));
    meta.insert(
        "labels".into(),
        json!(
            labels
                .iter()
                .map(|(l, f, t)| format!("{l}: {f} -> {t}"))
                .collect::<Vec<_>>()
        ),
    );
    let added = labels
        .iter()
        .map(|(l, f, t)| format!("{l}: {f} -> {t}"))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Raise {
        labels,
        shared,
        plan: Plan {
            path,
            text,
            added,
            scope,
            root: root.map(Path::to_path_buf),
            before,
            meta,
        },
    })
}

/// The bundle a call in `root` uses now (also `clampd status`).
///
/// # Errors
/// A layer cannot be read, or the policy does not compile.
pub fn current(env: &Env, root: Option<&Path>) -> Result<Bundle, String> {
    compile_with(env, root, None)
}

/// Switch the user profile between enforcing and only recording
/// (`enforce = "observe"`): `clampd install --observe` and
/// `clampd enforce --all`. `None` when it is already so.
///
/// # Errors
/// The profile cannot be rewritten safely, or does not compile.
pub fn set_enforce(env: &Env, observe: bool) -> Result<Option<Plan>, String> {
    let path = env.config_dir.join("profile.toml");
    let old = read_or_empty(&path)?;
    let want = if observe { "observe" } else { "enforce" };
    let current = old
        .parse::<toml::Table>()
        .ok()
        .and_then(|t| {
            t.get("profile")
                .and_then(|p| p.get("enforce"))
                .and_then(toml::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "enforce".into());
    if current == want && !old.trim().is_empty() {
        return Ok(None);
    }
    if old.trim().is_empty() && !observe {
        return Ok(None);
    }
    let text = with_enforce(&old, want)?;
    compile_with(env, None, Some((&path, &text)))
        .map_err(|e| format!("the change would not compile:\n{e}"))?;
    let mut meta = Map::new();
    meta.insert("change".into(), json!("enforce_mode"));
    meta.insert("enforce".into(), json!(want));
    Ok(Some(Plan {
        added: format!("[profile] enforce = \"{want}\""),
        path,
        text,
        scope: Scope::User,
        root: None,
        before: None,
        meta,
    }))
}

/// `text` with `[profile] enforce = "<want>"`; only that line changes.
fn with_enforce(text: &str, want: &str) -> Result<String, String> {
    let line = format!("enforce = \"{want}\"");
    let out = if text.trim().is_empty() {
        format!("[profile]\nmode = \"laptop_dev\"\n{line}\n")
    } else {
        let lines: Vec<&str> = text.lines().collect();
        let start = lines
            .iter()
            .position(|l| l.trim() == "[profile]")
            .ok_or("profile: no [profile] section; add `enforce` by hand")?;
        let end = lines[start + 1..]
            .iter()
            .position(|l| l.trim_start().starts_with('['))
            .map_or(lines.len(), |e| start + 1 + e);
        let mut v: Vec<String> = lines.iter().map(|l| (*l).to_owned()).collect();
        match (start + 1..end).find(|&i| {
            let t = lines[i].trim_start();
            t.starts_with("enforce") && t["enforce".len()..].trim_start().starts_with('=')
        }) {
            Some(i) => v[i] = line,
            None => v.insert(start + 1, line),
        }
        v.join("\n") + "\n"
    };
    let t: toml::Table = out.parse().map_err(|e| format!("profile rewrite: {e}"))?;
    let got = t
        .get("profile")
        .and_then(|p| p.get("enforce"))
        .and_then(toml::Value::as_str);
    if got != Some(want) {
        return Err("profile: enforce could not be set safely; edit it by hand".into());
    }
    Ok(out)
}

/// `text` with `labels` added to `[tiers] <tier>`. Only the `[tiers]`
/// section is rewritten; the rest, comments included, is kept.
fn with_tier(text: &str, tier: &str, labels: &[String]) -> Result<String, String> {
    let t: toml::Table = text.parse().map_err(|e| format!("profile: {e}"))?;
    let mut tiers = match t.get("tiers") {
        None => toml::Table::new(),
        Some(toml::Value::Table(x)) => x.clone(),
        Some(_) => return Err("profile: tiers is not a table".into()),
    };
    let list = tiers
        .entry(tier)
        .or_insert_with(|| toml::Value::Array(Vec::new()));
    let toml::Value::Array(items) = list else {
        return Err(format!("profile: [tiers] {tier} is not a list"));
    };
    for l in labels {
        let v = toml::Value::String(l.clone());
        if !items.contains(&v) {
            items.push(v);
        }
    }
    let mut section = String::from("[tiers]\n");
    for (k, v) in &tiers {
        section.push_str(&format!("{k} = {v}\n"));
    }
    // Find the `[tiers]` header and the end of its section.
    let lines: Vec<&str> = text.lines().collect();
    let header = |l: &str| l.trim_start().starts_with('[');
    let start = lines.iter().position(|l| l.trim() == "[tiers]");
    let out = match start {
        None => {
            if t.contains_key("tiers") {
                return Err("profile: [tiers] is written inline or with dotted keys; add the labels by hand".into());
            }
            format!("{}\n\n{section}", text.trim_end())
        }
        Some(s) => {
            let end = lines[s + 1..]
                .iter()
                .position(|l| header(l))
                .map_or(lines.len(), |e| s + 1 + e);
            let mut v: Vec<String> = lines[..s].iter().map(|l| (*l).to_owned()).collect();
            v.push(section.trim_end().to_owned());
            if end < lines.len() {
                v.push(String::new());
            }
            v.extend(lines[end..].iter().map(|l| (*l).to_owned()));
            v.join("\n") + "\n"
        }
    };
    let check: toml::Table = out.parse().map_err(|e| format!("profile rewrite: {e}"))?;
    if check.get("tiers") != Some(&toml::Value::Table(tiers)) {
        return Err(
            "profile: [tiers] could not be rewritten safely; add the labels by hand".into(),
        );
    }
    Ok(out)
}

/// What trusting the repository at `root` would add, for the confirmation:
/// the parts an untrusted repository's policy is not allowed to use.
///
/// # Errors
/// No `.clampd/`, it cannot be read, or it does not compile.
pub fn trust_plan(env: &Env, root: &Path) -> Result<(Sha256Digest, Vec<String>), String> {
    let dot = root.join(".clampd");
    let hash = workspace::repo_hash(root, &env.state_dir)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("{} has no .clampd/ to trust", root.display()))?;
    let layer = workspace::read_layer("repository", &dot)?;
    let added = workspace::untrusted(layer.clone()).ignored;
    let user = workspace::read_layer("user", &env.config_dir)?;
    workspace::policy(&[&user, &layer], false)
        .compile(None)
        .map_err(|es| {
            es.iter()
                .map(|e| format!("{}: {}", e.source, e.message))
                .collect::<Vec<_>>()
                .join("\n")
        })?;
    Ok((hash, added))
}

/// Trust `root` at `hash` (from [`trust_plan`]), or stop trusting it.
///
/// # Errors
/// `.clampd/` changed since the plan, or the store failed.
pub fn trust(env: &Env, root: &Path, hash: Option<&Sha256Digest>) -> Result<(), String> {
    let s = store(env)?;
    let key = root.display().to_string();
    let mut meta = Map::new();
    meta.insert("root".into(), json!(key));
    match hash {
        Some(h) => {
            let now = workspace::repo_hash(root, &env.state_dir).map_err(|e| e.to_string())?;
            if now.as_ref() != Some(h) {
                return Err(
                    ".clampd/ changed while you were reviewing it; run clampd trust again".into(),
                );
            }
            s.trust(&key, h, env.now).map_err(|e| e.to_string())?;
            meta.insert("change".into(), json!("trust"));
            meta.insert("hash".into(), json!(h.to_string()));
        }
        None => {
            s.untrust(&key).map_err(|e| e.to_string())?;
            meta.insert("change".into(), json!("untrust"));
        }
    }
    drop(s);
    record(env, meta);
    Ok(())
}

/// Write a plan; for the repository scope, move trust to the new hash.
///
/// # Errors
/// `.clampd/` changed since the plan, or a file or the store failed.
pub fn apply(env: &Env, plan: &Plan) -> Result<(), String> {
    if let (Some(root), Some(before)) = (&plan.root, &plan.before) {
        let now = workspace::repo_hash(root, &env.state_dir).map_err(|e| e.to_string())?;
        if &now != before {
            return Err(
                ".clampd/ changed since the change was prepared; nothing was written".into(),
            );
        }
    }
    if let Some(dir) = plan.path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let tmp = plan.path.with_extension("toml.tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        f.write_all(plan.text.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    fs::rename(&tmp, &plan.path).map_err(|e| format!("{}: {e}", plan.path.display()))?;
    if let (Some(root), Some(_)) = (&plan.root, &plan.before) {
        let hash = workspace::repo_hash(root, &env.state_dir)
            .map_err(|e| e.to_string())?
            .ok_or(".clampd/ disappeared")?;
        store(env)?
            .trust(&root.display().to_string(), &hash, env.now)
            .map_err(|e| e.to_string())?;
    }
    let mut meta = plan.meta.clone();
    meta.insert("scope".into(), json!(plan.scope.as_str()));
    meta.insert("path".into(), json!(plan.path.display().to_string()));
    record(env, meta);
    Ok(())
}

fn record(env: &Env, meta: Map<String, serde_json::Value>) {
    let mut fails = Vec::new();
    let local = Local::open(env, user_mode_is_managed(&env.config_dir), &mut fails);
    local.append(Kind::PolicyChanged, env.now, meta, b"");
}

#[cfg(test)]
mod tests {
    use super::{date, with_tier};

    #[test]
    fn dates_round_trip() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(1_798_538_400_000), "2026-12-29");
        assert_eq!(date(1_830_000_000_000), "2027-12-28");
    }

    #[test]
    fn tiers_are_added_and_the_rest_is_kept() {
        let text = "# mine\n[profile]\nmode = \"laptop_dev\" # dev\n";
        let out = with_tier(text, "guard", &["recon.accounts".into()]).unwrap();
        assert!(
            out.starts_with("# mine\n[profile]\nmode = \"laptop_dev\" # dev\n"),
            "{out}"
        );
        assert!(
            out.contains("[tiers]\nguard = [\"recon.accounts\"]"),
            "{out}"
        );
        let again = with_tier(&out, "guard", &["persistence".into()]).unwrap();
        assert!(
            again.contains("guard = [\"recon.accounts\", \"persistence\"]"),
            "{again}"
        );
        let mid = "[tiers]\nblock = [\"a\"]\n\n[session]\n# keep\n";
        let out = with_tier(mid, "guard", &["b".into()]).unwrap();
        assert!(out.ends_with("\n[session]\n# keep\n"), "{out}");
        assert!(out.contains("block = [\"a\"]\nguard = [\"b\"]"), "{out}");
        assert!(with_tier("tiers = { guard = [] }\n", "guard", &["x".into()]).is_err());
    }

    #[test]
    fn enforce_mode_changes_one_line() {
        use super::with_enforce;
        let text = "# keep\n[profile]\nmode = \"laptop_dev\" # dev\n\n[tiers]\nguard = [\"x\"]\n";
        let out = with_enforce(text, "observe").unwrap();
        assert_eq!(
            out,
            "# keep\n[profile]\nenforce = \"observe\"\nmode = \"laptop_dev\" # dev\n\n[tiers]\nguard = [\"x\"]\n"
        );
        let back = with_enforce(&out, "enforce").unwrap();
        assert!(
            back.contains("[profile]\nenforce = \"enforce\"\nmode"),
            "{back}"
        );
        assert!(
            with_enforce("", "observe")
                .unwrap()
                .contains("enforce = \"observe\"")
        );
        assert!(with_enforce("[tiers]\n", "observe").is_err());
    }
}
