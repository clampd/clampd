//! The CI run marker that `clampd ci init` writes (doc 11 §6). Its presence
//! tells the hook that nobody can approve calls in this run: the session is
//! decided as unattended, starts with untrusted input, and a hold is final.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Where `ci init --system` writes the marker (root-owned). Its presence
/// also moves the state and the user policy to root-owned folders, so an
/// agent running as the job's user cannot change them (doc 11 §6, OI-78).
/// No environment variable can do this: only root can create the file.
pub const SYSTEM_MARKER: &str = "/etc/clampd/ci-run.json";
/// State and evidence in a `--system` run.
pub const SYSTEM_STATE: &str = "/var/lib/clampd/state";
/// The user policy layer in a `--system` run.
pub const SYSTEM_CONFIG: &str = "/etc/clampd/config";
/// The marker's name in the state directory, without `sudo`.
pub const FILE: &str = "ci-run.json";
/// Root-owned files of `ci init --network` (doc 16 §10): the processes
/// recorded before the agent, the proxy's pid and log, the sudoers backup.
pub const SYSTEM_LIB: &str = "/var/lib/clampd";
/// The tool of the CI proxy's DNS lookups (doc 16 §10.2).
pub const RESOLVE_TOOL: &str = "ProxyResolve";

/// What `ci init` recorded about the run. Every field is optional on read:
/// a marker that is present but unreadable or malformed still means CI, so
/// damaging it can only make decisions stricter.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CiRun {
    /// `github`.
    pub provider: String,
    /// `owner/name`.
    pub repository: String,
    /// The workflow's name or path.
    pub workflow: String,
    /// The run id.
    pub run_id: String,
    /// The run attempt.
    pub run_attempt: String,
    /// The job id.
    pub job: String,
    /// The event that started the run (`pull_request`, `issue_comment`, …).
    pub event: String,
    /// Who started it.
    pub actor: String,
    /// The pull request number, if any.
    pub pr: Option<u64>,
    /// The commit whose `.clampd/` is trusted (doc 11 §7).
    pub trust_sha: String,
    /// The checked-out commit.
    pub head_sha: String,
    /// `enforce` or `observe`.
    pub mode: String,
    /// Whether state, policy and hook settings are root-owned.
    pub system: bool,
    /// How `.clampd/` was trusted, for the summary.
    pub trust: String,
    /// What `ci init` warned about, for the summary.
    pub warnings: Vec<String>,
    /// `ci init --network` (doc 16): the proxy decides every connection,
    /// and the root commands take the job's values from this marker, never
    /// from their environment (doc 16 §10.1).
    pub network: bool,
    /// The job user's name and uid (`--network`).
    pub user: String,
    /// The job user's uid.
    pub uid: u32,
    /// The job user's home (`--network`).
    pub home: String,
    /// The checkout (`--network`).
    pub workspace: String,
    /// The runner's temporary folder (`--network`).
    pub temp: String,
    /// When `ci init` finished (ms): the proxy's records before it are its
    /// own self-test, not the agent's.
    pub agent_from: i64,
    /// The action's `fail-on` (`--network`: finalize reads no variable).
    pub fail_on: String,
    /// `ci init --network --github` (doc 16 §11): the proxy decrypts
    /// GitHub's hosts and holds the real token; the agent holds
    /// [`CiRun::placeholder`].
    pub github: bool,
    /// The agent's stand-in for `GITHUB_TOKEN` (not a secret: it works
    /// only through this job's proxy).
    pub placeholder: String,
    /// The repository's default branch, from the event.
    pub default_branch: String,
    /// `allowlist`: connections reach only listed hosts (doc 16 §12.3);
    /// `record` or empty: every host, recorded. `ci finalize` sets it back
    /// to `record` once the agent's processes are ended.
    pub egress: String,
    /// Hosts the workflow added to the allowlist (`allow-hosts`).
    pub allow_hosts: Vec<String>,
    /// `ci finalize` has run.
    pub finalized: bool,
    /// `ci init` is still running its self-tests, which make refused calls
    /// on purpose: nothing is suspended for them (doc 21 §16). Absent, or
    /// in a damaged marker, it is false.
    pub initializing: bool,
    /// The host of `ACTIONS_ID_TOKEN_REQUEST_URL` at `ci init --network
    /// --github` (doc 16 N5, spike S24): the proxy decrypts it and decides
    /// each identity-token request. Empty: the job has no `id-token:
    /// write`, and nothing about identity tokens changes.
    pub oidc_host: String,
    /// The runner's own `Runner.Worker` and `Runner.Listener`, found at
    /// init among `ci init`'s ancestors: their connections to
    /// [`CiRun::oidc_host`] are tunnelled, never decrypted.
    pub runner: Vec<crate::procs::Proc>,
    /// The workflow's Clampd dashboard (`--dashboard`, the action's
    /// `dashboard` input), normalised as the receipt's audience (doc 29
    /// §3.3); empty: no receipt is sent. See [`CiRun::dashboards`].
    pub dashboard: String,
    /// The sha256 of the evidence bundle's `manifest.json` the first `ci
    /// finalize` built (the one a receipt vouches for); empty before it. A
    /// second `ci finalize` checks the folder against it.
    pub manifest: String,
    /// The job resolver's search domains at `ci init --network`
    /// (`resolvectl status`): a refused name looked up again with one of
    /// them appended is the same lookup in the summary (spike S25).
    pub search_domains: Vec<String>,
    /// Why the first `ci finalize`'s caller was taken as tampered with (doc
    /// 16 §14); empty when it was not, or before finalize. A tampered
    /// finalize relaxes nothing: see [`CiRun::relaxed`].
    pub tampered: String,
}

/// The pack a CI run adds with `egress: allowlist` (doc 16 §12.3).
pub const EGRESS_PACK: &str = "ci-egress";
/// At most this many `allow-hosts`.
pub const MAX_ALLOW_HOSTS: usize = 200;

/// The file the hook creates in the state folder when the agent's session
/// starts, or at its first decided call of a CI job (after `ci init`,
/// before `ci finalize`): from then on claude-code-action's one identity
/// token is no longer allowed, and only a step started later may finalize
/// (doc 16 N5). It holds the hook's start time in clock ticks since boot
/// (the agent started no later). In network mode the folder is root's.
pub const AGENT_STARTED: &str = "agent-started";

/// Record that the agent started, once: written aside and linked in, so a
/// reader never sees a half-written file and a second hook changes nothing.
pub fn mark_agent_started(state_dir: &Path) {
    let path = state_dir.join(AGENT_STARTED);
    if path.exists() {
        return;
    }
    let ticks = crate::procs::Table::system()
        .own_start()
        .map(|t| t.to_string())
        .unwrap_or_default();
    let aside = state_dir.join(format!(".{AGENT_STARTED}.{}", std::process::id()));
    if fs::write(&aside, ticks).is_ok() {
        let _ = fs::hard_link(&aside, &path);
    }
    let _ = fs::remove_file(&aside);
}

/// When the agent started (see [`AGENT_STARTED`]): `None` when it has not;
/// a time that cannot be read is the latest possible, so no step counts as
/// started after it.
#[must_use]
pub fn agent_started_at(state_dir: &Path) -> Option<u64> {
    let text = fs::read_to_string(state_dir.join(AGENT_STARTED)).ok()?;
    Some(text.trim().parse().unwrap_or(u64::MAX))
}

/// The pack a CI run with an OIDC token host adds (doc 16 N5).
pub(crate) const OIDC_PACK: &str = "ci-oidc";

/// The pack that keeps the dashboard from the job's user, before and after
/// `ci finalize` (which sends the receipt as root).
pub(crate) const DASHBOARD_PACK: &str = "ci-dashboard";

/// Clampd's hosted dashboard, normalised ([`dashboard_url`]) as a receipt's
/// audience (doc 29 §3.3, §6.4).
pub(crate) const DEFAULT_DASHBOARD: &str = "https://api.clampd.dev";

/// The rule for a dashboard URL (the `dashboard` input, the receipt's
/// audience and address): an `https://` URL to a host name
/// ([`crate::url::HttpsUrl`]), normalised with the host lowercased, port
/// 443 dropped and no trailing slash. No query or percent escapes, and the
/// path holds letters, digits and `-._~` only, with no `.` or `..`
/// segments, so it cannot be read two ways.
///
/// # Errors
/// Not such a URL.
pub fn dashboard_url(given: &str) -> Result<String, String> {
    let bad = |why: &str| format!("dashboard {given:?}: {why}");
    let u = crate::url::HttpsUrl::parse(given.trim()).map_err(|e| bad(&e))?;
    let path = u.path.trim_end_matches('/');
    if path.split('/').skip(1).any(|seg| {
        seg == "."
            || seg == ".."
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    }) {
        return Err(bad(
            "no query or percent escapes; the path may hold letters, digits and -._~ only",
        ));
    }
    let port = if u.port == 443 {
        String::new()
    } else {
        format!(":{}", u.port)
    };
    Ok(format!("https://{}{port}{path}", u.host))
}

/// The host of a dashboard URL, when it is one ([`dashboard_url`]).
#[must_use]
pub fn dashboard_host(url: &str) -> Option<String> {
    dashboard_url(url)
        .ok()
        .and_then(|u| crate::url::HttpsUrl::parse(&u).ok())
        .map(|u| u.host)
}

/// A host for `allow-hosts`: a DNS name of two labels or more, lower case,
/// with an optional leading `*.` (each entry also allows its subdomains).
/// `None` if it is not one.
#[must_use]
pub fn allow_host(given: &str) -> Option<String> {
    let h = given.trim().trim_start_matches("*.").to_ascii_lowercase();
    let ok = h.len() <= 253
        && h.contains('.')
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        // A name, not an address.
        && h.bytes().any(|b| b.is_ascii_alphabetic());
    ok.then_some(h)
}

impl CiRun {
    /// Whether the proxy decides this run's identity-token requests (doc 16
    /// N5): network mode with GitHub's hosts, and a token host at init.
    #[must_use]
    pub fn oidc(&self) -> bool {
        self.network && self.github && !self.oidc_host.is_empty()
    }

    /// The packs this run adds after the built-in ones, in order: with
    /// `egress: allowlist` its pack and the workflow's hosts (doc 16
    /// §12.3); with an OIDC token host the identity-token pack and the
    /// dashboard's, before and after `ci finalize` (doc 16 N5).
    #[must_use]
    pub fn packs(&self) -> Vec<clampd_policy::load::Pack> {
        let builtin = clampd_policy::load::Pack::builtin;
        let mut out = Vec::new();
        if self.allowlist() {
            out.extend(builtin(EGRESS_PACK));
            out.extend(self.allow_hosts_pack());
        }
        // The dashboard stays out of reach of the job's user after `ci
        // finalize` too: root's `ci finalize` sends the receipt, and the
        // proxy never sees root's connections (doc 16 N5).
        if self.oidc() {
            out.extend(builtin(OIDC_PACK));
            out.extend(builtin(DASHBOARD_PACK));
        }
        out
    }

    /// The dashboards kept from the job's user (doc 16 N5): Clampd's hosted
    /// one always, and the workflow's own.
    #[must_use]
    pub fn dashboards(&self) -> Vec<String> {
        let mut out = vec![DEFAULT_DASHBOARD.to_owned()];
        if let Some(d) = self.named_dashboard()
            && !out.contains(&d)
        {
            out.push(d);
        }
        out
    }

    /// The dashboard the workflow named (normalised), if it named one.
    #[must_use]
    pub fn named_dashboard(&self) -> Option<String> {
        dashboard_url(&self.dashboard).ok()
    }

    /// Whether `ci finalize` relaxed the run: the workflow's later steps are
    /// decided in a session of their own, outside the run's suspension.
    /// Not after a tampered finalize (doc 16 §14).
    #[must_use]
    pub fn relaxed(&self) -> bool {
        self.finalized && self.tampered.is_empty()
    }

    /// Whether this run's connections reach only listed hosts.
    #[must_use]
    pub fn allowlist(&self) -> bool {
        self.network && self.egress == "allowlist"
    }

    /// The `allow-hosts` as a pack that extends the allowlist, if any.
    #[must_use]
    fn allow_hosts_pack(&self) -> Option<clampd_policy::load::Pack> {
        if self.allow_hosts.is_empty() {
            return None;
        }
        let hosts: Vec<toml::Value> = self
            .allow_hosts
            .iter()
            .filter_map(|h| allow_host(h))
            .map(toml::Value::String)
            .collect();
        let mut entry = toml::Table::new();
        entry.insert("extends".into(), "clampd.ci_egress".into());
        entry.insert("hosts".into(), toml::Value::Array(hosts));
        let mut t = toml::Table::new();
        t.insert("host_list".into(), toml::Value::Array(vec![entry.into()]));
        Some(clampd_policy::load::Pack {
            id: "workflow/allow-hosts".into(),
            origin: "the workflow's allow-hosts".into(),
            files: vec![
                ("lists/allow_hosts.toml".into(), toml::to_string(&t).ok()?),
                (
                    "pack.toml".into(),
                    "id = \"workflow/allow-hosts\"\nversion = \"1.0.0\"\nmin_engine = \"0.3.7\"\nstatus = \"stable\"\ndescription = \"The workflow's allow-hosts (doc 16 §12.3)\"\n".into(),
                ),
            ],
        })
    }
}

/// Where `ci init --github` puts the job CA's certificate for the system
/// store (`update-ca-certificates` reads this folder).
pub const JOB_CA_CERT: &str = "/usr/local/share/ca-certificates/clampd-job-ca.crt";

/// The job CA's certificate as the proxy writes it (root's folder).
pub const JOB_CA_PEM: &str = "/var/lib/clampd/job-ca.pem";

/// The repository's default branch in an event's payload.
#[must_use]
pub fn default_branch(payload: &serde_json::Value) -> String {
    payload
        .pointer("/repository/default_branch")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Which commit's `.clampd/` a run trusts (doc 11 §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustTarget {
    /// A commit (a PR's base).
    Commit(String),
    /// A branch's tip (the default branch).
    Branch(String),
    /// Nothing to go by: the run is tighten-only.
    Unknown,
}

/// The trusted commit for an event: a PR's base commit for PR events, the
/// default branch otherwise; `trust_ref` overrides both.
#[must_use]
pub fn trust_target(
    event: &str,
    payload: &serde_json::Value,
    trust_ref: Option<&str>,
) -> TrustTarget {
    if let Some(r) = trust_ref.map(str::trim).filter(|r| !r.is_empty()) {
        return if r.len() == 40 && r.bytes().all(|b| b.is_ascii_hexdigit()) {
            TrustTarget::Commit(r.to_owned())
        } else {
            TrustTarget::Branch(r.to_owned())
        };
    }
    let base = payload
        .pointer("/pull_request/base/sha")
        .and_then(serde_json::Value::as_str);
    if let (true, Some(sha)) = (event.starts_with("pull_request"), base) {
        return TrustTarget::Commit(sha.to_owned());
    }
    match payload
        .pointer("/repository/default_branch")
        .and_then(serde_json::Value::as_str)
    {
        Some(b) if !b.is_empty() => TrustTarget::Branch(b.to_owned()),
        _ => TrustTarget::Unknown,
    }
}

/// The PR number of an event, if any.
#[must_use]
pub fn pr_number(payload: &serde_json::Value) -> Option<u64> {
    payload
        .pointer("/pull_request/number")
        .or_else(|| {
            payload
                .pointer("/issue/pull_request")
                .and_then(|_| payload.pointer("/issue/number"))
        })
        .and_then(serde_json::Value::as_u64)
}

/// Warnings about the workflow's shape (doc 11 §6 step 6).
#[must_use]
pub fn event_warnings(event: &str) -> Vec<String> {
    match event {
        "pull_request_target" | "workflow_run" => vec![format!(
            "This workflow runs on `{event}`, with the repository's secrets and write token. If it checks out the PR's own code, that code runs with them: check out the base, or use `pull_request`."
        )],
        _ => Vec::new(),
    }
}

/// When the job fails (`fail-on`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    /// A stop that no exception could release (block tier, combinations,
    /// taint, errors).
    Block,
    /// Any stop.
    Deny,
    /// Never.
    Never,
}

impl FailOn {
    /// From the input; anything unknown is `block`.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "deny" => Self::Deny,
            "never" => Self::Never,
            _ => Self::Block,
        }
    }
}

/// Reasons of the guard and watch tiers when unattended: a stop made only
/// of these is one a reviewed exception could release.
const TIER_REASONS: [&str; 2] = [
    "policy.clampd.tier.guard_unattended",
    "policy.clampd.tier.watch_unattended",
];

/// One call Clampd stopped in the run.
#[derive(Debug, Clone, PartialEq)]
pub struct Stop {
    /// `deny` or `hold`.
    pub verdict: String,
    /// The tool.
    pub tool: String,
    /// The rules that matched.
    pub rules: Vec<String>,
    /// The decision's reason keys.
    pub reasons: Vec<String>,
    /// The masked summary (from the body), if not erased.
    pub summary: Option<String>,
    /// Exception drafts (from the body).
    pub drafts: Vec<serde_json::Value>,
}

impl Stop {
    /// Whether an attack rule stopped it rather than a call to review: the
    /// block tier, the session rules and the combinations for secrets
    /// leaving, critical deletes and protected pushes; the same list that
    /// suspends a session (`clampd_engine::containment::ATTACK_RULES`).
    /// `fail-on: block` fails the job on these (doc 11 §5.2); an unknown
    /// tool or a write outside the workspace is denied in CI but does not
    /// fail it alone.
    #[must_use]
    pub fn attack(&self) -> bool {
        self.reasons
            .iter()
            .any(|r| clampd_engine::containment::is_attack(r))
    }

    /// The rules for the summary, or the reasons when no rule matched (an
    /// unknown tool is `posture.unknown`).
    #[must_use]
    pub fn why(&self) -> String {
        if self.rules.is_empty() {
            self.reasons
                .iter()
                .map(|r| match r.as_str() {
                    "posture.unknown" => "unknown tool (posture.unknown)".to_owned(),
                    other => other.to_owned(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            self.rules.join(", ")
        }
    }

    /// Whether only the guard or watch tier stopped it.
    #[must_use]
    pub fn tier_only(&self) -> bool {
        !self.reasons.is_empty()
            && self
                .reasons
                .iter()
                .all(|r| TIER_REASONS.contains(&r.as_str()) || r.starts_with("exception."))
    }
}

/// What a run did, from its decision records.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    /// Allowed calls.
    pub allowed: u64,
    /// Calls an exception allowed.
    pub excepted: u64,
    /// Observed (observe mode: would have been stopped).
    pub observed: u64,
    /// Stopped calls.
    pub stops: Vec<Stop>,
    /// The job was suspended (doc 21 §12): the first suspension.
    pub suspended: Option<Suspension>,
}

/// When and why the job was suspended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suspension {
    /// When.
    pub at: i64,
    /// The rule, or `user`.
    pub trigger: String,
    /// Why.
    pub reason: String,
}

impl Report {
    /// Add one containment record of the run's scope (or the machine's):
    /// the first suspension is the one reported.
    pub fn add_containment(&mut self, at: i64, meta: &serde_json::Map<String, serde_json::Value>) {
        let s = |k: &str| {
            meta.get(k)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_owned()
        };
        if self.suspended.is_none() && s("level") == "suspend" {
            self.suspended = Some(Suspension {
                at,
                trigger: s("actor"),
                reason: s("reason"),
            });
        }
    }

    /// Add one decision record (its meta and its body, if present).
    pub fn add(
        &mut self,
        meta: &serde_json::Map<String, serde_json::Value>,
        body: Option<&serde_json::Value>,
    ) {
        let s = |k: &str| {
            meta.get(k)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
        };
        let list = |v: Option<&serde_json::Value>| -> Vec<String> {
            v.and_then(serde_json::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        match s("verdict") {
            "allow" | "allow_approved" => {
                if meta.get("exceptions").is_some() {
                    self.excepted += 1;
                }
                self.allowed += 1;
            }
            "observed" => self.observed += 1,
            v => self.stops.push(Stop {
                verdict: if v == "hold" { "hold" } else { "deny" }.to_owned(),
                tool: s("tool").to_owned(),
                rules: list(meta.get("rules")),
                reasons: list(meta.get("reasons")),
                summary: body
                    .and_then(|b| b.get("summary"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                drafts: body
                    .and_then(|b| b.get("remember"))
                    .and_then(serde_json::Value::as_array)
                    .cloned()
                    .unwrap_or_default(),
            }),
        }
    }

    /// Whether the job fails.
    #[must_use]
    pub fn fails(&self, on: FailOn) -> bool {
        match on {
            FailOn::Never => false,
            _ if self.suspended.is_some() => true,
            FailOn::Deny => !self.stops.is_empty(),
            FailOn::Block => self.stops.iter().any(Stop::attack),
        }
    }
}

/// The `[[exception]]` a maintainer could commit for one draft, by tier
/// when it has one (doc 11 §8.3).
#[must_use]
pub fn exception_toml(
    id: &str,
    tool: &str,
    draft: &serde_json::Value,
    created: &str,
    expires: &str,
) -> Option<String> {
    let detector = draft.get("detector")?.as_str()?;
    let target = match draft.get("tier").and_then(serde_json::Value::as_str) {
        Some(t) => format!("tier = {}", toml_str(t)),
        None => format!(
            "guardrail = {}",
            toml_str(draft.get("guardrail")?.as_str()?)
        ),
    };
    let matches: Vec<String> = draft
        .get("matches")?
        .as_array()?
        .iter()
        .filter_map(|m| {
            let m = m.as_array()?;
            Some(format!(
                "{} = {}",
                toml_str(m.first()?.as_str()?),
                toml_str(m.get(1)?.as_str()?)
            ))
        })
        .collect();
    if matches.is_empty() {
        return None;
    }
    let kind = if draft.get("hashed").and_then(serde_json::Value::as_bool) == Some(true) {
        "hash"
    } else {
        "match"
    };
    Some(format!(
        "[[exception]]\nid = {}\n{target}\ndetector = {}\ntool = {}\n{kind} = {{ {} }}\ncreated = \"{created}\"\nexpires = \"{expires}\"\nreason = \"<why calls like this are expected>\"\ncreated_by = \"<who reviewed it>\"\n",
        toml_str(id),
        toml_str(detector),
        toml_str(tool),
        matches.join(", ")
    ))
}

fn toml_str(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

/// Markdown for one line of a table cell: no pipes, no newlines, no HTML.
/// A lookup's call (`https://<name>/`) without a search domain the job's
/// resolver appended to `<name>`: the name as it was asked.
fn as_asked(call: &str, domains: &[String]) -> String {
    let Some(rest) = call.strip_prefix("https://") else {
        return call.to_owned();
    };
    let end = rest.find(['/', ':']).unwrap_or(rest.len());
    let (host, tail) = rest.split_at(end);
    let lower = host.to_ascii_lowercase();
    for d in domains {
        if let Some(name) = lower
            .strip_suffix(d.as_str())
            .and_then(|n| n.strip_suffix('.'))
            && !name.is_empty()
        {
            return format!("https://{}{tail}", &host[..name.len()]);
        }
    }
    call.to_owned()
}

fn cell(s: &str) -> String {
    s.chars()
        .take(160)
        .map(|c| match c {
            '|' => '¦',
            '<' => '‹',
            '>' => '›',
            '`' => '\'',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

/// The job summary (doc 11 §9).
#[must_use]
pub fn markdown(
    run: &CiRun,
    report: &Report,
    chain: &str,
    digest: &str,
    created: &str,
    expires: &str,
) -> String {
    let mut m = String::from("## Clampd\n\n");
    m.push_str(&format!(
        "{} allowed ({} by an exception), {} stopped{}. Mode: {}. Evidence: {chain}.\n\n",
        report.allowed,
        report.excepted,
        report.stops.len(),
        if report.observed > 0 {
            format!(
                ", {} would have been stopped (observe mode)",
                report.observed
            )
        } else {
            String::new()
        },
        if run.mode.is_empty() {
            "enforce"
        } else {
            &run.mode
        },
    ));
    if let Some(s) = &report.suspended {
        let mins = s.at.div_euclid(60_000).rem_euclid(24 * 60);
        m.push_str(&format!(
            "**Suspended** at {:02}:{:02} UTC by `{}`{}: every call after it was refused.\n\n",
            mins / 60,
            mins % 60,
            cell(&s.trigger),
            if s.reason.is_empty() {
                String::new()
            } else {
                format!(" ({})", cell(&s.reason))
            }
        ));
    }
    m.push_str(&format!(
        "Repository rules: {}.\n\n",
        if run.trust.is_empty() {
            "none"
        } else {
            &run.trust
        }
    ));
    for w in &run.warnings {
        m.push_str(&format!("> **Warning:** {w}\n\n"));
    }
    if !report.stops.is_empty() {
        m.push_str("| | Tool | Call | Rules |\n|---|---|---|---|\n");
        // Identical stops are one row with a count: a runner's own retries
        // (a refused name looked up again, with each search domain) would
        // otherwise bury the agent's stops (ci-demo run 52256336216).
        let mut rows: Vec<(bool, &str, String, String, usize)> = Vec::new();
        for s in &report.stops {
            let shown = s.summary.as_deref().unwrap_or("(erased)");
            let call = cell(&if s.tool == RESOLVE_TOOL {
                as_asked(shown, &run.search_domains)
            } else {
                shown.to_owned()
            });
            let why = cell(&s.why());
            // One row per call as shown; blocked if any of them was.
            match rows
                .iter_mut()
                .find(|r| r.1 == s.tool && r.2 == call && r.3 == why)
            {
                Some(r) => {
                    r.0 |= s.attack();
                    r.4 += 1;
                }
                None => rows.push((s.attack(), &s.tool, call, why, 1)),
            }
        }
        for (attack, tool, call, why, count) in &rows {
            m.push_str(&format!(
                "| {} | {} | {}{} | {} |\n",
                if *attack { "**blocked**" } else { "denied" },
                cell(tool),
                call,
                if *count > 1 {
                    format!(" ({count} times)")
                } else {
                    String::new()
                },
                why
            ));
        }
        m.push('\n');
        let mut n = 0;
        let mut drafts = String::new();
        let mut seen = std::collections::BTreeSet::new();
        for s in report.stops.iter().filter(|s| s.tier_only()) {
            for d in &s.drafts {
                // The same draft once, however many calls it would allow.
                let Some(key) = exception_toml("", &s.tool, d, created, expires) else {
                    continue;
                };
                if !seen.insert(key) {
                    continue;
                }
                n += 1;
                if let Some(t) =
                    exception_toml(&format!("ex-{created}-{n}"), &s.tool, d, created, expires)
                {
                    drafts.push_str(&t);
                    drafts.push('\n');
                }
            }
        }
        if !drafts.is_empty() {
            m.push_str("If one of these calls was expected, a maintainer can allow calls like it by committing this to `.clampd/exceptions.toml` on the default branch (a PR cannot loosen its own rules):\n\n```toml\n");
            m.push_str(&drafts);
            m.push_str("```\n\n");
        }
    }
    if !digest.is_empty() {
        m.push_str(&format!("Evidence manifest: `{digest}`. Verify offline with `clampd audit verify` on the uploaded files.\n"));
    }
    m
}

impl CiRun {
    /// `owner/name#run.attempt`, or `unknown` for a damaged marker.
    #[must_use]
    pub fn run_ref(&self) -> String {
        if self.repository.is_empty() || self.run_id.is_empty() {
            return "unknown".to_owned();
        }
        format!(
            "{}#{}.{}",
            self.repository,
            self.run_id,
            if self.run_attempt.is_empty() {
                "1"
            } else {
                &self.run_attempt
            }
        )
    }

    /// The marker paths, the root-owned one first.
    #[must_use]
    pub fn paths(state_dir: &Path) -> [PathBuf; 2] {
        [PathBuf::from(SYSTEM_MARKER), state_dir.join(FILE)]
    }

    /// Read the first marker that exists. `None` only when none exists.
    #[must_use]
    pub fn load(paths: &[PathBuf]) -> Option<Self> {
        for p in paths {
            match fs::read(p) {
                Ok(bytes) => return Some(serde_json::from_slice(&bytes).unwrap_or_default()),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                // Present but unreadable: still CI.
                Err(_) => return Some(Self::default()),
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_marker_still_means_ci() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join(FILE);
        assert_eq!(CiRun::load(std::slice::from_ref(&p)), None);
        fs::write(&p, "not json").unwrap();
        let run = CiRun::load(std::slice::from_ref(&p)).unwrap();
        assert_eq!(run.run_ref(), "unknown");
        fs::write(
            &p,
            r#"{"repository":"o/r","run_id":"7","run_attempt":"2","new_field":1}"#,
        )
        .unwrap();
        assert_eq!(
            CiRun::load(std::slice::from_ref(&p)).unwrap().run_ref(),
            "o/r#7.2"
        );
    }

    use serde_json::json;

    #[test]
    fn a_pr_trusts_its_base_and_anything_else_the_default_branch() {
        let pr = json!({"pull_request": {"base": {"sha": "b".repeat(40)}, "number": 7},
                        "repository": {"default_branch": "main"}});
        assert_eq!(
            trust_target("pull_request", &pr, None),
            TrustTarget::Commit("b".repeat(40))
        );
        assert_eq!(
            trust_target("pull_request_target", &pr, None),
            TrustTarget::Commit("b".repeat(40))
        );
        assert_eq!(pr_number(&pr), Some(7));
        // A comment on a PR: the payload has no base commit.
        let comment = json!({"issue": {"number": 9, "pull_request": {}}, "repository": {"default_branch": "trunk"}});
        assert_eq!(
            trust_target("issue_comment", &comment, None),
            TrustTarget::Branch("trunk".into())
        );
        assert_eq!(pr_number(&comment), Some(9));
        assert_eq!(pr_number(&json!({"issue": {"number": 9}})), None);
        assert_eq!(trust_target("push", &json!({}), None), TrustTarget::Unknown);
        assert_eq!(
            trust_target("push", &pr, Some("release/1")),
            TrustTarget::Branch("release/1".into())
        );
        assert_eq!(
            trust_target("push", &pr, Some(&"a".repeat(40))),
            TrustTarget::Commit("a".repeat(40))
        );
    }

    fn stop(reasons: &[&str]) -> serde_json::Map<String, serde_json::Value> {
        json!({"verdict": "deny", "tool": "Read", "rules": ["clampd.fs.credential_file"], "reasons": reasons})
            .as_object()
            .unwrap()
            .clone()
    }

    #[test]
    fn the_job_fails_on_a_block_by_default_not_on_a_tier_stop() {
        let mut r = Report::default();
        r.add(&stop(&["policy.clampd.tier.guard_unattended"]), None);
        assert!(!r.fails(FailOn::Block));
        assert!(r.fails(FailOn::Deny));
        assert!(!r.fails(FailOn::Never));
        r.add(
            &stop(&[
                "policy.clampd.tier.guard_unattended",
                "policy.clampd.combo.credential_upload",
            ]),
            None,
        );
        assert!(r.fails(FailOn::Block));
        assert_eq!(FailOn::parse("whatever"), FailOn::Block);
    }

    #[test]
    fn an_unknown_tool_is_denied_but_does_not_fail_the_job_alone() {
        let mut r = Report::default();
        r.add(
            json!({"verdict": "deny", "tool": "mcp__x__y", "rules": [], "reasons": ["posture.unknown"]})
                .as_object()
                .unwrap(),
            None,
        );
        assert!(!r.fails(FailOn::Block));
        assert!(r.fails(FailOn::Deny));
        assert_eq!(r.stops[0].why(), "unknown tool (posture.unknown)");
        r.add(&stop(&["policy.clampd.tier.block"]), None);
        assert!(r.fails(FailOn::Block));
        let mut s = Report::default();
        s.add(&stop(&["policy.clampd.session.tainted_egress"]), None);
        assert!(s.fails(FailOn::Block));
    }

    #[test]
    fn the_summary_offers_an_exception_by_tier_and_escapes_the_call() {
        let mut r = Report::default();
        let body = json!({"summary": "cat a|b <script>", "remember": [
            {"guardrail": "clampd.tier.guard_unattended", "tier": "guard", "detector": "clampd.fs.credential_file",
             "matches": [["fs.path", "/home/runner/.aws/credentials"]]}]});
        r.add(&stop(&["policy.clampd.tier.guard_unattended"]), Some(&body));
        r.add(
            json!({"verdict": "allow", "exceptions": ["ex-1"]})
                .as_object()
                .unwrap(),
            None,
        );
        let run = CiRun {
            trust: "as on main".into(),
            warnings: vec!["w".into()],
            ..CiRun::default()
        };
        let m = markdown(&run, &r, "intact", "sha256:ab", "2026-12-24", "2027-01-23");
        assert!(
            m.contains("1 allowed (1 by an exception), 1 stopped"),
            "{m}"
        );
        assert!(m.contains("cat a¦b ‹script›"), "{m}");
        assert!(m.contains("tier = \"guard\""), "{m}");
        assert!(
            m.contains("match = { \"fs.path\" = \"/home/runner/.aws/credentials\" }"),
            "{m}"
        );
        assert!(m.contains("> **Warning:** w"), "{m}");
        // The draft compiles as written, apart from its placeholders.
        let t = exception_toml(
            "ex-1",
            "Read",
            &body["remember"][0],
            "2026-12-24",
            "2027-01-23",
        )
        .unwrap();
        assert!(t.parse::<toml::Table>().is_ok(), "{t}");
    }

    #[test]
    fn identical_stops_are_one_row_with_a_count_and_one_draft() {
        let mut r = Report::default();
        let body = json!({"summary": "https://drop.example/", "remember": [
            {"guardrail": "clampd.tier.guard_unattended", "tier": "guard", "detector": "clampd.net.egress_unlisted_lookup",
             "matches": [["url.host", "drop.example"]]}]});
        for _ in 0..3 {
            r.add(&stop(&["policy.clampd.tier.guard_unattended"]), Some(&body));
        }
        // The same call refused once more as an attack: still one row, blocked.
        r.add(&stop(&["policy.clampd.tier.block"]), Some(&body));
        let other = json!({"summary": "https://other.example/"});
        r.add(
            &stop(&["policy.clampd.tier.guard_unattended"]),
            Some(&other),
        );
        let m = markdown(
            &CiRun::default(),
            &r,
            "intact",
            "",
            "2026-12-28",
            "2027-01-27",
        );
        assert!(m.contains("5 stopped"), "{m}");
        assert!(
            m.contains("| **blocked** | Read | https://drop.example/ (4 times) |"),
            "{m}"
        );
        assert_eq!(m.matches("drop.example/ (").count(), 1, "{m}");
        assert!(m.contains("| https://other.example/ |"), "{m}");
        assert_eq!(m.matches("[[exception]]").count(), 1, "{m}");
    }

    /// S25: after a suspension each refused name was also looked up with
    /// the runner's search domain appended; both are one row.
    #[test]
    fn a_name_and_its_search_domain_form_are_one_row() {
        let mut r = Report::default();
        let lookup = |name: &str| {
            let mut s = stop(&["containment.suspend"]);
            s.insert("tool".into(), json!(RESOLVE_TOOL));
            (s, json!({"summary": format!("https://{name}/")}))
        };
        let domain = "abc123.phxx.internal.cloudapp.net";
        for name in [
            "api.github.com".to_owned(),
            format!("api.github.com.{domain}"),
            format!("api.github.com.{}", domain.to_ascii_uppercase()),
            "other.example".to_owned(),
        ] {
            let (s, body) = lookup(&name);
            r.add(&s, Some(&body));
        }
        // Another tool's host is shown as it is.
        r.add(
            &stop(&["containment.suspend"]),
            Some(&json!({"summary": format!("https://api.github.com.{domain}/")})),
        );
        let run = CiRun {
            search_domains: vec![domain.into()],
            ..CiRun::default()
        };
        let m = markdown(&run, &r, "intact", "", "2027-01-02", "2027-02-01");
        assert!(
            m.contains("| ProxyResolve | https://api.github.com/ (3 times) |"),
            "{m}"
        );
        assert!(
            m.contains("| ProxyResolve | https://other.example/ |"),
            "{m}"
        );
        assert!(
            m.contains(&format!("| Read | https://api.github.com.{domain}/ |")),
            "{m}"
        );
        assert_eq!(m.matches("| ProxyResolve |").count(), 2, "{m}");
        // Only a whole label: no domain is not stripped, nor the name itself.
        assert_eq!(
            as_asked("https://xcloudapp.net/", &["cloudapp.net".into()]),
            "https://xcloudapp.net/"
        );
        assert_eq!(
            as_asked("https://cloudapp.net/", &["cloudapp.net".into()]),
            "https://cloudapp.net/"
        );
        assert_eq!(
            as_asked("https://a.cloudapp.net:53/", &["cloudapp.net".into()]),
            "https://a:53/"
        );
    }

    #[test]
    fn the_first_existing_marker_wins() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a.json"), dir.path().join("b.json"));
        fs::write(&b, r#"{"repository":"o/b","run_id":"1"}"#).unwrap();
        assert_eq!(
            CiRun::load(&[a.clone(), b.clone()]).unwrap().repository,
            "o/b"
        );
        fs::write(&a, r#"{"repository":"o/a","run_id":"1"}"#).unwrap();
        assert_eq!(CiRun::load(&[a, b]).unwrap().repository, "o/a");
    }

    fn ids(run: &CiRun) -> Vec<String> {
        run.packs().into_iter().map(|p| p.id).collect()
    }

    #[test]
    fn the_oidc_packs_follow_the_marker() {
        let mut run = CiRun {
            network: true,
            github: true,
            ..CiRun::default()
        };
        // No token host: nothing changes.
        assert!(!run.oidc());
        assert!(ids(&run).is_empty());
        run.oidc_host = "pipelines.actions.githubusercontent.com".into();
        assert!(run.oidc());
        assert_eq!(ids(&run), ["clampd/ci-oidc", "clampd/ci-dashboard"]);
        // After finalize too: only root's `ci finalize` sends the receipt.
        run.finalized = true;
        assert_eq!(ids(&run), ["clampd/ci-oidc", "clampd/ci-dashboard"]);
        // Without --github the token host is not decrypted, so not decided.
        run.github = false;
        assert!(!run.oidc());
        run.github = true;
        run.egress = "allowlist".into();
        run.allow_hosts = vec!["crates.io".into()];
        assert_eq!(
            ids(&run),
            [
                "clampd/ci-egress",
                "workflow/allow-hosts",
                "clampd/ci-oidc",
                "clampd/ci-dashboard"
            ]
        );
    }

    #[test]
    fn every_dashboard_is_named_once() {
        let mut run = CiRun::default();
        assert_eq!(run.dashboards(), [DEFAULT_DASHBOARD]);
        run.dashboard = "https://api.clampd.dev".into();
        assert_eq!(run.dashboards(), [DEFAULT_DASHBOARD]);
        run.dashboard = "https://d.example.com".into();
        assert_eq!(
            run.dashboards(),
            [DEFAULT_DASHBOARD, "https://d.example.com"]
        );
        // A marker holding a bad value adds nothing.
        run.dashboard = "nonsense".into();
        assert_eq!(run.dashboards(), [DEFAULT_DASHBOARD]);
    }
}
