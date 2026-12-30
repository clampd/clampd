//! `clampd policy lint | test | simulate` (doc 09).

use std::io::Write;
use std::path::PathBuf;

use clampd_policy::load::{Policy, Selection};
use clampd_policy::logs::{self, Format};
use clampd_policy::report::{
    BundleInfo, Count, LintReport, REPORT_VERSION, Severity, SimulationReport,
};
use clampd_policy::{bundle_info, lint, simulate, testing};

/// Exit codes (doc 09 §9).
const OK: u8 = 0;
const FAILED: u8 = 1;
const CONFIG: u8 = 2;

#[derive(clap::Args, Debug, Clone)]
pub(crate) struct Common {
    /// Profile file (default: ./.clampd/profile.toml, else a laptop_dev profile).
    #[arg(long)]
    profile: Option<PathBuf>,
    /// Pack directory; repeatable (default: ./.clampd/packs/*).
    #[arg(long = "pack")]
    packs: Vec<PathBuf>,
    /// Leave out the built-in baseline pack.
    #[arg(long)]
    no_baseline: bool,
    /// Override the profile's mode: laptop_dev, managed, ci or server.
    #[arg(long)]
    mode: Option<String>,
    /// Print the report as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(clap::Subcommand, Debug)]
pub(crate) enum Command {
    /// Compile strictly and check that every part of the policy can fire.
    Lint {
        #[command(flatten)]
        common: Common,
        /// Count warnings as failures.
        #[arg(long)]
        deny_warnings: bool,
    },
    /// Run inline tests and pack fixtures through the engine.
    Test {
        #[command(flatten)]
        common: Common,
        /// Only cases whose name contains this text.
        #[arg(long)]
        filter: Option<String>,
    },
    /// Replay logged agent calls and report what the policy would have done.
    Simulate(Box<SimulateArgs>),
}

#[derive(clap::Args, Debug)]
pub(crate) struct SimulateArgs {
    #[command(flatten)]
    common: Common,
    /// Log files or directories of `*.jsonl` (default: this project's Claude
    /// Code session logs).
    logs: Vec<PathBuf>,
    /// Log format: calls or claude-code (default: guessed per file).
    #[arg(long)]
    format: Option<String>,
    /// Only calls newer than this: for example 30m, 24h, 7d.
    #[arg(long)]
    since: Option<String>,
    /// Compare with this profile.
    #[arg(long)]
    against_profile: Option<PathBuf>,
    /// Compare with these packs; repeatable.
    #[arg(long = "against-pack")]
    against_packs: Vec<PathBuf>,
    /// Held or denied calls to list.
    #[arg(long, default_value_t = 20)]
    show: usize,
    /// Show argument hashes instead of argument summaries.
    #[arg(long)]
    redact: bool,
}

fn load(c: &Common) -> Result<Policy, String> {
    // An unknown mode is a usage error (exit 2), not a lint finding.
    if let Some(m) = &c.mode
        && !clampd_policy::load::MODES.contains(&m.as_str())
    {
        return Err(format!(
            "--mode {m:?} is not one of {}",
            clampd_policy::load::MODES.join(", ")
        ));
    }
    let project = std::env::current_dir().map_err(|e| format!("current directory: {e}"))?;
    // Without a selection, the layers the hook reads, with its own reader:
    // the user's (`~/.config/clampd`, packs/local included) and then this
    // project's `.clampd/` (doc 26 D6). The project's is checked whether or
    // not it is trusted, since lint is how it is checked before trusting.
    if c.profile.is_none() && c.packs.is_empty() && !c.no_baseline {
        use clampd_hook::workspace::{policy, read_layer};
        let mut layers = Vec::new();
        if let Some(env) = crate::hook::env() {
            layers.push(read_layer("user", &env.config_dir)?);
        }
        layers.push(read_layer("repository", &project.join(".clampd"))?);
        return Ok(policy(&layers.iter().collect::<Vec<_>>(), false));
    }
    Policy::load(&Selection {
        profile: c.profile.clone(),
        packs: c.packs.clone(),
        no_baseline: c.no_baseline,
        project,
    })
}

fn header(out: &mut impl Write, b: &BundleInfo) {
    let digest = b.digest.strip_prefix("sha256:").unwrap_or(&b.digest);
    let packs: Vec<String> = b
        .packs
        .iter()
        .map(|p| format!("{} {}", p.id, p.version))
        .collect();
    let _ = writeln!(
        out,
        "bundle {} · mode {} · {}",
        digest.get(..12).unwrap_or(digest),
        b.mode,
        if packs.is_empty() {
            "no packs".into()
        } else {
            packs.join(", ")
        }
    );
}

fn json(out: &mut impl Write, v: &impl serde::Serialize) {
    match serde_json::to_string_pretty(v) {
        Ok(s) => {
            let _ = writeln!(out, "{s}");
        }
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "clampd: {e}");
        }
    }
}

fn fail(msg: &str) -> u8 {
    let _ = writeln!(std::io::stderr(), "clampd: {msg}");
    CONFIG
}

pub(crate) fn run(cmd: Command, out: &mut impl Write) -> u8 {
    match cmd {
        Command::Lint {
            common,
            deny_warnings,
        } => cmd_lint(&common, deny_warnings, out),
        Command::Test { common, filter } => cmd_test(&common, filter, out),
        Command::Simulate(args) => cmd_simulate(&args, out),
    }
}

fn cmd_lint(c: &Common, deny_warnings: bool, out: &mut impl Write) -> u8 {
    let policy = match load(c) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let mode = c.mode.clone().unwrap_or_else(|| policy.mode());
    let (bundle, findings) = lint::lint(&policy, Some(&mode));
    let count = |s: Severity| {
        u32::try_from(findings.iter().filter(|f| f.severity == s).count()).unwrap_or(u32::MAX)
    };
    let report = LintReport {
        v: REPORT_VERSION,
        bundle: bundle.as_ref().map(|b| bundle_info(&policy, b, &mode)),
        errors: count(Severity::Error),
        warnings: count(Severity::Warning),
        findings,
    };
    if c.json {
        json(out, &report);
    } else {
        if let Some(b) = &report.bundle {
            header(out, b);
        }
        for f in &report.findings {
            let sev = match f.severity {
                Severity::Error => "error",
                Severity::Warning => "warning",
            };
            let _ = writeln!(
                out,
                "{}  {}  {} {}  {}",
                f.source,
                f.rule.as_deref().unwrap_or("-"),
                f.id,
                sev,
                f.message
            );
        }
        let _ = writeln!(
            out,
            "{} errors, {} warnings",
            report.errors, report.warnings
        );
    }
    if report.errors > 0 || (deny_warnings && report.warnings > 0) {
        FAILED
    } else {
        OK
    }
}

fn cmd_test(c: &Common, filter: Option<String>, out: &mut impl Write) -> u8 {
    let policy = match load(c) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let opts = testing::Options {
        modes: c.mode.iter().cloned().collect(),
        filter,
    };
    let report = match testing::run(&policy, &opts) {
        Ok(r) => r,
        Err(errors) => {
            for e in &errors {
                let _ = writeln!(
                    std::io::stderr(),
                    "{}  {}  {}",
                    e.source,
                    e.rule.as_deref().unwrap_or("-"),
                    e.message
                );
            }
            return fail(
                "the policy does not compile or its fixtures cannot be read (run `clampd policy lint`)",
            );
        }
    };
    if c.json {
        json(out, &report);
    } else {
        for b in &report.bundles {
            header(out, b);
        }
        for f in report.cases.iter().filter(|f| !f.pass) {
            let _ = writeln!(
                out,
                "FAIL {}/{}: {} [{}] want {}, got {}{}\n     reasons {:?} findings {:?}",
                f.pack,
                f.file,
                f.name,
                f.mode,
                f.want,
                if f.got.is_empty() { "nothing" } else { &f.got },
                f.problem
                    .as_ref()
                    .map_or_else(String::new, |p| format!(" ({p})")),
                f.reasons,
                f.findings
            );
        }
        for d in &report.silent_detectors {
            let _ = writeln!(out, "FAIL {d}: no attack fixture fires it");
        }
        let _ = writeln!(
            out,
            "{} passed, {} failed ({} fixture checks, {} inline tests passed at compile)",
            report.passed,
            report.failed,
            report.cases.len(),
            report.inline_tests
        );
    }
    if report.failed > 0 { FAILED } else { OK }
}

fn duration_ms(s: &str) -> Option<i64> {
    let (n, unit) = s.split_at(s.len().checked_sub(1)?);
    let n: i64 = n.parse().ok()?;
    let ms = match unit {
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return None,
    };
    n.checked_mul(ms)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn line_of(counts: &[Count], limit: usize) -> String {
    if counts.is_empty() {
        return "none".into();
    }
    let mut parts: Vec<String> = counts
        .iter()
        .take(limit)
        .map(|c| format!("{} {}", c.name, c.count))
        .collect();
    if counts.len() > limit {
        parts.push(format!("and {} more", counts.len() - limit));
    }
    parts.join(" · ")
}

fn print_simulation(out: &mut impl Write, r: &SimulationReport) {
    header(out, &r.bundle);
    if let Some(a) = &r.against {
        let _ = write!(out, "against ");
        header(out, a);
    }
    let skipped: u64 = r.skipped.iter().map(|c| c.count).sum();
    let _ = writeln!(
        out,
        "{} calls in {} sessions; {skipped} log lines skipped",
        r.calls, r.sessions
    );
    let _ = writeln!(out, "verdicts: {}", line_of(&r.verdicts, 8));
    let _ = writeln!(out, "detectors: {}", line_of(&r.detectors, 10));
    let _ = writeln!(out, "guardrails: {}", line_of(&r.guardrails, 10));
    if !r.unmapped_tools.is_empty() {
        let _ = writeln!(
            out,
            "unmapped tools (decided as unknown): {}",
            line_of(&r.unmapped_tools, 10)
        );
    }
    if r.after_denied > 0 {
        let _ = writeln!(
            out,
            "{} calls came after a call this policy would have denied in the same session; they ran only because nothing blocked it",
            r.after_denied
        );
    }
    let row = |out: &mut dyn Write, c: &clampd_policy::report::SimulatedCall| {
        let session: String = c.session.chars().take(8).collect();
        let _ = writeln!(
            out,
            "  {}  {session}  {}  {}{}  {}\n      reasons {:?} findings {:?}",
            logs::format_time(c.at),
            c.tool,
            c.verdict,
            c.against
                .as_ref()
                .map_or_else(String::new, |a| format!(" (was {a})")),
            c.summary,
            c.reasons,
            c.findings
        );
    };
    if !r.not_allowed.is_empty() {
        let _ = writeln!(out, "held or denied (first {}):", r.not_allowed.len());
        for c in &r.not_allowed {
            row(out, c);
        }
    }
    if r.against.is_some() {
        let _ = writeln!(out, "verdicts changed: {}", r.changed.len());
        for c in &r.changed {
            row(out, c);
        }
    }
}

fn cmd_simulate(a: &SimulateArgs, out: &mut impl Write) -> u8 {
    let c = &a.common;
    let policy = match load(c) {
        Ok(p) => p,
        Err(e) => return fail(&e),
    };
    let mode = c.mode.clone().unwrap_or_else(|| policy.mode());
    let format = match a.format.as_deref() {
        None => None,
        Some("calls") => Some(Format::Calls),
        Some("claude-code") => Some(Format::ClaudeCode),
        Some(other) => return fail(&format!("--format {other:?}: use calls or claude-code")),
    };
    let since = match a.since.as_deref().map(|s| duration_ms(s).ok_or(s)) {
        None => None,
        Some(Ok(ms)) => Some(now_ms().saturating_sub(ms)),
        Some(Err(s)) => {
            return fail(&format!(
                "--since {s:?}: use a number and m, h or d, for example 7d"
            ));
        }
    };
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    let mut paths = a.logs.clone();
    if paths.is_empty() {
        let cwd = std::env::current_dir().unwrap_or_default();
        let dir = logs::claude_code_dir(&home, &cwd);
        if !dir.is_dir() {
            return fail(&format!(
                "no Claude Code logs for this project in {}; pass log files",
                dir.display()
            ));
        }
        paths.push(dir);
    }
    let mut read = logs::Read::default();
    for p in &paths {
        let files = if p.is_dir() {
            match logs::jsonl_files(p) {
                Ok(f) => f,
                Err(e) => return fail(&e),
            }
        } else {
            vec![p.clone()]
        };
        for f in files {
            if let Err(e) = logs::read_file(&f, format, &mut read) {
                return fail(&e);
            }
        }
    }
    if let Some(t) = since {
        read.calls.retain(|c| c.at >= t);
    }
    let engine = match policy.compile(Some(&mode)) {
        Ok(b) => clampd_policy::engine(b),
        Err(_) => return fail("the policy does not compile (run `clampd policy lint`)"),
    };
    let info = bundle_info(&policy, engine.bundle(), &mode);
    let against = if a.against_profile.is_some() || !a.against_packs.is_empty() {
        let sel = Selection {
            profile: a.against_profile.clone().or_else(|| c.profile.clone()),
            packs: if a.against_packs.is_empty() {
                c.packs.clone()
            } else {
                a.against_packs.clone()
            },
            no_baseline: c.no_baseline,
            project: std::env::current_dir().unwrap_or_default(),
        };
        let other = match Policy::load(&sel) {
            Ok(p) => p,
            Err(e) => return fail(&e),
        };
        let other_mode = c.mode.clone().unwrap_or_else(|| other.mode());
        match other.compile(Some(&other_mode)) {
            Ok(b) => {
                let i = bundle_info(&other, &b, &other_mode);
                Some((clampd_policy::engine(b), i))
            }
            Err(_) => return fail("the --against policy does not compile"),
        }
    } else {
        None
    };
    // Temp directories, both as named and as the real path: on macOS `/tmp`
    // is `/private/tmp` and `$TMPDIR` is under `/private/var`, and the
    // engine does not resolve symbolic links.
    let mut extra_roots: Vec<String> = Vec::new();
    for t in [std::env::temp_dir(), PathBuf::from("/tmp")] {
        for p in [Some(t.clone()), std::fs::canonicalize(&t).ok()]
            .into_iter()
            .flatten()
        {
            let s = p.display().to_string().trim_end_matches('/').to_owned();
            if !s.is_empty() && !extra_roots.contains(&s) {
                extra_roots.push(s);
            }
        }
    }
    let opts = simulate::Options {
        show: a.show,
        redact: a.redact,
        home: home.display().to_string(),
        extra_roots,
    };
    let report = simulate::simulate(
        &engine,
        info,
        against.as_ref().map(|(e, i)| (e, i.clone())),
        &read.calls,
        &read.skipped,
        &opts,
    );
    if c.json {
        json(out, &report);
    } else {
        print_simulation(out, &report);
    }
    OK
}
