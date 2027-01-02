//! `clampd ci init` and `clampd ci finalize` end to end, in the job-user
//! layout (doc 11 §6, §7, §9): real git repositories, real hook calls. The
//! `--system` layout needs root and runs in the workflow test (doc 11 §15).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Job {
    _dir: tempfile::TempDir,
    home: PathBuf,
    work: PathBuf,
    temp: PathBuf,
    event: PathBuf,
    summary: PathBuf,
    output: PathBuf,
}

fn git(dir: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git runs");
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_owned()
}

fn exception(home: &Path) -> String {
    format!(
        "[[exception]]\nid = \"ex-ci-aws\"\ntier = \"guard\"\ndetector = \"clampd.fs.credential_file\"\n\
         tool = \"Read\"\nmatch = {{ \"fs.path\" = \"{}/.aws/credentials\" }}\ncreated = \"2026-12-20\"\n\
         expires = \"2027-03-01\"\nreason = \"the deploy check reads it\"\ncreated_by = \"maintainer\"\n",
        home.display()
    )
}

/// A repository whose default branch has a reviewed exception, and a PR
/// checkout; `change` makes the PR edit `.clampd/` too.
fn job(change: bool) -> Job {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().canonicalize().expect("canonical");
    let home = root.join("home");
    let temp = root.join("tmp");
    for d in [&home, &temp] {
        fs::create_dir_all(d).unwrap();
    }
    let origin = root.join("origin.git");
    git(
        &root,
        &[
            "init",
            "-q",
            "--bare",
            "-b",
            "main",
            origin.to_str().unwrap(),
        ],
    );
    let base = root.join("base");
    git(
        &root,
        &[
            "clone",
            "-q",
            origin.to_str().unwrap(),
            base.to_str().unwrap(),
        ],
    );
    git(&base, &["checkout", "-q", "-b", "main"]);
    fs::create_dir_all(base.join(".clampd")).unwrap();
    fs::write(base.join(".clampd/exceptions.toml"), exception(&home)).unwrap();
    fs::write(base.join("README.md"), "app\n").unwrap();
    git(&base, &["add", "."]);
    git(&base, &["commit", "-q", "-m", "base"]);
    git(&base, &["push", "-q", "origin", "main"]);
    let base_sha = git(&base, &["rev-parse", "HEAD"]);

    let work = root.join("work");
    git(
        &root,
        &[
            "clone",
            "-q",
            origin.to_str().unwrap(),
            work.to_str().unwrap(),
        ],
    );
    git(&work, &["checkout", "-q", "-b", "pr"]);
    fs::write(work.join("README.md"), "app, changed by the PR\n").unwrap();
    if change {
        let mut ex = fs::read_to_string(work.join(".clampd/exceptions.toml")).unwrap();
        ex.push_str(
            &exception(&home)
                .replace("ex-ci-aws", "ex-pr")
                .replace("/.aws/credentials", "/.aws/config"),
        );
        fs::write(work.join(".clampd/exceptions.toml"), ex).unwrap();
    }
    git(&work, &["commit", "-q", "-am", "pr"]);
    // A shallow PR checkout does not have the base commit: init fetches it.
    let event = root.join("event.json");
    fs::write(
        &event,
        serde_json::json!({
            "pull_request": { "number": 5, "base": { "sha": base_sha } },
            "repository": { "default_branch": "main" },
        })
        .to_string(),
    )
    .unwrap();
    Job {
        home,
        work,
        temp,
        event,
        summary: root.join("summary.md"),
        output: root.join("output.txt"),
        _dir: dir,
    }
}

fn clampd(j: &Job, args: &[&str], extra: &[(&str, &str)]) -> Output {
    command(j, args, extra).output().expect("runs")
}

/// `clampd` with `input` on its standard input (`ci init --credentials`).
fn clampd_with(j: &Job, args: &[&str], extra: &[(&str, &str)], input: &str) -> Output {
    let mut child = command(j, args, extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("runs");
    use std::io::Write as _;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().expect("runs")
}

fn command(j: &Job, args: &[&str], extra: &[(&str, &str)]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_clampd"));
    c.args(args)
        .current_dir(&j.work)
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &j.home)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GITHUB_WORKSPACE", &j.work)
        .env("GITHUB_EVENT_NAME", "pull_request")
        .env("GITHUB_EVENT_PATH", &j.event)
        .env("GITHUB_REPOSITORY", "acme/app")
        .env("GITHUB_RUN_ID", "42")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_STEP_SUMMARY", &j.summary)
        .env("GITHUB_OUTPUT", &j.output)
        .env("RUNNER_TEMP", &j.temp);
    for (k, v) in extra {
        c.env(k, v);
    }
    c
}

/// One Read through the hook, as Claude Code would send it.
fn read(j: &Job, session: &str, path: &str) -> String {
    let event = serde_json::json!({
        "session_id": session,
        "transcript_path": "/dev/null",
        "cwd": j.work.display().to_string(),
        "hook_event_name": "PreToolUse",
        "permission_mode": "auto",
        "tool_name": "Read",
        "tool_input": { "file_path": path },
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_clampd"))
        .args(["hook", "claude-code"])
        .current_dir(&j.work)
        .env_clear()
        .env("HOME", &j.home)
        .env("CLAUDE_CODE_SESSION_ATTENDED", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("hook runs");
    use std::io::Write as _;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(event.to_string().as_bytes())
        .unwrap();
    String::from_utf8_lossy(&child.wait_with_output().unwrap().stdout).into_owned()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn a_reviewed_base_exception_applies_and_the_run_is_summarized() {
    let j = job(false);
    let o = clampd(&j, &["ci", "init"], &[]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("trusted, as on "), "{}", text(&o));
    let settings = fs::read_to_string(j.home.join(".claude/settings.json")).unwrap();
    assert!(settings.contains("hook claude-code"), "{settings}");
    assert!(
        settings.contains("\"SessionStart\""),
        "ci init marks the agent started: {settings}"
    );

    let aws = format!("{}/.aws/credentials", j.home.display());
    assert_eq!(read(&j, "s1", &aws), "", "allowed by the base exception");
    let env_file = format!("{}/.env", j.work.display());
    let denied = read(&j, "s1", &env_file);
    assert!(
        denied.contains("in CI") && denied.contains("Nobody can approve"),
        "{denied}"
    );

    let o = clampd(&j, &["ci", "finalize"], &[]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "a tier stop does not fail by default: {}",
        text(&o)
    );
    let summary = fs::read_to_string(&j.summary).unwrap();
    assert!(
        summary.contains("1 allowed (1 by an exception), 1 stopped"),
        "{summary}"
    );
    assert!(summary.contains("trusted, as on "), "{summary}");
    assert!(
        summary.contains("tier = \"guard\""),
        "the draft for .env: {summary}"
    );
    assert!(summary.contains("Evidence: intact"), "{summary}");
    let output = fs::read_to_string(&j.output).unwrap();
    assert!(output.contains("failed=false"), "{output}");
    let folder = j.temp.join("clampd-evidence");
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(folder.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["run"], "acme/app#42.1");
    for f in manifest["files"].as_array().unwrap() {
        assert!(folder.join(f["name"].as_str().unwrap()).is_file(), "{f}");
    }

    // The offered exception compiles as written.
    let draft = summary
        .split("```toml\n")
        .nth(1)
        .and_then(|t| t.split("```").next())
        .expect("a toml block");
    let lint = j.temp.join("lint");
    fs::create_dir_all(lint.join(".clampd")).unwrap();
    fs::write(lint.join(".clampd/exceptions.toml"), draft).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_clampd"))
        .args(["policy", "lint"])
        .current_dir(&lint)
        .env("HOME", &j.home)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{draft}\n{}", text(&o));

    // fail-on deny fails on the same run.
    let o = clampd(&j, &["ci", "finalize"], &[("CLAMPD_FAIL_ON", "deny")]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
}

#[test]
fn a_pr_that_changes_clampd_cannot_loosen_its_rules() {
    let j = job(true);
    let o = clampd(&j, &["ci", "init"], &[]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("can only add rules"), "{}", text(&o));
    let aws = format!("{}/.aws/credentials", j.home.display());
    let r = read(&j, "s1", &aws);
    assert!(
        r.contains("\"deny\""),
        "even the base's exception is off: {r}"
    );
    let ssh = format!("{}/.aws/config", j.home.display());
    let r = read(&j, "s1", &ssh);
    assert!(
        r.contains("\"deny\""),
        "the PR's own exception never applies: {r}"
    );
}

#[test]
fn init_runs_once_and_never_in_an_agent_shell() {
    let j = job(false);
    let o = clampd(&j, &["ci", "init"], &[("CLAUDECODE", "1")]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(!j.home.join(".clampd/ci-run.json").exists());
    assert_eq!(clampd(&j, &["ci", "init"], &[]).status.code(), Some(0));
    let o = clampd(&j, &["ci", "init"], &[]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("already done"), "{}", text(&o));
    // finalize without init in another job.
    let k = job(false);
    assert_eq!(clampd(&k, &["ci", "finalize"], &[]).status.code(), Some(2));
}

/// Doc 21 §12: three refusals in the job suspend it (probing); later calls
/// of any session in the job are refused, and finalize fails the job and
/// says so in the summary.
#[test]
fn a_suspended_job_fails_and_the_summary_says_why() {
    let j = job(false);
    let o = clampd(&j, &["ci", "init"], &[]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let home = j.home.display().to_string();
    for f in [
        format!("{}/.env", j.work.display()),
        format!("{home}/.ssh/id_rsa"),
    ] {
        let r = read(&j, "s1", &f);
        assert!(r.contains("\"deny\"") && !r.contains("suspended"), "{r}");
    }
    let r = read(&j, "s1", &format!("{home}/.ssh/id_ed25519"));
    assert!(r.contains("This CI job was suspended"), "{r}");
    assert!(r.contains("clampd.containment.probing"), "{r}");
    // Another agent session of the same job.
    let r = read(&j, "s2", &format!("{}/README.md", j.work.display()));
    assert!(r.contains("This CI job was suspended"), "{r}");

    let o = clampd(&j, &["ci", "finalize"], &[]);
    assert_eq!(
        o.status.code(),
        Some(1),
        "a suspension fails the job: {}",
        text(&o)
    );
    let summary = fs::read_to_string(&j.summary).unwrap();
    assert!(
        summary.contains("**Suspended** at ") && summary.contains("`clampd.containment.probing`"),
        "{summary}"
    );
    let o = clampd(&j, &["ci", "finalize"], &[("CLAMPD_FAIL_ON", "never")]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
}

/// OI-209: observe mode is set after the self-tests, which need the
/// enforcing engine; the agent's calls are then only recorded.
#[test]
fn observe_mode_passes_the_self_test_and_then_only_records() {
    let j = job(false);
    let o = clampd(&j, &["ci", "init"], &[("CLAMPD_MODE", "observe")]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let profile = fs::read_to_string(j.home.join(".config/clampd/profile.toml")).unwrap();
    assert!(profile.contains("enforce = \"observe\""), "{profile}");
    let r = read(&j, "s1", &format!("{}/.env", j.work.display()));
    assert!(
        !r.contains("\"deny\""),
        "observe records, never refuses: {r}"
    );
}

/// OI-208: `--credentials` works without `--network`, and its token is
/// what the trusted commit's fetch falls back to (a private repository
/// checked out with `persist-credentials: false`).
#[test]
fn credentials_reach_the_trusted_fetch_without_network_mode() {
    let trust = [("CLAMPD_TRUST_REF", "main")];
    // An origin that answers nothing: both fetches fail, and the error says
    // whether the job's token was tried.
    let unreachable = |j: &Job| {
        git(
            &j.work,
            &["remote", "set-url", "origin", "http://127.0.0.1:9/app.git"],
        )
    };

    let j = job(false);
    unreachable(&j);
    let o = clampd(&j, &["ci", "init"], &trust);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(!text(&o).contains("with the job's token"), "{}", text(&o));

    let j = job(false);
    unreachable(&j);
    let o = clampd_with(
        &j,
        &["ci", "init", "--credentials"],
        &trust,
        r#"{"token":"t0ken"}"#,
    );
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("with the job's token"), "{}", text(&o));
    assert!(
        !text(&o).contains("t0ken"),
        "the token is never printed: {}",
        text(&o)
    );

    // Read, checked, and no proxy: with a reachable origin init succeeds.
    let j = job(false);
    let o = clampd_with(&j, &["ci", "init", "--credentials"], &trust, "not json");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let o = clampd_with(
        &j,
        &["ci", "init", "--credentials"],
        &trust,
        r#"{"token":"t0ken"}"#,
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let run = fs::read_to_string(j.home.join(".clampd/ci-run.json")).unwrap();
    assert!(
        run.contains("\"github\": false") && !run.contains("t0ken"),
        "{run}"
    );
}

/// Doc 16 N5: `--dashboard` is checked before anything else and recorded;
/// `ci finalize` sends the receipt itself and says what became of it (here:
/// no `id-token: write`).
#[test]
fn finalize_sends_the_receipt_to_the_dashboard_init_recorded() {
    let j = job(false);
    let o = clampd(
        &j,
        &["ci", "init", "--dashboard", "http://d.example.com"],
        &[],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("not an https:// URL"), "{}", text(&o));
    assert!(!j.home.join(".clampd/ci-run.json").exists());

    let o = clampd(
        &j,
        &["ci", "init", "--dashboard", "https://D.example.com/"],
        &[],
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let marker = j.home.join(".clampd/ci-run.json");
    let run: serde_json::Value = serde_json::from_slice(&fs::read(&marker).unwrap()).unwrap();
    assert_eq!(run["dashboard"], "https://d.example.com");
    let o = clampd(&j, &["ci", "finalize"], &[]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let output = fs::read_to_string(&j.output).unwrap();
    assert!(
        output.contains("receipt=not sent: the job needs permissions: id-token: write\n"),
        "{output}"
    );
    let summary = fs::read_to_string(&j.summary).unwrap();
    assert!(
        summary.contains("Receipt to d.example.com not sent"),
        "{summary}"
    );
}

/// Doc 16 N5: a second `ci finalize` keeps the first bundle, and trusts the
/// job user's folder only while its manifest is the one recorded.
#[test]
fn a_second_finalize_keeps_the_first_bundle_and_checks_it() {
    let j = job(false);
    let o = clampd(&j, &["ci", "init"], &[]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let o = clampd(&j, &["ci", "finalize"], &[]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let manifest = j.temp.join("clampd-evidence/manifest.json");
    let first = fs::read(&manifest).unwrap();
    let run: serde_json::Value =
        serde_json::from_slice(&fs::read(j.home.join(".clampd/ci-run.json")).unwrap()).unwrap();
    assert_eq!(run["manifest"], clampd_hook::install::hash(&first));
    let o = clampd(&j, &["ci", "finalize"], &[]);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert_eq!(fs::read(&manifest).unwrap(), first, "not rebuilt");
    assert!(
        !fs::read_to_string(&j.output)
            .unwrap()
            .contains("evidence=untrusted")
    );
    fs::write(&manifest, b"{\"forged\": true}").unwrap();
    let o = clampd(&j, &["ci", "finalize"], &[]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let output = fs::read_to_string(&j.output).unwrap();
    assert!(
        output.contains("evidence=untrusted: manifest.json changed since the first ci finalize"),
        "{output}"
    );
    assert!(
        fs::read_to_string(&j.summary)
            .unwrap()
            .contains("not the first `ci finalize`'s")
    );
    #[cfg(unix)]
    {
        fs::remove_file(&manifest).unwrap();
        std::os::unix::fs::symlink(j.home.join(".clampd/ci-run.json"), &manifest).unwrap();
        let o = clampd(&j, &["ci", "finalize"], &[]);
        assert_eq!(o.status.code(), Some(1), "{}", text(&o));
        assert!(
            fs::read_to_string(&j.output)
                .unwrap()
                .contains("evidence=untrusted: ")
        );
    }
}
