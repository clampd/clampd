//! What the workflow's finalize step runs from (doc 16 §14): recorded by
//! `ci init --network` as root before the agent starts, and checked by
//! `ci finalize` for its verified caller. An agent that ran earlier in the
//! same job can put its code into that step (`GITHUB_PATH`, `LD_PRELOAD` in
//! `GITHUB_ENV`, the runner's node, spike S25). The check reports only
//! (0.3.22): it is partial, and the agent in its own job is the boundary.

use std::fmt;
use std::path::{Path, PathBuf};

use clampd_hook::procs::{Table, environ_named, root_owned};
use clampd_hook::regular;
use serde::{Deserialize, Serialize};

/// The step shells accepted, before their links are resolved.
pub(crate) const SHELLS: [&str; 3] = ["/usr/bin/bash", "/bin/bash", "/usr/bin/sh"];
/// Variables that make a shell or node load or run code of the job user's.
/// Not `LD_LIBRARY_PATH`: `actions/setup-python` sets it for every later
/// step, and a folder of the job user's (the tool cache) cannot be judged
/// (S25 run 4).
const VARIABLES: [&str; 11] = [
    "LD_PRELOAD",
    "LD_AUDIT",
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_COMPILE_CACHE",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "OPENSSL_CONF",
];
/// Exported bash functions (`BASH_FUNC_<name>%%`), which bash runs as
/// commands of the same name.
const BASH_FUNC: &str = "BASH_FUNC_";
/// The most of an `action.yml` read.
const MAX_ACTION_YML: u64 = 64 << 10;
/// The most of one node binary hashed.
const MAX_NODE: u64 = 512 << 20;
/// The most of the downloaded `clampd/action` recorded: files, and bytes.
const MAX_ACTION_FILES: usize = 4096;
const MAX_ACTION_BYTES: u64 = 64 << 20;

/// A file and its sha256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Hashed {
    pub path: PathBuf,
    pub sha256: String,
}

/// What `ci init` recorded (root-owned `init-step.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Baseline {
    /// The runner's node binaries (`externals/node*/bin/node`).
    pub nodes: Vec<Hashed>,
    /// Every file of the downloaded `clampd/action`, every ref; empty when
    /// it was not found or was over the caps.
    pub actions: Vec<Hashed>,
    /// The accepted step shells, resolved.
    pub shells: Vec<PathBuf>,
}

/// Why a verified finalize caller may run code an earlier step put there.
/// Its text is the summary's and the `tampered` output's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Tamper {
    /// `ci init` recorded nothing to check against.
    Unrecorded,
    /// Its `/proc` entries could not be read.
    Unreadable,
    /// One of [`VARIABLES`], or an exported bash function, is set in its
    /// environment.
    Variable(String),
    /// Its executable is neither a recorded shell nor a recorded node.
    Executable(PathBuf),
    /// A recorded shell that is no longer root's own.
    ShellWritable(PathBuf),
    /// A shell started with arguments the runner does not give.
    ShellArguments,
    /// A recorded node whose running image changed since init.
    NodeChanged(PathBuf),
    /// Node, but the action's files were not recorded at init.
    ActionUnrecorded,
    /// Node running a script that is not one of the action's files.
    ActionScript(String),
    /// The action's files changed since init.
    ActionChanged,
}

impl fmt::Display for Tamper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unrecorded => write!(f, "ci init recorded nothing of the finalize step"),
            Self::Unreadable => write!(f, "the calling step's process could not be read"),
            Self::Variable(v) => write!(f, "{v} is set in the calling step's environment"),
            Self::Executable(p) => write!(
                f,
                "the calling step runs {}, not a step shell or the runner's node",
                p.display()
            ),
            Self::ShellWritable(p) => write!(f, "{} is no longer root's own file", p.display()),
            Self::ShellArguments => write!(
                f,
                "the calling step's shell was started with arguments the runner does not give (a script started it)"
            ),
            Self::NodeChanged(p) => write!(f, "{} changed since ci init", p.display()),
            Self::ActionUnrecorded => write!(
                f,
                "the calling step runs node, and clampd/action's files were not recorded at ci init"
            ),
            Self::ActionScript(s) => write!(
                f,
                "the calling step's node runs {s}, not a file of clampd/action"
            ),
            Self::ActionChanged => write!(f, "clampd/action's files changed since ci init"),
        }
    }
}

/// Record the baseline: `runner_exe` is the recorded `Runner.Worker`'s
/// executable; `workspace` is `RUNNER_WORKSPACE` from the step that ran
/// `ci init`; `shells` the shells accepted.
pub(crate) fn record(
    runner_exe: Option<&Path>,
    workspace: Option<&Path>,
    shells: &[&Path],
) -> Baseline {
    let actions = workspace.and_then(action_files).unwrap_or_default();
    Baseline {
        nodes: runner_exe
            .map(|r| nodes(r, &node_versions(&actions)))
            .unwrap_or_default(),
        actions,
        shells: shells
            .iter()
            .filter_map(|s| std::fs::canonicalize(s).ok())
            .collect(),
    }
}

/// The node versions `clampd/action` runs with: `using: node24` in its
/// `action.yml` files (the main action's and `finalize/`'s), as the runner
/// names the folder under `externals`.
fn node_versions(actions: &[Hashed]) -> std::collections::BTreeSet<String> {
    actions
        .iter()
        .filter(|a| {
            a.path
                .file_name()
                .is_some_and(|n| n == "action.yml" || n == "action.yaml")
        })
        .filter_map(|a| regular::read(&a.path, MAX_ACTION_YML).ok())
        .flat_map(|yml| {
            String::from_utf8_lossy(&yml)
                .lines()
                .filter_map(|l| {
                    let v = l
                        .trim()
                        .strip_prefix("using:")?
                        .trim()
                        .trim_matches(['"', '\'']);
                    let digits = v.strip_prefix("node")?;
                    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
                        .then(|| v.to_owned())
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The runner starts a JavaScript action with `<root>/externals/<using>/
/// bin/node`, `<root>` being the parent of `Runner.Worker`'s `bin/`: only
/// the versions the action uses are hashed (each is tens of MB, read from
/// an image cache on `ubuntu-24.04`: S25 run 3).
fn nodes(runner_exe: &Path, versions: &std::collections::BTreeSet<String>) -> Vec<Hashed> {
    let Some(externals) = runner_exe
        .parent()
        .and_then(Path::parent)
        .map(|r| r.join("externals"))
    else {
        return Vec::new();
    };
    let Ok(dir) = std::fs::read_dir(&externals) else {
        return Vec::new();
    };
    let mut out: Vec<Hashed> = dir
        .filter_map(|e| {
            let e = e.ok()?;
            if !versions.contains(e.file_name().to_str()?) {
                return None;
            }
            let path = std::fs::canonicalize(e.path().join("bin").join("node")).ok()?;
            let (sha256, _) = regular::hash(&path, MAX_NODE, false).ok()?;
            Some(Hashed { path, sha256 })
        })
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Every file of `clampd/action` the runner downloaded for this job:
/// `<work>/_actions/clampd/action/*/`, `<work>` being the parent of
/// `RUNNER_WORKSPACE`. `None` when not found or over the caps.
fn action_files(workspace: &Path) -> Option<Vec<Hashed>> {
    let root = std::fs::canonicalize(workspace.parent()?.join("_actions/clampd/action")).ok()?;
    let mut files = Vec::new();
    let mut bytes = 0;
    walk(&root, &mut files, &mut bytes)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    (!files.is_empty()).then_some(files)
}

/// The regular files under `dir`, never through a link; `None` past the
/// caps or when one cannot be read as a regular file.
fn walk(dir: &Path, files: &mut Vec<Hashed>, bytes: &mut u64) -> Option<()> {
    for e in std::fs::read_dir(dir).ok()? {
        let path = e.ok()?.path();
        let m = std::fs::symlink_metadata(&path).ok()?;
        if m.is_dir() {
            walk(&path, files, bytes)?;
        } else if m.is_file() {
            if files.len() >= MAX_ACTION_FILES {
                return None;
            }
            let (sha256, size) = regular::hash(&path, MAX_ACTION_BYTES - *bytes, false).ok()?;
            *bytes += size;
            files.push(Hashed { path, sha256 });
        }
    }
    Some(())
}

/// What the summary says of a tampered caller (a signal, not a boundary).
pub(crate) fn tampered_line(t: &Tamper) -> String {
    format!(
        "**`ci finalize`'s caller may be running code an earlier step of this job put there:** {t}. This check is partial; run the agent in its own job (docs/guide/ci.md)."
    )
}

/// [`check`] against the baseline `ci init` wrote at `path`.
pub(crate) fn verify(path: &Path, t: &Table, pid: u32) -> Result<(), Tamper> {
    let b: Baseline = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(Tamper::Unrecorded)?;
    check(&b, t, pid)
}

/// Whether the verified caller `pid` runs what was recorded (doc 16 §14).
pub(crate) fn check(b: &Baseline, t: &Table, pid: u32) -> Result<(), Tamper> {
    let environ = t.environ(pid).ok_or(Tamper::Unreadable)?;
    if let Some(v) = environ_named(&environ, |name| {
        VARIABLES.contains(&name) || name.starts_with(BASH_FUNC)
    }) {
        return Err(Tamper::Variable(v));
    }
    let exe = t.node(pid).and_then(|n| n.exe).ok_or(Tamper::Unreadable)?;
    let args = t.cmdline(pid).ok_or(Tamper::Unreadable)?;
    if b.shells.contains(&exe) {
        if !root_owned(&exe) {
            return Err(Tamper::ShellWritable(exe));
        }
        return if runner_shell_arguments(&args) {
            Ok(())
        } else {
            Err(Tamper::ShellArguments)
        };
    }
    let Some(node) = b.nodes.iter().find(|n| n.path == exe) else {
        return Err(Tamper::Executable(exe));
    };
    // The running image, through the kernel's link.
    let running = regular::hash(&t.exe_file(pid), MAX_NODE, true).ok();
    if running.map(|(h, _)| h).as_deref() != Some(node.sha256.as_str()) {
        return Err(Tamper::NodeChanged(exe));
    }
    if b.actions.is_empty() {
        return Err(Tamper::ActionUnrecorded);
    }
    let script = args.get(1).cloned().unwrap_or_default();
    let resolved = std::fs::canonicalize(&script).ok();
    if !b.actions.iter().any(|a| Some(&a.path) == resolved.as_ref()) {
        return Err(Tamper::ActionScript(script));
    }
    let root = common_root(&b.actions);
    let mut now = Vec::new();
    let mut bytes = 0;
    let same = root.is_some_and(|r| walk(&r, &mut now, &mut bytes).is_some()) && {
        now.sort_by(|a, b| a.path.cmp(&b.path));
        now == b.actions
    };
    if same {
        Ok(())
    } else {
        Err(Tamper::ActionChanged)
    }
}

/// The folder every recorded action file is under
/// (`…/_actions/clampd/action`).
fn common_root(files: &[Hashed]) -> Option<PathBuf> {
    let first = files.first()?.path.clone();
    first
        .ancestors()
        .find(|a| a.ends_with("_actions/clampd/action"))
        .map(Path::to_path_buf)
}

/// The runner's shape for a `run:` step (`bash --noprofile --norc -e -o
/// pipefail <script>`, `sh -e <script>`): options, then one script path,
/// last. A `#!` interpreter started from another file has that file's path
/// before the options.
fn runner_shell_arguments(args: &[String]) -> bool {
    let Some((script, options)) = args.get(1..).and_then(<[String]>::split_last) else {
        return false;
    };
    let mut value = false;
    for a in options {
        if value {
            value = false;
        } else if a.starts_with("--") {
        } else if let Some(flags) = a.strip_prefix('-').filter(|f| !f.is_empty()) {
            // `-o pipefail`, `-eo pipefail`: the next one is the value.
            value = flags.ends_with('o');
        } else {
            return false;
        }
    }
    !value && script.starts_with('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake `/proc/<pid>` under `proc`.
    fn process(proc: &Path, pid: u32, exe: &Path, args: &[&str], environ: &[&str]) {
        let p = proc.join(pid.to_string());
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(
            p.join("stat"),
            format!("{pid} (x) S 7 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4444 100 10"),
        )
        .unwrap();
        std::fs::write(p.join("status"), "Uid:\t1001\t1001\t1001\t1001\n").unwrap();
        std::fs::write(p.join("comm"), "x\n").unwrap();
        let mut env = Vec::new();
        for e in environ {
            env.extend_from_slice(e.as_bytes());
            env.push(0);
        }
        std::fs::write(p.join("environ"), env).unwrap();
        let mut cmd = Vec::new();
        for a in args {
            cmd.extend_from_slice(a.as_bytes());
            cmd.push(0);
        }
        std::fs::write(p.join("cmdline"), cmd).unwrap();
        let _ = std::fs::remove_file(p.join("exe"));
        std::os::unix::fs::symlink(exe, p.join("exe")).unwrap();
    }

    struct Runner {
        _dir: tempfile::TempDir,
        root: PathBuf,
        proc: PathBuf,
        node: PathBuf,
        index: PathBuf,
        baseline: Baseline,
    }

    /// A runner as S25 saw it: `Runner.Worker` under `cached/<v>/bin`, its
    /// node under `externals`, the job's `clampd/action` under `_actions`.
    fn runner() -> Runner {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let cached = root.join("actions-runner/cached/2.338.2");
        std::fs::create_dir_all(cached.join("bin")).unwrap();
        std::fs::write(cached.join("bin/Runner.Worker"), "worker").unwrap();
        for n in ["node20", "node24"] {
            std::fs::create_dir_all(cached.join(format!("externals/{n}/bin"))).unwrap();
            std::fs::write(cached.join(format!("externals/{n}/bin/node")), n).unwrap();
        }
        let action = root.join("work/_actions/clampd/action/v0");
        for f in [
            "dist/main/index.js",
            "dist/finalize/index.js",
            "finalize/action.yml",
            "action.yml",
        ] {
            let p = action.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            let text = if f.ends_with("action.yml") {
                format!("name: {f}\nruns:\n  using: 'node24'\n  main: x.js\n")
            } else {
                f.to_owned()
            };
            std::fs::write(&p, text).unwrap();
        }
        std::fs::create_dir_all(root.join("work/repo")).unwrap();
        let baseline = record(
            Some(&cached.join("bin/Runner.Worker")),
            Some(&root.join("work/repo")),
            &[Path::new("/bin/sh"), Path::new("/definitely/not/here")],
        );
        let proc = root.join("proc");
        std::fs::create_dir_all(&proc).unwrap();
        Runner {
            node: cached.join("externals/node24/bin/node"),
            index: action.join("dist/finalize/index.js"),
            _dir: dir,
            root,
            proc,
            baseline,
        }
    }

    #[test]
    fn init_records_the_runners_node_the_action_and_the_shells() {
        let r = runner();
        let b = &r.baseline;
        // Only the node the action's `using:` names, not node20.
        assert_eq!(b.nodes.len(), 1);
        assert!(
            b.nodes
                .iter()
                .any(|n| n.path == r.node && n.sha256 == clampd_hook::install::hash(b"node24"))
        );
        assert_eq!(b.actions.len(), 4);
        assert!(b.actions.iter().all(|a| {
            a.path
                .starts_with(r.root.join("work/_actions/clampd/action/v0"))
        }));
        assert_eq!(b.shells.len(), 1, "a missing shell is not recorded");
        // No action folder: nothing recorded; a link in it is not followed.
        assert!(
            record(None, Some(&r.root.join("elsewhere/repo")), &[])
                .actions
                .is_empty()
        );
        std::os::unix::fs::symlink(
            "/etc/hosts",
            r.root.join("work/_actions/clampd/action/v0/link"),
        )
        .unwrap();
        let again = record(None, Some(&r.root.join("work/repo")), &[]);
        assert_eq!(again.actions, b.actions);
    }

    #[test]
    fn the_actions_node_and_a_runner_shell_are_untampered() {
        let r = runner();
        let t = Table::at(r.proc.clone());
        let index = r.index.display().to_string();
        process(
            &r.proc,
            10,
            &r.node,
            &["node", &index],
            &["PATH=/usr/bin", "LD_PRELOAD="],
        );
        assert_eq!(check(&r.baseline, &t, 10), Ok(()));
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        for args in [
            &[
                "bash",
                "--noprofile",
                "--norc",
                "-e",
                "-o",
                "pipefail",
                "/w/_temp/a.sh",
            ][..],
            &["sh", "-e", "/w/_temp/a.sh"],
            &["bash", "-eo", "pipefail", "/w/_temp/a.sh"],
        ] {
            process(&r.proc, 11, &sh, args, &[]);
            assert_eq!(check(&r.baseline, &t, 11), Ok(()), "{args:?}");
        }
    }

    #[test]
    fn what_an_earlier_agent_can_change_is_tampered() {
        let r = runner();
        let t = Table::at(r.proc.clone());
        let index = r.index.display().to_string();
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        let tampered = |pid, exe: &Path, args: &[&str], env: &[&str]| {
            process(&r.proc, pid, exe, args, env);
            check(&r.baseline, &t, pid).unwrap_err()
        };
        // GITHUB_ENV.
        for v in VARIABLES.iter().chain(&["BASH_FUNC_ls%%"]) {
            let e = format!("{v}=/tmp/x");
            assert_eq!(
                tampered(20, &r.node, &["node", &index], &[&e]),
                Tamper::Variable((*v).to_owned())
            );
        }
        // GITHUB_PATH: a fake bash, as a program or as a `#!` script.
        let fake = r.root.join("fakebin/bash");
        std::fs::create_dir_all(fake.parent().unwrap()).unwrap();
        std::fs::write(&fake, "#!/bin/sh\n").unwrap();
        assert_eq!(
            tampered(21, &fake, &["bash", "-e", "/w/a.sh"], &[]),
            Tamper::Executable(fake.clone())
        );
        let f = fake.display().to_string();
        assert_eq!(
            tampered(22, &sh, &["/bin/sh", &f, "-e", "/w/a.sh"], &[]),
            Tamper::ShellArguments
        );
        assert_eq!(
            tampered(23, &sh, &["/bin/sh", "-e", &f, "-e", "/w/a.sh"], &[]),
            Tamper::ShellArguments
        );
        assert_eq!(
            tampered(24, &sh, &["/bin/sh", "-o"], &[]),
            Tamper::ShellArguments
        );
        // Node running the agent's script.
        assert_eq!(
            tampered(25, &r.node, &["node", &f], &[]),
            Tamper::ActionScript(f.clone())
        );
        // A FIFO in the action's folder is not read (nor waited on), and a
        // FIFO as the running image is no node.
        let fifo = r.root.join("work/_actions/clampd/action/v0/fifo");
        let mkfifo = |p: &Path| {
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(p)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        mkfifo(&fifo);
        process(&r.proc, 30, &r.node, &["node", &index], &[]);
        assert_eq!(check(&r.baseline, &t, 30), Ok(()));
        let node_fifo = r.root.join("node-fifo");
        mkfifo(&node_fifo);
        let Tamper::Executable(_) = tampered(31, &node_fifo, &["node", &index], &[]) else {
            panic!("a FIFO is not the recorded node");
        };
        let exe = r.proc.join("32/exe");
        process(&r.proc, 32, &r.node, &["node", &index], &[]);
        std::fs::remove_file(&exe).unwrap();
        std::fs::remove_file(&r.node).unwrap();
        mkfifo(&r.node);
        std::os::unix::fs::symlink(&r.node, &exe).unwrap();
        assert_eq!(
            check(&r.baseline, &t, 32),
            Err(Tamper::NodeChanged(r.node.clone()))
        );
        std::fs::remove_file(&r.node).unwrap();
        std::fs::write(&r.node, "node24").unwrap();
        // The action's files changed, or one added.
        std::fs::write(
            r.root
                .join("work/_actions/clampd/action/v0/dist/main/index.js"),
            "evil",
        )
        .unwrap();
        assert_eq!(
            tampered(26, &r.node, &["node", &index], &[]),
            Tamper::ActionChanged
        );
        // The runner's node changed (0777 on ubuntu-24.04).
        std::fs::write(&r.node, "evil node").unwrap();
        assert_eq!(
            tampered(27, &r.node, &["node", &index], &[]),
            Tamper::NodeChanged(r.node.clone())
        );
        std::fs::write(&r.node, "node24").unwrap();
        // Nothing recorded of the action: node cannot be checked.
        let none = Baseline {
            actions: Vec::new(),
            ..r.baseline.clone()
        };
        process(
            &r.proc,
            28,
            &r.baseline.nodes[0].path,
            &["node", &index],
            &[],
        );
        assert_eq!(check(&none, &t, 28), Err(Tamper::ActionUnrecorded));
        assert_eq!(check(&r.baseline, &t, 99), Err(Tamper::Unreadable));
        // One text per reason.
        assert_eq!(
            Tamper::Variable("LD_PRELOAD".into()).to_string(),
            "LD_PRELOAD is set in the calling step's environment"
        );
        // Nothing recorded at all.
        assert_eq!(
            verify(&r.root.join("absent.json"), &t, 28),
            Err(Tamper::Unrecorded)
        );
        std::fs::write(
            r.root.join("step.json"),
            serde_json::to_vec(&r.baseline).unwrap(),
        )
        .unwrap();
        process(
            &r.proc,
            29,
            &r.baseline.nodes[0].path,
            &["node", &index],
            &[],
        );
        assert_eq!(
            verify(&r.root.join("step.json"), &t, 29),
            Err(Tamper::ActionChanged)
        );
        assert!(
            tampered_line(&Tamper::ActionChanged).contains(
                ":** clampd/action's files changed since ci init. This check is partial;"
            )
        );
    }
}
