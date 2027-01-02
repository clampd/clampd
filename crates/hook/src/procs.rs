//! The process table as root reads it from `/proc` (doc 16 N5): each
//! process's name, users, parent, start time, executable and environment,
//! and the process-tree checks CI relies on: the runner's own processes
//! above `ci init`, the process that ran a command through `sudo`, and
//! whether that is the workflow's own step. The checks are pure, over a
//! lookup, so tests give them a fake table.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// One process, named so a reused pid is not taken for it: its pid and its
/// start time (clock ticks since boot, `/proc/<pid>/stat` field 22).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Proc {
    /// The pid.
    pub pid: u32,
    /// The start time.
    pub start: u64,
}

/// From `/proc/<pid>/stat`: the parent pid and the start time, which
/// together with the pid name one process.
#[must_use]
pub fn stat_fields(stat: &str) -> Option<(u32, u64)> {
    // `pid (comm) state ppid …`: the name may hold spaces and parentheses.
    let rest = &stat[stat.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // After the name: state is field 3, ppid 4, starttime 22.
    Some((f.get(1)?.parse().ok()?, f.get(19)?.parse().ok()?))
}

/// The real and effective uid from `/proc/<pid>/status`.
fn status_uids(status: &str) -> Option<(u32, u32)> {
    let mut ids = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .map(str::parse);
    Some((ids.next()?.ok()?, ids.next()?.ok()?))
}

/// The set variables of a `/proc/<pid>/environ` (`NAME=value`,
/// NUL-separated): each name and its value, empty values left out.
fn environ_entries(environ: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    environ.split(|b| *b == 0).filter_map(|entry| {
        let eq = entry.iter().position(|b| *b == b'=')?;
        let (name, value) = (&entry[..eq], &entry[eq + 1..]);
        (!value.is_empty()).then_some((name, value))
    })
}

/// `name`'s value in a `/proc/<pid>/environ`.
#[must_use]
pub fn environ_var(environ: &[u8], name: &str) -> Option<String> {
    environ_entries(environ)
        .find(|(n, _)| *n == name.as_bytes())
        .and_then(|(_, v)| String::from_utf8(v.to_vec()).ok())
}

/// The first set variable of a `/proc/<pid>/environ` whose name `pick`
/// takes.
#[must_use]
pub fn environ_named(environ: &[u8], pick: impl Fn(&str) -> bool) -> Option<String> {
    environ_entries(environ)
        .filter_map(|(n, _)| std::str::from_utf8(n).ok())
        .find(|n| pick(n))
        .map(str::to_owned)
}

/// One process as `/proc` shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Its name (`comm`), which any process may set for itself.
    pub comm: String,
    /// The real uid.
    pub uid: u32,
    /// The effective uid.
    pub euid: u32,
    /// The parent pid.
    pub ppid: u32,
    /// The start time (clock ticks since boot).
    pub start: u64,
    /// What `/proc/<pid>/exe` points to.
    pub exe: Option<PathBuf>,
}

/// The system's `sudo`, the one the runner's sudoers rules are for.
pub const SUDO: &str = "/usr/bin/sudo";

/// The runner's own processes, which the OIDC proxy leaves alone and whose
/// direct step `ci finalize` trusts (doc 16 N5).
const RUNNER_NAMES: [&str; 2] = ["Runner.Worker", "Runner.Listener"];

/// A process table under `root` (`/proc`, or a fake one in tests).
#[derive(Debug, Clone)]
pub struct Table {
    root: PathBuf,
}

impl Table {
    /// The system's `/proc`.
    #[must_use]
    pub fn system() -> Self {
        Self::at(PathBuf::from("/proc"))
    }

    /// A table under `root`.
    #[must_use]
    pub fn at(root: PathBuf) -> Self {
        Self { root }
    }

    fn read(&self, pid: &str, file: &str) -> Option<String> {
        std::fs::read_to_string(self.root.join(pid).join(file)).ok()
    }

    /// One process; `None` when it is gone or cannot be read.
    #[must_use]
    pub fn node(&self, pid: u32) -> Option<Node> {
        self.node_at(&pid.to_string())
    }

    fn node_at(&self, pid: &str) -> Option<Node> {
        let (ppid, start) = stat_fields(&self.read(pid, "stat")?)?;
        let (uid, euid) = status_uids(&self.read(pid, "status")?)?;
        Some(Node {
            comm: self.read(pid, "comm")?.trim_end().to_owned(),
            uid,
            euid,
            ppid,
            start,
            exe: std::fs::read_link(self.root.join(pid).join("exe")).ok(),
        })
    }

    /// This process's start time.
    #[must_use]
    pub fn own_start(&self) -> Option<u64> {
        self.node_at("self").map(|n| n.start)
    }

    /// Every process whose real uid is `uid`, with its pid.
    #[must_use]
    pub fn processes(&self, uid: u32) -> Vec<(u32, Node)> {
        let Ok(dir) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        dir.filter_map(|e| {
            let pid: u32 = e.ok()?.file_name().to_str()?.parse().ok()?;
            let n = self.node(pid).filter(|n| n.uid == uid)?;
            Some((pid, n))
        })
        .collect()
    }

    /// A process's environment (root reads any).
    #[must_use]
    pub fn environ(&self, pid: u32) -> Option<Vec<u8>> {
        std::fs::read(self.root.join(pid.to_string()).join("environ")).ok()
    }

    /// A process's arguments, `argv[0]` first (`/proc/<pid>/cmdline`).
    #[must_use]
    pub fn cmdline(&self, pid: u32) -> Option<Vec<String>> {
        let b = std::fs::read(self.root.join(pid.to_string()).join("cmdline")).ok()?;
        let b = b.strip_suffix(b"\0").unwrap_or(&b);
        Some(
            b.split(|c| *c == 0)
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect(),
        )
    }

    /// The file that opens a process's running executable (`/proc/<pid>/exe`:
    /// the image it runs, even when its path was replaced since).
    #[must_use]
    pub fn exe_file(&self, pid: u32) -> PathBuf {
        self.root.join(pid.to_string()).join("exe")
    }

    /// The process that ran `pid` through the system's `sudo` (see
    /// [`sudo_caller_of`]).
    #[must_use]
    pub fn sudo_caller(&self, pid: u32) -> Option<u32> {
        sudo_caller_of(pid, &system_sudo()?, &|p| self.node(p))
    }

    /// `ci finalize`'s caller when it is the workflow's own step (see
    /// [`verified_step`]), through the system's `sudo`.
    #[must_use]
    pub fn verified_step(
        &self,
        pid: u32,
        uid: u32,
        runner: &[Proc],
        after: Option<u64>,
    ) -> Option<Proc> {
        verified_step(pid, uid, runner, after, &system_sudo()?, &|p| self.node(p))
    }
}

/// The system's `sudo` as `/proc/<pid>/exe` names it: [`SUDO`] with its
/// links resolved, when that file is root's own (owned by root, not
/// writable by its group or others). `None` otherwise: no caller is then
/// taken to have come through sudo.
fn system_sudo() -> Option<PathBuf> {
    let path = std::fs::canonicalize(SUDO).ok()?;
    root_owned(&path).then_some(path)
}

/// Whether `path` is root's own file: a regular file owned by root, not
/// writable by its group or others, so no other user can change it.
#[must_use]
pub fn root_owned(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// `sudo` (the file `sudo`, see [`system_sudo`]) running as root: known by
/// its executable and effective uid, never by its name.
fn is_sudo(n: &Node, sudo: &Path) -> bool {
    n.euid == 0 && n.exe.as_deref() == Some(sudo)
}

/// The process that ran `pid` through `sudo` (the file `sudo`): above
/// `pid`, one `sudo` or two (the second its pty monitor), then the caller.
/// `None` when `pid`'s parent is not that `sudo`.
fn sudo_caller_of(pid: u32, sudo: &Path, node: &dyn Fn(u32) -> Option<Node>) -> Option<u32> {
    let mut at = node(pid)?.ppid;
    let mut n = node(at)?;
    let mut sudos = 0;
    while is_sudo(&n, sudo) {
        sudos += 1;
        if sudos > 2 {
            return None;
        }
        at = n.ppid;
        n = node(at)?;
    }
    (sudos > 0 && at > 1).then_some(at)
}

/// `ci init`'s ancestors, from `pid` up, that run as `uid` under a runner
/// name: found through the process tree, never by name alone, so a process
/// the job started elsewhere under that name is not exempt.
#[must_use]
pub fn runner_ancestors(pid: u32, uid: u32, node: &dyn Fn(u32) -> Option<Node>) -> Vec<Proc> {
    let mut found = Vec::new();
    let mut at = pid;
    // A bound: a process tree is not this deep, and a loop ends.
    for _ in 0..256 {
        if at <= 1 {
            break;
        }
        let Some(n) = node(at) else { break };
        if n.uid == uid && RUNNER_NAMES.contains(&n.comm.as_str()) {
            found.push(Proc {
                pid: at,
                start: n.start,
            });
        }
        at = n.ppid;
    }
    found.sort();
    found.dedup();
    found
}

/// `ci finalize`'s caller when it is the workflow's own step (doc 16 N5):
/// the process that ran `pid` through `sudo` ([`sudo_caller_of`]), of
/// `uid`, started after `after` (the agent's start, when it started), whose
/// parent is a recorded `Runner.Worker` started when it was recorded. The
/// step; `None` for any other caller: the agent, or anything it started, is
/// never a direct child of the runner.
#[must_use]
pub fn verified_step(
    pid: u32,
    uid: u32,
    runner: &[Proc],
    after: Option<u64>,
    sudo: &Path,
    node: &dyn Fn(u32) -> Option<Node>,
) -> Option<Proc> {
    let at = sudo_caller_of(pid, sudo, node)?;
    let step = node(at)?;
    if step.uid != uid || after.is_some_and(|t| step.start <= t) {
        return None;
    }
    let worker = node(step.ppid)?;
    let recorded = Proc {
        pid: step.ppid,
        start: worker.start,
    };
    (worker.comm == "Runner.Worker" && worker.uid == uid && runner.contains(&recorded)).then_some(
        Proc {
            pid: at,
            start: step.start,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_stat_is_read_past_a_tricky_name() {
        let stat =
            "4242 (a) b (c) S 17 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 10";
        assert_eq!(stat_fields(stat), Some((17, 987_654)));
        assert_eq!(stat_fields("garbage"), None);
        assert_eq!(
            status_uids("Name:\tx\nUid:\t1001\t0\t0\t0\n"),
            Some((1001, 0))
        );
    }

    #[test]
    fn the_step_environment_gives_its_variables() {
        let e = b"PATH=/bin\0ACTIONS_ID_TOKEN_REQUEST_URL=https://t.example/x?a=1\0ACTIONS_ID_TOKEN_REQUEST_TOKEN_X=no\0ACTIONS_ID_TOKEN_REQUEST_TOKEN=tok\0EMPTY=\0";
        assert_eq!(
            environ_var(e, "ACTIONS_ID_TOKEN_REQUEST_URL").as_deref(),
            Some("https://t.example/x?a=1")
        );
        assert_eq!(
            environ_var(e, "ACTIONS_ID_TOKEN_REQUEST_TOKEN").as_deref(),
            Some("tok")
        );
        assert_eq!(environ_var(e, "EMPTY"), None);
        assert_eq!(environ_var(e, "MISSING"), None);
        let f = b"A=1\0BASH_FUNC_ls%%=() { evil; }\0";
        assert_eq!(
            environ_named(f, |n| n.starts_with("BASH_FUNC_")).as_deref(),
            Some("BASH_FUNC_ls%%")
        );
        assert_eq!(environ_named(e, |n| n == "EMPTY"), None);
    }

    /// A fake process table: (pid, comm, uid, euid, ppid, start, exe).
    type Row = (u32, &'static str, u32, u32, u32, u64, &'static str);

    fn table(rows: &[Row]) -> impl Fn(u32) -> Option<Node> + '_ {
        move |pid| {
            rows.iter()
                .find(|r| r.0 == pid)
                .map(|&(_, comm, uid, euid, ppid, start, exe)| Node {
                    comm: comm.into(),
                    uid,
                    euid,
                    ppid,
                    start,
                    exe: Some(PathBuf::from(exe)),
                })
        }
    }

    const SUDO_ROW: fn(u32, u32, u32, u64) -> Row =
        |pid, uid, ppid, start| (pid, "sudo", uid, 0, ppid, start, SUDO);

    #[test]
    fn sudo_is_known_by_its_executable_and_effective_uid() {
        let ok = [
            (600, "clampd", 0, 0, 500, 60, "/usr/local/lib/clampd/clampd"),
            SUDO_ROW(500, 1001, 400, 50),
            (400, "node", 1001, 1001, 300, 40, "/runner/node"),
        ];
        assert_eq!(sudo_caller_of(600, Path::new(SUDO), &table(&ok)), Some(400));
        // Compared with the file sudo resolves to, not the name.
        assert_eq!(
            sudo_caller_of(600, Path::new("/usr/libexec/sudo"), &table(&ok)),
            None
        );
        // Named sudo, but another program, or not running as root.
        let named = [
            (600, "clampd", 0, 0, 500, 60, "/x"),
            (500, "sudo", 1001, 1001, 400, 50, "/tmp/sudo"),
            (400, "node", 1001, 1001, 300, 40, "/runner/node"),
        ];
        assert_eq!(sudo_caller_of(600, Path::new(SUDO), &table(&named)), None);
        let unprivileged = [
            (600, "clampd", 0, 0, 500, 60, "/x"),
            (500, "x", 1001, 1001, 400, 50, SUDO),
            (400, "node", 1001, 1001, 300, 40, "/runner/node"),
        ];
        assert_eq!(
            sudo_caller_of(600, Path::new(SUDO), &table(&unprivileged)),
            None
        );
        let direct = [
            (600, "clampd", 1001, 1001, 400, 60, "/x"),
            (400, "node", 1001, 1001, 300, 40, "/n"),
        ];
        assert_eq!(sudo_caller_of(600, Path::new(SUDO), &table(&direct)), None);
    }

    #[test]
    fn the_runner_is_found_among_ci_inits_ancestors_only() {
        let rows = [
            SUDO_ROW(500, 1001, 400, 50),
            (400, "bash", 1001, 1001, 300, 40, "/bin/bash"),
            (300, "Runner.Worker", 1001, 1001, 200, 30, "/runner/w"),
            (200, "Runner.Listener", 1001, 1001, 150, 20, "/runner/l"),
            (150, "Runner.Worker", 0, 0, 1, 10, "/runner/w"),
            // Not an ancestor, though named like one.
            (600, "Runner.Worker", 1001, 1001, 1, 60, "/runner/w"),
        ];
        assert_eq!(
            runner_ancestors(500, 1001, &table(&rows)),
            vec![
                Proc {
                    pid: 200,
                    start: 20
                },
                Proc {
                    pid: 300,
                    start: 30
                }
            ]
        );
        assert_eq!(runner_ancestors(500, 1002, &table(&rows)), vec![]);
        assert_eq!(runner_ancestors(999, 1001, &table(&rows)), vec![]);
        // A loop in a (racing) tree ends.
        let cycle = |pid: u32| {
            Some(Node {
                comm: "Runner.Worker".into(),
                uid: 7,
                euid: 7,
                ppid: if pid == 2 { 3 } else { 2 },
                start: 1,
                exe: None,
            })
        };
        assert_eq!(runner_ancestors(2, 7, &cycle).len(), 2);
    }

    #[test]
    fn finalize_trusts_only_the_runners_direct_step_through_sudo() {
        let worker = [Proc {
            pid: 300,
            start: 30,
        }];
        let step = Some(Proc {
            pid: 400,
            start: 40,
        });
        let chain = |extra: &[Row], step_parent: u32| {
            let mut rows = vec![(
                600,
                "clampd",
                0,
                0,
                extra.first().map_or(500, |r| r.0),
                60,
                "/c",
            )];
            rows.extend_from_slice(extra);
            rows.push(SUDO_ROW(500, 1001, 400, 50));
            rows.push((400, "node", 1001, 1001, step_parent, 40, "/runner/node"));
            rows.push((300, "Runner.Worker", 1001, 1001, 200, 30, "/runner/w"));
            rows.push((450, "bash", 1001, 1001, 300, 45, "/bin/bash"));
            rows
        };
        let ok = chain(&[], 300);
        assert_eq!(
            verified_step(600, 1001, &worker, None, Path::new(SUDO), &table(&ok)),
            step
        );
        // Started after the agent: still the step; started before: not.
        assert_eq!(
            verified_step(600, 1001, &worker, Some(39), Path::new(SUDO), &table(&ok)),
            step
        );
        assert_eq!(
            verified_step(600, 1001, &worker, Some(40), Path::new(SUDO), &table(&ok)),
            None
        );
        // sudo's pty monitor: two sudo; three is not sudo's shape.
        let pty = chain(&[SUDO_ROW(550, 0, 500, 55)], 300);
        assert_eq!(
            verified_step(600, 1001, &worker, None, Path::new(SUDO), &table(&pty)),
            step
        );
        let three = chain(&[SUDO_ROW(560, 0, 550, 56), SUDO_ROW(550, 0, 500, 55)], 300);
        assert_eq!(
            verified_step(600, 1001, &worker, None, Path::new(SUDO), &table(&three)),
            None
        );
        // The agent's shell: its parent is not the runner.
        let agent = chain(&[], 450);
        assert_eq!(
            verified_step(600, 1001, &worker, None, Path::new(SUDO), &table(&agent)),
            None
        );
        // A reused pid for the worker; none recorded; another user.
        let reused = [Proc {
            pid: 300,
            start: 31,
        }];
        assert_eq!(
            verified_step(600, 1001, &reused, None, Path::new(SUDO), &table(&ok)),
            None
        );
        assert_eq!(
            verified_step(600, 1001, &[], None, Path::new(SUDO), &table(&ok)),
            None
        );
        assert_eq!(
            verified_step(600, 1002, &worker, None, Path::new(SUDO), &table(&ok)),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_fake_proc_reads_as_the_kernel_writes_it() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("42");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(
            p.join("stat"),
            "42 (node) S 7 42 42 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4444 100 10",
        )
        .unwrap();
        std::fs::write(
            p.join("status"),
            "Name:\tnode\nUid:\t1001\t1001\t1001\t1001\n",
        )
        .unwrap();
        std::fs::write(p.join("comm"), "node\n").unwrap();
        std::fs::write(p.join("environ"), b"A=1\0").unwrap();
        std::os::unix::fs::symlink("/runner/node", p.join("exe")).unwrap();
        let t = Table::at(d.path().to_path_buf());
        let n = t.node(42).unwrap();
        assert_eq!(
            (n.comm.as_str(), n.uid, n.euid, n.ppid, n.start),
            ("node", 1001, 1001, 7, 4444)
        );
        assert_eq!(n.exe.as_deref(), Some(Path::new("/runner/node")));
        assert_eq!(t.processes(1001).len(), 1);
        assert!(t.processes(0).is_empty());
        assert_eq!(
            environ_var(&t.environ(42).unwrap(), "A").as_deref(),
            Some("1")
        );
        std::fs::write(p.join("cmdline"), b"node\0/a b/index.js\0").unwrap();
        assert_eq!(t.cmdline(42).unwrap(), ["node", "/a b/index.js"]);
        assert_eq!(t.exe_file(42), p.join("exe"));
    }
}
