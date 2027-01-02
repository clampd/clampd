//! The runner's own processes (doc 16 N5): the `Runner.Worker` and
//! `Runner.Listener` `ci init` recorded, each by pid and start time. Their
//! connections to GitHub's own hosts are the runner's work (the job's log,
//! its steps' results, the cancel poll): tunnelled as they are, never
//! decrypted, decided or suspended, and still recorded. So a suspended job
//! stays cancellable and reports its end (spike S25, run 3). Anything else
//! they open is decided like any other process's.

use std::net::SocketAddr;
use std::path::PathBuf;

use clampd_hook::procs::Proc;

/// GitHub's own domains, each with its subdomains: the GitHub part of the
/// baseline's `clampd.ci_egress` list (`lists/ci_egress.toml`).
const GITHUB_DOMAINS: [&str; 3] = ["github.com", "githubusercontent.com", "githubapp.com"];

/// Whether `name` (an SNI, any case) is one of [`GITHUB_DOMAINS`] or under
/// one.
#[must_use]
pub fn is_github_own(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    GITHUB_DOMAINS
        .iter()
        .any(|d| name == *d || name.strip_suffix(d).is_some_and(|rest| rest.ends_with('.')))
}

/// The runner's recorded processes.
#[derive(Debug, Clone)]
pub struct Runner {
    procs: Vec<Proc>,
    proc_root: PathBuf,
}

impl Runner {
    /// The processes `ci init` recorded ([`clampd_hook::ci::CiRun::runner`]).
    #[must_use]
    pub fn new(procs: Vec<Proc>) -> Self {
        Self {
            procs,
            proc_root: PathBuf::from("/proc"),
        }
    }

    /// Read processes and sockets under `root` instead of `/proc` (tests).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_proc_root(mut self, root: PathBuf) -> Self {
        self.proc_root = root;
        self
    }

    /// Whether one of them, still the process recorded, holds the socket
    /// from `peer` to `dest` (blocking: reads `/proc`).
    #[must_use]
    pub fn owns(&self, peer: SocketAddr, dest: SocketAddr) -> bool {
        crate::owner::held_by(&self.proc_root, &self.procs, peer, dest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn githubs_own_hosts_are_its_domains_and_their_subdomains() {
        for n in [
            "github.com",
            "API.github.com",
            "results-receiver.actions.githubusercontent.com",
            "broker.actions.githubusercontent.com.",
            "hosted-compute-request-orchestrator-eastus.githubapp.com",
        ] {
            assert!(is_github_own(n), "{n}");
        }
        for n in [
            "evilgithub.com",
            "github.com.evil.example",
            "productionresultssa1.blob.core.windows.net",
            "example.com",
        ] {
            assert!(!is_github_own(n), "{n}");
        }
    }
}
