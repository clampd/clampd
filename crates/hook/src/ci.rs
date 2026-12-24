//! The CI run marker that `clampd ci init` writes (doc 11 §6). Its presence
//! tells the hook that nobody can approve calls in this run: the session is
//! decided as unattended, starts with untrusted input, and a hold is final.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Where `ci init` writes the marker when it can use `sudo` (root-owned).
pub const SYSTEM_MARKER: &str = "/etc/clampd/ci-run.json";
/// The marker's name in the state directory, without `sudo`.
pub const FILE: &str = "ci-run.json";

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
}
