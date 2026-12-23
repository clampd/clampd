//! `clampd audit verify` (doc 10 §8): recompute the evidence chain.

use std::io::Write;
use std::path::{Path, PathBuf};

use clampd_local::Store;
use clampd_local::evidence::{self, ChainReport};

const OK: u8 = 0;
const FAILED: u8 = 1;
const CONFIG: u8 = 2;

#[derive(clap::Subcommand, Debug)]
pub(crate) enum Command {
    /// Recompute the evidence hash chain; report the first broken link,
    /// pruned days and erased bodies. Exit 1 if broken.
    Verify(Verify),
}

#[derive(clap::Args, Debug)]
pub(crate) struct Verify {
    /// Check only days from this date on (YYYY-MM-DD, UTC).
    #[arg(long)]
    since: Option<String>,
    /// Clampd's state directory (default: ~/.clampd).
    #[arg(long)]
    home: Option<PathBuf>,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

pub(crate) fn run(cmd: Command, out: &mut impl Write) -> u8 {
    match cmd {
        Command::Verify(v) => verify(&v, out),
    }
}

/// `~/.clampd`, from `$HOME`.
pub(crate) fn default_home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| Path::new(&h).join(".clampd"))
}

fn parse_day(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let digits: String = s.chars().filter(char::is_ascii_digit).collect();
    let n: u32 = digits.parse().ok().filter(|_| digits.len() == 8)?;
    let (m, d) = (n / 100 % 100, n % 100);
    ((1..=12).contains(&m) && (1..=31).contains(&d)).then_some(n)
}

fn verify(v: &Verify, out: &mut impl Write) -> u8 {
    let since = match v.since.as_deref().map(|s| parse_day(s).ok_or(s)) {
        None => None,
        Some(Ok(d)) => Some(d),
        Some(Err(s)) => {
            eprintln!("clampd: --since {s:?}: expected YYYY-MM-DD");
            return CONFIG;
        }
    };
    let Some(home) = v.home.clone().or_else(default_home) else {
        eprintln!("clampd: HOME is not set; pass --home");
        return CONFIG;
    };
    let db = home.join("state.db");
    // Read bodies only from an existing database; never create one here.
    let store = if db.exists() {
        match Store::open(&db) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("clampd: {e}");
                return CONFIG;
            }
        }
    } else {
        None
    };
    let reports = match evidence::verify(&home.join("evidence"), since, store.as_ref()) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("clampd: {e}");
            return CONFIG;
        }
    };
    let intact = reports.iter().all(ChainReport::intact);
    if v.json {
        let doc = serde_json::json!({ "intact": intact, "chains": reports });
        let _ = writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&doc).unwrap_or_default()
        );
    } else if reports.is_empty() {
        let _ = writeln!(out, "no evidence in {}", home.join("evidence").display());
    } else {
        for r in &reports {
            text(r, out);
        }
    }
    if intact { OK } else { FAILED }
}

fn text(r: &ChainReport, out: &mut impl Write) {
    let range = match (r.first_seq, r.last_seq) {
        (Some(a), Some(b)) => format!(", seq {a}-{b}"),
        _ => String::new(),
    };
    let state = if r.intact() { "intact" } else { "BROKEN" };
    let _ = writeln!(
        out,
        "{}: {state}: {} records in {} files{range}",
        r.src, r.records, r.files
    );
    if let Some(b) = &r.broken {
        let seq = b.seq.map(|s| format!(" (seq {s})")).unwrap_or_default();
        let _ = writeln!(
            out,
            "  first break: {} line {}{seq}: {}",
            b.file, b.line, b.reason
        );
        let _ = writeln!(out, "  records after the break are not verified");
    }
    if r.starts_mid_chain {
        let _ = writeln!(
            out,
            "  starts after record 1: earlier days were pruned or skipped"
        );
    }
    if r.torn_tail {
        let _ = writeln!(
            out,
            "  the newest file ends in a partial line (a crash); the next record repairs it"
        );
    }
    if r.altered_bodies > 0 {
        let _ = writeln!(out, "  {} bodies do not match their hash", r.altered_bodies);
    }
    if r.erased_bodies + r.missing_bodies > 0 {
        let _ = writeln!(
            out,
            "  bodies: {} erased, {} missing",
            r.erased_bodies, r.missing_bodies
        );
    }
}

#[cfg(test)]
mod tests {
    use super::parse_day;

    #[test]
    fn since_dates() {
        assert_eq!(parse_day("2026-12-22"), Some(20_261_222));
        for bad in [
            "2026-13-01",
            "2026-12-00",
            "20261222",
            "2026-1-22",
            "2026-12-2x",
            "",
        ] {
            assert_eq!(parse_day(bad), None, "{bad}");
        }
    }
}
