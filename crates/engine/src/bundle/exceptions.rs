//! `[[exception]]` files (doc 10 §7.2, §7.2.1; OI-27, OI-42, OI-58): a
//! remembered approval. An exception names one hold-or-weaker guardrail,
//! the detector whose finding made it fire, the tool and the facts of the
//! call. At decision time it drops that guardrail only if the guardrail
//! would not fire without the detector's labels; findings, labels, session
//! state and every other guardrail are unchanged (`decide`).
//!
//! Instead of a guardrail, an exception can name a tier (`tier = "guard"`
//! or `"watch"`, doc 11 §8.4, OI-76): it then covers that tier's attended
//! and unattended guardrails, so one exception means the same on a laptop
//! and in CI. The unattended guard guardrail denies; a tier exception is
//! the only way to suppress it. The block tier cannot be named.

use std::collections::BTreeSet;

use globset::{GlobBuilder, GlobMatcher};
use serde::Deserialize;

use crate::extract::{Fact, FactValue, Facts};

/// Longest an exception may last, in days.
pub const MAX_DAYS: i64 = 90;
const DAY_MS: i64 = 86_400_000;

/// One compiled exception.
#[derive(Debug, Clone)]
pub struct Exception {
    /// Its id (recorded as `exception.<id>` in the decision).
    pub id: String,
    /// The guardrail it suppresses (one per tier guardrail when `tier`).
    pub guardrail: String,
    /// The tier it was written for, if any (`guard`, `watch`).
    pub tier: Option<String>,
    /// The detector whose finding it covers.
    pub detector: String,
    /// The tool name, as the client sends it.
    pub tool: String,
    exact: Vec<(Fact, String)>,
    globs: Vec<(Fact, GlobMatcher)>,
    hashes: Vec<(Fact, String)>,
    /// First millisecond (UTC) after the `expires` date.
    pub expires_at: i64,
}

impl Exception {
    /// Whether this call's facts match: every `match` value is among the
    /// fact's values, every `glob` matches one of them, and every `hash` is
    /// the hash of one of them.
    #[must_use]
    pub fn matches(&self, facts: &Facts) -> bool {
        let texts = |f: Fact| {
            facts.values(f).filter_map(|v| match v {
                FactValue::Str(s) => Some(s.as_str()),
                _ => None,
            })
        };
        self.exact
            .iter()
            .all(|(f, want)| texts(*f).any(|v| v == want))
            && self
                .globs
                .iter()
                .all(|(f, g)| texts(*f).any(|v| g.is_match(v)))
            && self
                .hashes
                .iter()
                .all(|(f, want)| texts(*f).any(|v| value_hash(v) == *want))
    }
}

/// `sha256:` and the lowercase hex SHA-256 of `v`: how an exception names a
/// value it must not store, such as a secret (doc 26 V2).
#[must_use]
pub fn value_hash(v: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let mut out = String::from("sha256:");
    for b in Sha256::digest(v.as_bytes()) {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Every exception of a bundle.
#[derive(Debug, Clone, Default)]
pub struct Exceptions(pub(crate) Vec<Exception>);

impl Exceptions {
    /// Exceptions for this tool that have not expired at `now`.
    pub fn active<'a>(&'a self, tool: &'a str, now: i64) -> impl Iterator<Item = &'a Exception> {
        self.0
            .iter()
            .filter(move |e| e.tool == tool && now < e.expires_at)
    }

    /// Every exception, expired ones included (`clampd status`).
    #[must_use]
    pub fn all(&self) -> &[Exception] {
        &self.0
    }

    /// None.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    exception: Vec<Spec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    id: String,
    #[serde(default)]
    guardrail: Option<String>,
    #[serde(default)]
    tier: Option<String>,
    detector: String,
    tool: String,
    #[serde(default, rename = "match")]
    exact: toml::Table,
    #[serde(default)]
    glob: toml::Table,
    #[serde(default)]
    hash: toml::Table,
    created: String,
    expires: String,
    reason: String,
    created_by: String,
}

/// What the compiler knows about the rest of the bundle.
pub(crate) struct Known<'a> {
    /// Detector ids, with whether each is exemptable.
    pub detectors: &'a std::collections::BTreeMap<String, bool>,
    /// Guardrail ids whose effect is weaker than deny.
    pub suppressible: &'a BTreeSet<String>,
    /// Every guardrail id.
    pub guardrails: &'a BTreeSet<String>,
}

/// Compile one `exceptions.toml`. Errors are `(rule, message)`.
pub(crate) fn parse(
    text: &str,
    known: &Known<'_>,
    out: &mut Exceptions,
) -> Result<(), Vec<(Option<String>, String)>> {
    let file: File = toml::from_str(text).map_err(|e| vec![(None, e.to_string())])?;
    let mut errors = Vec::new();
    for s in file.exception {
        match one(&s, known, out) {
            Ok(es) => out.0.extend(es),
            Err(m) => errors.push((Some(s.id.clone()), m)),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn one(s: &Spec, known: &Known<'_>, out: &Exceptions) -> Result<Vec<Exception>, String> {
    if s.id.is_empty()
        || s.id.len() > 64
        || !s
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("id must be 1-64 letters, digits, '-', '_' or '.'".into());
    }
    if out.0.iter().any(|e| e.id == s.id) {
        return Err("duplicate exception id".into());
    }
    let guardrails: Vec<String> = match (&s.guardrail, &s.tier) {
        (Some(g), None) => {
            if !known.guardrails.contains(g) {
                return Err(format!("unknown guardrail {g:?}"));
            }
            if !known.suppressible.contains(g) {
                return Err(format!(
                    "{g} denies; an exception can only suppress a hold or weaker effect (name the tier, `tier = \"guard\"`, to cover the unattended guard tier)"
                ));
            }
            vec![g.clone()]
        }
        (None, Some(t)) => {
            if t == "block" {
                return Err("the block tier cannot be suppressed".into());
            }
            let Some((_, ids)) = crate::bundle::profile::Tiers::GUARDRAILS
                .iter()
                .find(|(name, _)| name == t)
            else {
                return Err(format!("unknown tier {t:?}: use \"guard\" or \"watch\""));
            };
            let present: Vec<String> = ids
                .iter()
                .filter(|g| known.guardrails.contains(**g))
                .map(|g| (*g).to_owned())
                .collect();
            if present.is_empty() {
                return Err(format!("no guardrail of tier {t:?} in this bundle"));
            }
            present
        }
        (Some(_), Some(_)) => return Err("name a guardrail or a tier, not both".into()),
        (None, None) => return Err("a guardrail or a tier is required".into()),
    };
    match known.detectors.get(&s.detector) {
        None => return Err(format!("unknown detector {:?}", s.detector)),
        Some(false) => {
            return Err(format!(
                "{} is not exemptable; no exception can cover it",
                s.detector
            ));
        }
        Some(true) => {}
    }
    if s.tool.is_empty() {
        return Err("tool is required".into());
    }
    if s.reason.trim().is_empty() || s.created_by.trim().is_empty() {
        return Err("reason and created_by are required".into());
    }
    let created = day(&s.created).ok_or("created must be YYYY-MM-DD")?;
    let expires = day(&s.expires).ok_or("expires must be YYYY-MM-DD")?;
    if expires < created || expires - created > MAX_DAYS {
        return Err(format!(
            "expires must be within {MAX_DAYS} days after created"
        ));
    }
    let fact = |name: &str| Fact::from_name(name).ok_or_else(|| format!("unknown fact {name:?}"));
    let mut exact = Vec::new();
    for (k, v) in &s.exact {
        let v = v
            .as_str()
            .ok_or_else(|| format!("match.{k:?} must be a string"))?;
        exact.push((fact(k)?, v.to_owned()));
    }
    let mut globs = Vec::new();
    for (k, v) in &s.glob {
        let v = v
            .as_str()
            .ok_or_else(|| format!("glob.{k:?} must be a string"))?;
        let g = GlobBuilder::new(v)
            .literal_separator(true)
            .build()
            .map_err(|e| format!("glob {v:?}: {e}"))?;
        globs.push((fact(k)?, g.compile_matcher()));
    }
    let mut hashes = Vec::new();
    for (k, v) in &s.hash {
        let v = v
            .as_str()
            .filter(|v| {
                v.strip_prefix("sha256:").is_some_and(|h| {
                    h.len() == 64
                        && h.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
            })
            .ok_or_else(|| format!("hash.{k:?} must be \"sha256:\" and 64 lowercase hex digits"))?;
        hashes.push((fact(k)?, v.to_owned()));
    }
    if exact.is_empty() && globs.is_empty() && hashes.is_empty() {
        return Err("an exception needs at least one match, glob or hash".into());
    }
    Ok(guardrails
        .into_iter()
        .map(|guardrail| Exception {
            id: s.id.clone(),
            guardrail,
            tier: s.tier.clone(),
            detector: s.detector.clone(),
            tool: s.tool.clone(),
            exact: exact.clone(),
            globs: globs.clone(),
            hashes: hashes.clone(),
            expires_at: (expires + 1) * DAY_MS,
        })
        .collect())
}

/// Days since 1970-01-01 for a `YYYY-MM-DD` date.
fn day(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&m) || d < 1 || d > *days_in.get(usize::try_from(m - 1).ok()?)? {
        return None;
    }
    // Howard Hinnant's days_from_civil.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[cfg(test)]
mod tests {
    use super::day;

    #[test]
    fn dates() {
        assert_eq!(day("1970-01-01"), Some(0));
        assert_eq!(day("2026-12-22"), Some(20_809));
        assert_eq!(day("2028-03-01"), day("2028-02-29").map(|d| d + 1));
        for bad in [
            "2027-02-29",
            "2026-13-01",
            "2026-1-01",
            "20261222",
            "2026-12-00",
        ] {
            assert_eq!(day(bad), None, "{bad}");
        }
    }
}
