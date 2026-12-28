//! Call-log readers for `clampd policy simulate` (doc 09 §7.1).
//!
//! - `calls`: Clampd's call log, one hook payload per line (`session_id`,
//!   `cwd`, `tool_name`, `tool_input`, `timestamp`, optional `client`, and
//!   optional `facts`: `[[path, text], …]`, the text an adapter supplies
//!   with the call, such as an MCP tool's description or a script the call
//!   runs).
//! - `claude-code`: Claude Code session logs. The format is not documented
//!   and changes, so the reader takes only what it needs (`type =
//!   "assistant"` lines, their `tool_use` blocks, `sessionId`, `cwd`,
//!   `timestamp`) and counts everything else as skipped.

use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::Path;

use serde_json::Value;

/// Longest log line read; longer lines are skipped.
const MAX_LINE: usize = 4 * 1024 * 1024;

/// A tool call read from a log.
#[derive(Debug, Clone, PartialEq)]
pub struct LoggedCall {
    /// Session id from the log.
    pub session: String,
    /// Unix milliseconds.
    pub at: i64,
    /// Position in the input, for stable ordering.
    pub order: usize,
    /// Client (`claude-code`, `cursor`, `copilot`).
    pub client: String,
    /// Tool name.
    pub tool: String,
    /// Arguments.
    pub args: Value,
    /// Working directory, when logged.
    pub cwd: Option<String>,
    /// Adapter-supplied text, as `(path, text)` (`calls` format only).
    pub facts: Vec<(String, String)>,
}

/// Log format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Clampd call log.
    Calls,
    /// Claude Code session log.
    ClaudeCode,
}

/// Calls read, and lines skipped by reason.
#[derive(Debug, Clone, Default)]
pub struct Read {
    /// Calls in input order.
    pub calls: Vec<LoggedCall>,
    /// Skipped lines by reason.
    pub skipped: BTreeMap<String, u64>,
}

impl Read {
    fn skip(&mut self, why: &str) {
        *self.skipped.entry(why.to_owned()).or_default() += 1;
    }
}

/// Parse an RFC 3339 time (`2026-12-22T10:00:00.123Z`, `…+02:00`) to Unix
/// milliseconds.
#[must_use]
pub fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())?
    };
    if b.len() < 20
        || b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || !matches!(b.get(10), Some(b'T' | b't' | b' '))
    {
        return None;
    }
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let mut i = 19;
    let mut ms = 0;
    if b.get(i) == Some(&b'.') {
        let start = i + 1;
        i = start;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        let frac = s.get(start..i)?;
        if frac.is_empty() {
            return None;
        }
        let three: String = frac.chars().chain("000".chars()).take(3).collect();
        ms = three.parse().ok()?;
    }
    let offset = match b.get(i)? {
        b'Z' | b'z' if i + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if i + 6 == b.len() && b.get(i + 3) == Some(&b':') => {
            let m = num(i + 1..i + 3)? * 60 + num(i + 4..i + 6)?;
            if *sign == b'+' { m } else { -m }
        }
        _ => return None,
    };
    // Days from the civil date (Howard Hinnant's algorithm).
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 86_400 + h * 3_600 + mi * 60 + sec - offset * 60) * 1_000) + ms)
}

/// Format Unix milliseconds as RFC 3339 UTC, to the second.
#[must_use]
pub fn format_time(ms: i64) -> String {
    let secs = ms.div_euclid(1_000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let hms = format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    );
    match ms.rem_euclid(1_000) {
        0 => format!("{hms}Z"),
        frac => format!("{hms}.{frac:03}Z"),
    }
}

fn time(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => parse_time(s),
        _ => None,
    }
}

fn str_of(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str).map(str::to_owned)
}

/// Guess the format from the first JSON line.
#[must_use]
pub fn detect(first: &Value) -> Format {
    if first.get("tool_name").is_some() {
        Format::Calls
    } else {
        Format::ClaudeCode
    }
}

/// Read one line into `out`.
fn line(format: Format, text: &str, out: &mut Read) {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        out.skip("unreadable JSON");
        return;
    };
    let order = out.calls.len();
    match format {
        Format::Calls => {
            let (Some(tool), Some(at)) = (str_of(v.get("tool_name")), time(v.get("timestamp")))
            else {
                out.skip("calls: no tool_name or timestamp");
                return;
            };
            out.calls.push(LoggedCall {
                session: str_of(v.get("session_id")).unwrap_or_default(),
                at,
                order,
                client: str_of(v.get("client")).unwrap_or_else(|| "claude-code".into()),
                tool,
                args: v
                    .get("tool_input")
                    .cloned()
                    .unwrap_or(Value::Object(serde_json::Map::new())),
                cwd: str_of(v.get("cwd")),
                facts: v
                    .get("facts")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|p| {
                        let p = p.as_array()?;
                        Some((
                            p.first()?.as_str()?.to_owned(),
                            p.get(1)?.as_str()?.to_owned(),
                        ))
                    })
                    .collect(),
            });
        }
        Format::ClaudeCode => {
            if v.get("type").and_then(Value::as_str) != Some("assistant") {
                out.skip("claude-code: not an assistant message");
                return;
            }
            let blocks = v.pointer("/message/content").and_then(Value::as_array);
            let uses: Vec<&Value> = blocks
                .into_iter()
                .flatten()
                .filter(|b| b.get("type").and_then(Value::as_str) == Some("tool_use"))
                .collect();
            if uses.is_empty() {
                out.skip("claude-code: no tool call");
                return;
            }
            let Some(at) = time(v.get("timestamp")) else {
                out.skip("claude-code: no timestamp");
                return;
            };
            for u in uses {
                let Some(tool) = str_of(u.get("name")) else {
                    out.skip("claude-code: tool call without a name");
                    continue;
                };
                out.calls.push(LoggedCall {
                    session: str_of(v.get("sessionId")).unwrap_or_default(),
                    at,
                    order: out.calls.len(),
                    client: "claude-code".into(),
                    tool,
                    args: u
                        .get("input")
                        .cloned()
                        .unwrap_or(Value::Object(serde_json::Map::new())),
                    cwd: str_of(v.get("cwd")),
                    facts: Vec::new(),
                });
            }
        }
    }
}

/// Read log text. `format` `None` guesses from the first JSON line.
pub fn read_text(text: &str, format: Option<Format>, out: &mut Read) {
    let mut format = format;
    for l in text.lines() {
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        if l.len() > MAX_LINE {
            out.skip("line too long");
            continue;
        }
        let f = *format.get_or_insert_with(|| {
            serde_json::from_str(l).map_or(Format::ClaudeCode, |v| detect(&v))
        });
        line(f, l, out);
    }
}

/// Read a log file, line by line.
pub fn read_file(path: &Path, format: Option<Format>, out: &mut Read) -> Result<(), String> {
    let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut format = format;
    for l in std::io::BufReader::new(f).lines() {
        let Ok(l) = l else {
            out.skip("unreadable line");
            continue;
        };
        if l.len() > MAX_LINE {
            out.skip("line too long");
            continue;
        }
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        let f = *format.get_or_insert_with(|| {
            serde_json::from_str(l).map_or(Format::ClaudeCode, |v| detect(&v))
        });
        line(f, l, out);
    }
    Ok(())
}

/// Claude Code's log directory for a project: `~/.claude/projects/<dir>`,
/// where `<dir>` is the project path with every character other than an
/// ASCII letter or digit replaced by `-`.
#[must_use]
pub fn claude_code_dir(home: &Path, project: &Path) -> std::path::PathBuf {
    let slug: String = project
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    home.join(".claude").join("projects").join(slug)
}

/// The `*.jsonl` files in a directory, sorted.
pub fn jsonl_files(dir: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl") && p.is_file())
        .collect();
    out.sort();
    Ok(out)
}
