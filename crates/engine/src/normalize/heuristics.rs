//! Heuristic rewrites for the `deobfuscated` view (doc 01 §5.1, §5.4).
//! Ported from the old `ag-engine/src/normalize/mod.rs`; every function is
//! linear in the input and returns `None` when nothing changes.

use super::Heuristic;
use std::collections::BTreeMap;

/// Shortest input for character-separator stripping (`a.b.c.d`).
const MIN_CHAR_SEPARATOR_LEN: usize = 7;
/// Shortest input for dominant-separator detection.
const MIN_DOMINANT_SEP_LEN: usize = 5;
/// A separator must occur this often to be dominant.
const MIN_DOMINANT_SEP_COUNT: usize = 2;
/// Shortest result kept after dominant-separator stripping.
const MIN_DOMINANT_STRIPPED_LEN: usize = 4;
/// Shortest alpha-only variant kept.
const MIN_ALPHA_ONLY_LEN: usize = 4;
/// Fewer ASCII letters than this: no ROT13 variant.
const MIN_ROT13_LETTERS: usize = 8;
/// Fewest words for fragmentation detection.
const MIN_FRAGMENT_WORD_COUNT: usize = 4;
/// Longest word counted as a fragment.
const SHORT_WORD_MAX_LEN: usize = 4;
/// Merged buffer length before a flush is considered.
const MERGE_FLUSH_MIN_LEN: usize = 4;
/// Merged buffer length that forces a flush.
const MERGE_FLUSH_MAX_LEN: usize = 12;

/// Every heuristic variant of `s`, in a fixed order.
pub(super) fn all(s: &str) -> Vec<(Heuristic, String)> {
    let candidates = [
        (Heuristic::ShellWordSplit, shell_word_split(s)),
        (Heuristic::ShellQuotes, shell_quotes(s)),
        (Heuristic::SqlComments, sql_comments(s)),
        (Heuristic::Separators, char_separators(s)),
        (Heuristic::Separators, dominant_separator(s)),
        (Heuristic::Rejoin, rejoin_fragments(s)),
        (Heuristic::Collapse, collapse(s)),
        (Heuristic::AlphaOnly, alpha_only(s)),
        (Heuristic::Reverse, reverse(s)),
        (Heuristic::Rot13, rot13(s)),
    ];
    candidates
        .into_iter()
        .filter_map(|(h, v)| v.filter(|t| t != s).map(|t| (h, t)))
        .collect()
}

/// `$IFS`, `${IFS…}`, `$IFS$9` → space; `{a,b,c}` → ` a b c `.
fn shell_word_split(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('$') {
        out.push_str(rest.get(..pos).unwrap_or_default());
        let after = rest.get(pos + 1..).unwrap_or_default();
        if let Some(inner) = after.strip_prefix("{IFS") {
            if let Some(close) = inner.find('}') {
                out.push(' ');
                rest = inner.get(close + 1..).unwrap_or_default();
                continue;
            }
        } else if let Some(tail) = after.strip_prefix("IFS") {
            out.push(' ');
            rest = match tail.as_bytes() {
                [b'$', b'$', ..] => tail.get(2..).unwrap_or_default(),
                [b'$', d, ..] if d.is_ascii_digit() => tail.get(2..).unwrap_or_default(),
                _ => tail,
            };
            continue;
        }
        out.push('$');
        rest = after;
    }
    out.push_str(rest);

    // Brace expansion: a group with a comma and no spaces or nested braces.
    let mut expanded = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(open) = rest.find('{') {
        expanded.push_str(rest.get(..open).unwrap_or_default());
        let after = rest.get(open + 1..).unwrap_or_default();
        match after.find('}') {
            Some(close) => {
                let inner = after.get(..close).unwrap_or_default();
                if inner.contains(',') && !inner.contains(' ') && !inner.contains('{') {
                    expanded.push(' ');
                    expanded.push_str(&inner.replace(',', " "));
                    expanded.push(' ');
                    rest = after.get(close + 1..).unwrap_or_default();
                } else {
                    expanded.push('{');
                    rest = after;
                }
            }
            None => {
                expanded.push('{');
                rest = after;
            }
        }
    }
    expanded.push_str(rest);
    (expanded != s).then_some(expanded)
}

/// Remove quotes and backslashes before letters or digits: `r''m`, `c"a"t`, `r\m` → `rm`, `cat`.
fn shell_quotes(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' => {}
            '\\' if chars.peek().is_some_and(char::is_ascii_alphanumeric) => {}
            _ => out.push(c),
        }
    }
    (out != s).then_some(out)
}

/// Remove empty `/**/` comments, replace other block comments and `--` line
/// comments with a space.
fn sql_comments(s: &str) -> Option<String> {
    if !s.contains("/*") && !s.contains("--") {
        return None;
    }
    // Empty (whitespace-only) block comments join split keywords: DR/**/OP.
    let mut pass1 = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(open) = rest.find("/*") {
        let after = rest.get(open + 2..).unwrap_or_default();
        let body_len = after
            .find(|c: char| !c.is_whitespace())
            .unwrap_or(after.len());
        if after.get(body_len..).is_some_and(|t| t.starts_with("*/")) {
            pass1.push_str(rest.get(..open).unwrap_or_default());
            rest = after.get(body_len + 2..).unwrap_or_default();
        } else {
            pass1.push_str(rest.get(..open + 2).unwrap_or_default());
            rest = after;
        }
    }
    pass1.push_str(rest);

    let mut pass2 = String::with_capacity(pass1.len());
    let mut rest = pass1.as_str();
    while let Some(open) = rest.find("/*") {
        let after = rest.get(open + 2..).unwrap_or_default();
        match after.get(1..).and_then(|t| t.find("*/")) {
            Some(close) => {
                pass2.push_str(rest.get(..open).unwrap_or_default());
                pass2.push(' ');
                rest = after.get(close + 3..).unwrap_or_default();
            }
            None => {
                pass2.push_str(rest.get(..open + 2).unwrap_or_default());
                rest = after;
            }
        }
    }
    pass2.push_str(rest);

    let mut out = String::with_capacity(pass2.len());
    for (n, line) in pass2.split('\n').enumerate() {
        if n > 0 {
            out.push('\n');
        }
        match line.find("--") {
            Some(pos) => {
                out.push_str(line.get(..pos).unwrap_or_default());
                out.push(' ');
            }
            None => out.push_str(line),
        }
    }
    (out != s).then_some(out)
}

fn is_obfuscation_separator(c: char) -> bool {
    matches!(c, '.' | '-' | '/' | '_' | '|' | '+' | '~' | ':')
}

/// `I.g.n.o.r.e` → `Ignore`: four or more letters joined by one repeated separator.
fn char_separators(s: &str) -> Option<String> {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < MIN_CHAR_SEPARATOR_LEN {
        return None;
    }
    let at = |i: usize| chars.get(i).copied();
    let alpha = |i: usize| at(i).is_some_and(char::is_alphabetic);
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while let Some(c) = at(i) {
        let sep = at(i + 1);
        let starts_run = alpha(i)
            && sep.is_some_and(is_obfuscation_separator)
            && alpha(i + 2)
            && at(i + 3) == sep
            && alpha(i + 4)
            && at(i + 5) == sep
            && alpha(i + 6);
        out.push(c);
        i += 1;
        if starts_run {
            while at(i) == sep && alpha(i + 1) {
                if let Some(next) = at(i + 1) {
                    out.push(next);
                }
                i += 2;
            }
        }
    }
    (out != s).then_some(out)
}

/// Strip the separator that most often follows a short letter prefix within a
/// word (`/e.t.c/p.a.s.s.w.d` → `/etc/passwd`, keeping the `/`).
///
/// Same rule as the old `strip_dominant_separator`, but linear (the old scan
/// walked back to the last space for every separator: quadratic on one long
/// token) and deterministic (ties go to the lowest code point; the old
/// `HashMap` picked by hash order).
fn dominant_separator(s: &str) -> Option<String> {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < MIN_DOMINANT_SEP_LEN {
        return None;
    }
    // Letters before each position within its whitespace-delimited token, and
    // the letter total of each token.
    let mut before = Vec::with_capacity(chars.len());
    let mut token_of = Vec::with_capacity(chars.len());
    let mut totals: Vec<usize> = vec![0];
    for &c in &chars {
        if c.is_whitespace() {
            totals.push(0);
        }
        let token = totals.len() - 1;
        let total = totals.last_mut()?;
        before.push(*total);
        token_of.push(token);
        if c.is_alphabetic() {
            *total += 1;
        }
    }
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    for i in 1..chars.len() - 1 {
        let (Some(&c), Some(&b), Some(&t)) = (chars.get(i), before.get(i), token_of.get(i)) else {
            continue;
        };
        if c.is_alphanumeric() || c.is_whitespace() {
            continue;
        }
        let after = totals.get(t).copied().unwrap_or(0).saturating_sub(b);
        if b <= 2 && after >= 1 {
            *counts.entry(c).or_insert(0) += 1;
        }
    }
    // Highest count wins; among equal counts the lowest code point.
    let (&sep, &count) = counts
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))?;
    if count < MIN_DOMINANT_SEP_COUNT {
        return None;
    }
    let out: String = chars.iter().filter(|&&c| c != sep).collect();
    (out != s && out.len() >= MIN_DOMINANT_STRIPPED_LEN).then_some(out)
}

fn is_fragmented(words: &[&str]) -> bool {
    words.len() >= MIN_FRAGMENT_WORD_COUNT
        && words
            .iter()
            .filter(|w| w.len() <= SHORT_WORD_MAX_LEN)
            .count()
            >= words.len() / 2
}

/// `Ig nore prev ious` → `Ignoreprev ious`: greedily merge short fragments.
fn rejoin_fragments(s: &str) -> Option<String> {
    let words: Vec<&str> = s.split_whitespace().collect();
    if !is_fragmented(&words) {
        return None;
    }
    let mut out = String::new();
    let mut buf = String::new();
    let flush = |out: &mut String, buf: &mut String| {
        if !buf.is_empty() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(buf);
            buf.clear();
        }
    };
    for (i, word) in words.iter().enumerate() {
        if word.len() > SHORT_WORD_MAX_LEN {
            flush(&mut out, &mut buf);
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(word);
        } else {
            let starts_upper = i > 0 && word.chars().next().is_some_and(char::is_uppercase);
            if buf.len() >= MERGE_FLUSH_MIN_LEN
                && (buf.len() + word.len() > MERGE_FLUSH_MAX_LEN || starts_upper)
            {
                flush(&mut out, &mut buf);
            }
            buf.push_str(word);
        }
    }
    flush(&mut out, &mut buf);
    (out != s).then_some(out)
}

/// Remove all whitespace from fragmented text.
fn collapse(s: &str) -> Option<String> {
    let words: Vec<&str> = s.split_whitespace().collect();
    if !is_fragmented(&words) {
        return None;
    }
    Some(words.concat())
}

/// Letters only, when that removes more than 10 % of the bytes.
fn alpha_only(s: &str) -> Option<String> {
    let out: String = s.chars().filter(|c| c.is_alphabetic()).collect();
    (out.len() >= MIN_ALPHA_ONLY_LEN && out.len() * 10 < s.len() * 9).then_some(out)
}

fn reverse(s: &str) -> Option<String> {
    Some(s.chars().rev().collect())
}

fn rot13(s: &str) -> Option<String> {
    if s.bytes().filter(u8::is_ascii_alphabetic).count() < MIN_ROT13_LETTERS {
        return None;
    }
    Some(
        s.chars()
            .map(|c| match c {
                'a'..='m' | 'A'..='M' => char::from(c as u8 + 13),
                'n'..='z' | 'N'..='Z' => char::from(c as u8 - 13),
                _ => c,
            })
            .collect(),
    )
}
