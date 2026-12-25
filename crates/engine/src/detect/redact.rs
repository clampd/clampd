//! Masking secret values in text: tool output and prompts (doc 12 §6,
//! OI-83).
//!
//! Detectors tagged `redact` give the patterns; a match block's `mask_as`
//! says what a match is (default: the detector's title). Only these
//! detectors are compiled, so masking a tool's output costs a few
//! milliseconds where a full bundle compile would cost twenty. The normal
//! compile checks that a `redact` detector's blocks are plain regexes, so a
//! mask never depends on a condition it cannot check per match.

use super::matcher::build_regex;
use super::spec::File;
use crate::pack::{CompileError, Source};
use regex::bytes::Regex;

/// The tag that makes a detector's patterns mask text.
pub const REDACT_TAG: &str = "redact";

struct Pattern {
    re: Regex,
    mask: String,
    detector: String,
}

/// The compiled masking patterns of a set of detector sources.
pub struct Redactor {
    patterns: Vec<Pattern>,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redactor")
            .field("patterns", &self.patterns.len())
            .finish()
    }
}

/// One masked value: which detector matched and what it was, never the
/// value itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Masked {
    /// Detector id.
    pub detector: String,
    /// What was masked (`mask_as`, or the detector's title).
    pub kind: String,
}

impl Redactor {
    /// Compile the `redact` detectors of these sources. Other detectors are
    /// only parsed.
    ///
    /// # Errors
    /// A source that is not valid TOML, or a pattern that does not compile.
    pub fn compile(sources: &[Source]) -> Result<Self, Vec<CompileError>> {
        let mut patterns = Vec::new();
        let mut errors = Vec::new();
        for src in sources {
            let file: File = match toml::from_str(&src.toml) {
                Ok(f) => f,
                Err(e) => {
                    errors.push(CompileError {
                        source: src.name.clone(),
                        rule: None,
                        message: e.to_string(),
                    });
                    continue;
                }
            };
            for d in file
                .detector
                .iter()
                .filter(|d| d.tags.iter().any(|t| t == REDACT_TAG))
            {
                for table in &d.matches {
                    let mask = table
                        .get("mask_as")
                        .and_then(toml::Value::as_str)
                        .unwrap_or(&d.title);
                    let mut regexes: Vec<&str> = Vec::new();
                    if let Some(r) = table.get("regex").and_then(toml::Value::as_str) {
                        regexes.push(r);
                    }
                    if let Some(rs) = table.get("regex_set").and_then(toml::Value::as_array) {
                        regexes.extend(rs.iter().filter_map(toml::Value::as_str));
                    }
                    for r in regexes {
                        match build_regex(r, d.unicode) {
                            Ok(re) => patterns.push(Pattern {
                                re,
                                mask: mask.to_owned(),
                                detector: d.id.clone(),
                            }),
                            Err(e) => errors.push(CompileError {
                                source: src.name.clone(),
                                rule: Some(d.id.clone()),
                                message: format!("regex {r:?}: {e}"),
                            }),
                        }
                    }
                }
            }
        }
        if errors.is_empty() {
            Ok(Self { patterns })
        } else {
            Err(errors)
        }
    }

    /// Whether there is nothing to mask with.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Replace every match with `«masked: <kind>»`. Overlapping matches are
    /// merged into one mask. `None` when nothing matched.
    #[must_use]
    pub fn redact(&self, text: &str) -> Option<(String, Vec<Masked>)> {
        let mut spans: Vec<(usize, usize, usize)> = Vec::new();
        for (i, p) in self.patterns.iter().enumerate() {
            for m in p.re.find_iter(text.as_bytes()) {
                if m.end() > m.start() {
                    spans.push((m.start(), m.end(), i));
                }
            }
        }
        if spans.is_empty() {
            return None;
        }
        // Earliest first; of two at the same start, the longer first.
        spans.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        let mut out = String::with_capacity(text.len());
        let mut masked = Vec::new();
        let mut at = 0;
        for (start, end, i) in spans {
            let (start, end) = (floor(text, start), ceil(text, end));
            if start < at {
                // Inside or across the previous mask: extend it.
                at = at.max(end);
                continue;
            }
            let Some(p) = self.patterns.get(i) else {
                continue;
            };
            out.push_str(text.get(at..start).unwrap_or_default());
            out.push_str("«masked: ");
            out.push_str(&p.mask);
            out.push('»');
            masked.push(Masked {
                detector: p.detector.clone(),
                kind: p.mask.clone(),
            });
            at = end;
        }
        out.push_str(text.get(at..).unwrap_or_default());
        Some((out, masked))
    }
}

fn floor(text: &str, mut i: usize) -> usize {
    while i > 0 && !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil(text: &str, mut i: usize) -> usize {
    while i < text.len() && !text.is_char_boundary(i) {
        i += 1;
    }
    i
}
