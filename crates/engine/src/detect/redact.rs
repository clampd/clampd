//! Masking secret values in text: tool output and prompts (doc 12 §6,
//! OI-83).
//!
//! Detectors tagged `redact` give the patterns; a match block's `mask_as`
//! says what a match is (default: the detector's title). Only these
//! detectors are compiled, so masking a tool's output costs a few
//! milliseconds where a full bundle compile would cost twenty. The normal
//! compile checks that a `redact` detector's blocks are plain regexes, so a
//! mask never depends on a condition it cannot check per match.
//!
//! The regexes of `phase = "response"` detectors are a first check: only
//! output one of them matches needs the whole policy, which decides with
//! `applies_to` and `unless` (doc 23 §16). They sit behind the detectors'
//! literal prefilter and compile only when their literals are in the text,
//! so output with none of their words costs no regex compile.

use super::Prefilter;
use super::matcher::{LazyRegex, build_regex};
use super::spec::{File, PhaseSpec};
use crate::pack::{CompileError, Source};
use regex::bytes::Regex;

/// The tag that makes a detector's patterns mask text.
pub const REDACT_TAG: &str = "redact";

struct Pattern {
    re: Regex,
    mask: String,
    detector: String,
}

/// The compiled masking patterns of a set of detector sources, and the
/// response detectors' regexes.
pub struct Redactor {
    patterns: Vec<Pattern>,
    response: Vec<LazyRegex>,
    prefilter: Prefilter,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redactor")
            .field("patterns", &self.patterns.len())
            .field("response", &self.response.len())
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
    /// Compile the `redact` detectors of these sources, and the regexes of
    /// the response detectors. Other detectors are only parsed.
    ///
    /// # Errors
    /// A source that is not valid TOML, or a pattern that does not compile.
    pub fn compile(sources: &[Source]) -> Result<Self, Vec<CompileError>> {
        let mut patterns = Vec::new();
        let mut response = Vec::new();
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
            for d in &file.detector {
                let redact = d.tags.iter().any(|t| t == REDACT_TAG);
                let respond = matches!(d.phase, PhaseSpec::Response);
                if !redact && !respond {
                    continue;
                }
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
                        if respond {
                            // Checked when the whole policy compiles; here
                            // compiled on first use only.
                            if let Ok(re) = LazyRegex::new(r, d.unicode, true) {
                                response.push(re);
                            }
                            continue;
                        }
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
            let prefilter = Prefilter::new(
                &response
                    .iter()
                    .map(|r| vec![r.literals()])
                    .collect::<Vec<_>>(),
            );
            Ok(Self {
                patterns,
                response,
                prefilter,
            })
        } else {
            Err(errors)
        }
    }

    /// Whether there is nothing to mask with.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Whether some response detector's regex matches this text: only then
    /// is the output scanned with the whole policy (doc 23 §16).
    #[must_use]
    pub fn may_respond(&self, text: &str) -> bool {
        let candidates = self.prefilter.candidates(text);
        self.response
            .iter()
            .zip(candidates)
            .any(|(re, candidate)| candidate && re.is_match(text))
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

/// The char boundary at or before `i`.
pub(crate) fn floor(text: &str, mut i: usize) -> usize {
    while i > 0 && !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// The char boundary at or after `i`.
pub(crate) fn ceil(text: &str, mut i: usize) -> usize {
    while i < text.len() && !text.is_char_boundary(i) {
        i += 1;
    }
    i
}
