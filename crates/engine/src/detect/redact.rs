//! Masking secret values in text: tool output and prompts (doc 12 §6,
//! OI-83).
//!
//! Detectors tagged `redact` give the patterns; a match block's `mask_as`
//! says what a match is (default: the detector's title). Only these
//! detectors are compiled, so masking a tool's output costs a few
//! milliseconds where a full bundle compile would cost twenty. The normal
//! compile checks that a `redact` detector's blocks are regexes and checks
//! that apply to each match (`validator`, `not_after`, `near`), so a mask
//! never depends on a condition it cannot check per match. Masking reads
//! no lists (`not_in_list` is skipped), so a test number is masked like
//! any other.
//!
//! The regexes of `phase = "response"` detectors are a first check: only
//! output one of them matches needs the whole policy, which decides with
//! `applies_to` and `unless` (doc 23 §16). They sit behind the detectors'
//! literal prefilter and compile only when their literals are in the text,
//! so output with none of their words costs no regex compile.

use super::matcher::{LazyRegex, Scoped, build_regex};
use super::spec::Conditions;
use super::spec::File;
use super::{HostLists, Lists, NameLists, Prefilter, ValueLists};
use crate::pack::{CompileError, Source};
use regex::bytes::Regex;
use std::sync::Arc;

/// The tag that makes a detector's patterns mask text.
pub const REDACT_TAG: &str = "redact";

/// Masking groups a profile turns on in `[masking]` (doc 23 §5.5): a
/// `redact` detector with `mask_opt_in` masks only when its group is on.
pub const MASK_OPT_IN: [&str; 1] = ["pii"];

struct Pattern {
    re: Regex,
    mask: String,
    detector: String,
    /// The block's per-match checks (`validator`, `not_after`, `near`):
    /// a match that fails them is not masked (doc 23 §18).
    scoped: Option<Arc<Scoped>>,
}

/// The compiled masking patterns of a set of detector sources, and the
/// response detectors' regexes.
pub struct Redactor {
    patterns: Vec<Pattern>,
    /// Each response detector's regexes, with the block's per-match checks.
    response: Vec<(LazyRegex, Option<Arc<Scoped>>)>,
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
    /// the response detectors. Other detectors are only parsed. A detector
    /// with `mask_opt_in` is left out unless `opted_in` names its group
    /// (the profile's `[masking]`).
    ///
    /// # Errors
    /// A source that is not valid TOML, or a pattern that does not compile.
    pub fn compile(sources: &[Source], opted_in: &[String]) -> Result<Self, Vec<CompileError>> {
        let mut patterns = Vec::new();
        let mut response = Vec::new();
        let mut errors = Vec::new();
        // Masking reads no lists: `not_in_list` is removed below.
        let (hosts, names, values) = (HostLists::new(), NameLists::new(), ValueLists::new());
        let lists = Lists {
            hosts: &hosts,
            names: &names,
            values: &values,
        };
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
                let redact = d.tags.iter().any(|t| t == REDACT_TAG)
                    && d.mask_opt_in.as_ref().is_none_or(|g| opted_in.contains(g));
                // Its compile errors are the detector compile's to report.
                let respond = d.phase.sides().is_ok_and(|(_, response)| response);
                if !redact && !respond {
                    continue;
                }
                for table in &d.matches {
                    let mask = table
                        .get("mask_as")
                        .and_then(toml::Value::as_str)
                        .unwrap_or(&d.title);
                    let scoped = if redact || respond {
                        let mut t = table.clone();
                        t.remove("mask_as");
                        t.remove("unless");
                        // No lists here (see the module doc).
                        t.remove("not_in_list");
                        match toml::Value::Table(t)
                            .try_into::<Conditions>()
                            .map_err(|e| e.to_string())
                            .and_then(|c| Scoped::compile(&c, d.unicode, lists, true))
                        {
                            Ok(s) if s.is_empty() => None,
                            Ok(s) => Some(Arc::new(s)),
                            Err(e) => {
                                errors.push(CompileError {
                                    source: src.name.clone(),
                                    rule: Some(d.id.clone()),
                                    message: e,
                                });
                                continue;
                            }
                        }
                    } else {
                        None
                    };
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
                                response.push((re, scoped.clone()));
                            }
                            continue;
                        }
                        match build_regex(r, d.unicode) {
                            Ok(re) => patterns.push(Pattern {
                                re,
                                mask: mask.to_owned(),
                                detector: d.id.clone(),
                                scoped: scoped.clone(),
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
                    .map(|(r, _)| vec![r.literals()])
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
            .any(|((re, scoped), candidate)| {
                candidate
                    && match scoped {
                        None => re.is_match(text),
                        Some(s) => {
                            re.may_match(text)
                                && re.get().is_some_and(|r| {
                                    r.find_iter(text.as_bytes())
                                        .any(|m| s.check(text, m.start(), m.end()))
                                })
                        }
                    }
            })
    }

    /// Replace every match with `«masked: <kind>»`. Overlapping matches are
    /// merged into one mask. `None` when nothing matched.
    #[must_use]
    pub fn redact(&self, text: &str) -> Option<(String, Vec<Masked>)> {
        let mut spans: Vec<(usize, usize, usize)> = Vec::new();
        for (i, p) in self.patterns.iter().enumerate() {
            for m in p.re.find_iter(text.as_bytes()) {
                if m.end() > m.start()
                    && p.scoped
                        .as_ref()
                        .is_none_or(|s| s.check(text, m.start(), m.end()))
                {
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
