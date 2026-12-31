//! The response path (doc 23 §5.1, §16): what a tool returned, read by the
//! `phase = "response"` detectors before the agent reads it.
//!
//! The tool has already run, so nothing here decides a verdict. A match
//! withholds the matched text and its labels go to the session as a
//! response event, where `[[taint]]` rules can flag it; the calls after
//! it are decided with that flag. A detector tagged `record-only`, or one
//! that also runs on the request (`phase = ["request", "response"]`), is
//! recorded and nothing more.

use std::collections::BTreeSet;

use serde_json::Value;

use super::Engine;
use crate::contracts::containment::Level;
use crate::contracts::decision::SkipReason;
use crate::contracts::primitives::{ActionClass, Label, RequestId, RuleId, Timestamp};
use crate::contracts::session::{Baseline, SessionState};
use crate::detect::redact::{ceil, floor};
use crate::detect::{DetectInput, Finding, Phase};
use crate::extract::{self, Context, Fact};
use crate::session::{self, Event, EventKind, Observed};

/// The tag of a response detector whose matches are only recorded: local
/// files quote these phrases in docs and tests, and the agent edits them.
pub const RECORD_ONLY_TAG: &str = "record-only";

/// Text withheld from one string of the output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Withheld {
    /// JSON pointer of the string in the output.
    pub source: String,
    /// Byte range in that string.
    pub start: usize,
    /// End of the range.
    pub end: usize,
    /// The detector that matched it.
    pub detector: RuleId,
}

/// What the response detectors found in one tool output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseScan {
    /// Findings that withhold text and go to the session.
    pub findings: Vec<Finding>,
    /// Findings of `record-only` detectors.
    pub recorded: Vec<Finding>,
    /// The ranges to withhold, by source, earliest first, overlaps merged.
    pub withheld: Vec<Withheld>,
    /// Normalizer or extractor work cut short: part of the output was not read.
    pub skipped: Vec<SkipReason>,
}

impl ResponseScan {
    /// The labels of the withholding findings.
    #[must_use]
    pub fn labels(&self) -> BTreeSet<Label> {
        self.findings
            .iter()
            .flat_map(|f| f.labels.iter().cloned())
            .collect()
    }

    /// The output with each withheld range replaced by a marker that names
    /// the rule; keys and the shape are kept, as the clients require.
    #[must_use]
    pub fn apply(&self, output: &Value) -> Value {
        let mut out = output.clone();
        let mut sources: Vec<&str> = self.withheld.iter().map(|w| w.source.as_str()).collect();
        sources.dedup();
        for source in sources {
            let Some(Value::String(text)) = out.pointer_mut(source) else {
                continue;
            };
            let mut new = String::with_capacity(text.len());
            let mut at = 0;
            for w in self.withheld.iter().filter(|w| w.source == source) {
                new.push_str(text.get(at..w.start).unwrap_or_default());
                new.push_str(&marker(&w.detector));
                at = w.end;
            }
            new.push_str(text.get(at..).unwrap_or_default());
            *text = new;
        }
        out
    }
}

/// What the agent reads in place of withheld text.
#[must_use]
pub fn marker(detector: &RuleId) -> String {
    format!(
        "«withheld by Clampd: text that looked like instructions to an AI agent ({})»",
        detector.as_str()
    )
}

impl Engine {
    /// Run the response detectors over a tool's output. `args` are the
    /// call's arguments: a shell call's programs scope the detectors
    /// (`applies_to.programs`). Pure, like a decision.
    #[must_use]
    pub fn scan_response(
        &self,
        client: &str,
        tool: &str,
        args: &Value,
        output: &Value,
    ) -> ResponseScan {
        let b = self.bundle();
        let ctx = Context {
            cwd: None,
            home: None,
            workspace: None,
            extra_roots: &[],
            links: &[],
            control: &[],
        };
        let (action, request) = b.extract_call(client, tool, args, &ctx);
        let action = b.taxonomy().resolve(&action);
        let facts = extract::output_text(output, &b.profile.extract);
        let programs = request.programs();
        let detection = b.detectors.detect(
            &DetectInput {
                action: &action,
                phase: Phase::Response,
                limits: b.profile.normalize,
                programs: &programs,
            },
            &facts,
        );
        let mut scan = ResponseScan {
            skipped: facts.skipped.clone(),
            ..ResponseScan::default()
        };
        for r in detection.skipped {
            if !scan.skipped.contains(&r) {
                scan.skipped.push(r);
            }
        }
        for f in detection.findings {
            if b.detectors.has_tag(&f.detector, RECORD_ONLY_TAG)
                || b.detectors.on_request(&f.detector)
            {
                scan.recorded.push(f);
            } else {
                scan.findings.push(f);
            }
        }
        // Every string, not only the hits a finding lists (at most
        // MAX_HITS): each match is withheld.
        let mut ranges: Vec<Withheld> = Vec::new();
        for entry in facts.entries.iter().filter(|e| e.fact == Fact::Text) {
            let Some(text) = entry.value.as_str() else {
                continue;
            };
            for f in &scan.findings {
                for (start, end) in b.detectors.spans(&f.detector, text) {
                    ranges.push(Withheld {
                        source: entry.source.clone(),
                        start: floor(text, start),
                        end: ceil(text, end),
                        detector: f.detector.clone(),
                    });
                }
            }
        }
        scan.withheld = merged(ranges);
        scan
    }

    /// Fold a scanned response into the session: its labels, as a response
    /// event of the call `request_id` of class `action`, so `[[taint]]`
    /// rules on labels can flag the session (doc 23 §5.2).
    #[must_use]
    pub fn observe_response(
        &self,
        state: SessionState,
        baseline: Baseline,
        action: &ActionClass,
        scan: &ResponseScan,
        request_id: RequestId,
        at: Timestamp,
    ) -> Observed {
        let labels = scan.labels();
        let action = self.bundle().taxonomy().resolve(action);
        session::observe(
            state,
            baseline,
            &Event {
                request_id,
                kind: EventKind::Response,
                action: &action,
                labels: &labels,
                at,
                finding_risk_bp: session::finding_risk_bp(&scan.findings),
                containment: Level::Observe,
            },
            &self.bundle().session,
            &self.bundle().profile.session,
        )
    }
}

/// Earliest first by source; overlapping ranges in one string merged, the
/// first detector named.
fn merged(mut ranges: Vec<Withheld>) -> Vec<Withheld> {
    ranges.sort_by(|a, b| {
        a.source
            .cmp(&b.source)
            .then(a.start.cmp(&b.start))
            .then(b.end.cmp(&a.end))
    });
    let mut out: Vec<Withheld> = Vec::new();
    for r in ranges {
        match out.last_mut() {
            Some(last) if last.source == r.source && r.start < last.end => {
                last.end = last.end.max(r.end);
            }
            _ => out.push(r),
        }
    }
    out
}
