//! Normalizer: turns one text field into views to scan (design doc 01 §5).
//!
//! * `raw`: the text as received, truncated on a `char` boundary.
//! * `decoded`: escapes, Unicode folding and embedded blobs decoded to a
//!   fixed point. Faithful decoding only, no guesses.
//! * `deobfuscated`: heuristic rewrites of `decoded`, scanned only by
//!   detectors that opt in.
//!
//! All work is bounded by [`Limits`], counted in bytes and steps (never time),
//! so the result is deterministic. Anything cut short is reported in
//! [`Normalized::skipped`] and makes coverage incomplete.

mod blobs;
mod escapes;
mod fold;
mod heuristics;
pub mod signals;

use crate::contracts::decision::{DecodeStep, SkipReason};
use signals::BlobKind;
use std::borrow::Cow;

/// Which family of variants a detector scans (03b §4.1 `views`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum View {
    /// The field as received.
    Raw,
    /// Faithful decoding of `raw`.
    Decoded,
    /// Heuristic rewrites of `decoded`.
    Deobfuscated,
}

/// The rewrite that produced a `deobfuscated` variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Heuristic {
    /// `$IFS` and brace expansion turned back into spaces.
    ShellWordSplit,
    /// Quotes and backslashes spliced out of words (`r''m`, `c"a"t`, `r\m`).
    ShellQuotes,
    /// SQL comments removed (`DR/**/OP`).
    SqlComments,
    /// Single-character separators removed (`I.g.n.o.r.e`).
    Separators,
    /// Space-fragmented words rejoined (`Ig nore prev ious`).
    Rejoin,
    /// All whitespace removed.
    Collapse,
    /// Letters only.
    AlphaOnly,
    /// Characters reversed.
    Reverse,
    /// ROT13.
    Rot13,
}

/// Work limits for one field. Set by the bundle and the runtime profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Input longer than this is truncated (on a `char` boundary).
    pub max_input_bytes: usize,
    /// No derived variant may be longer than this.
    pub max_variant_bytes: usize,
    /// All variants together, including raw.
    pub max_total_bytes: usize,
    /// Decode rounds for the `decoded` view.
    pub max_depth: u8,
    /// Variants per field, including raw.
    pub max_variants: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: 256 * 1024,
            max_variant_bytes: 256 * 1024,
            max_total_bytes: 1024 * 1024,
            max_depth: 4,
            max_variants: 16,
        }
    }
}

/// One text to scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant<'a> {
    /// Which view it belongs to.
    pub view: View,
    /// The text. `raw` borrows the input.
    pub text: Cow<'a, str>,
    /// Decoders applied, in order (empty for `raw`).
    pub via: Vec<DecodeStep>,
    /// The heuristic, for `deobfuscated` variants only.
    pub heuristic: Option<Heuristic>,
}

/// The views of one field.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Normalized<'a> {
    /// `raw` first, then `decoded` (if different), then `deobfuscated`.
    /// No two variants have the same text.
    pub variants: Vec<Variant<'a>>,
    /// Binary content found in decoded blobs, in order of first appearance.
    pub blobs: Vec<BlobKind>,
    /// Decode rounds that changed the text.
    pub max_depth: u8,
    /// Work cut short. Empty means coverage is complete.
    pub skipped: Vec<SkipReason>,
}

impl Normalized<'_> {
    /// True when nothing was truncated or skipped.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.skipped.is_empty()
    }
}

/// Normalize one text field.
#[must_use]
pub fn normalize<'a>(text: &'a str, limits: &Limits) -> Normalized<'a> {
    let mut acc = Acc {
        out: Normalized::default(),
        used: 0,
        limits,
    };

    let raw = if text.len() > limits.max_input_bytes {
        acc.skip(SkipReason::Truncated);
        text.get(..text.floor_char_boundary(limits.max_input_bytes))
            .unwrap_or_default()
    } else {
        text
    };
    // Raw is always kept, even when it alone exceeds the total budget.
    acc.used = raw.len();
    acc.out.variants.push(Variant {
        view: View::Raw,
        text: Cow::Borrowed(raw),
        via: Vec::new(),
        heuristic: None,
    });

    let (decoded, via) = decode_to_fixed_point(raw, &mut acc);
    if decoded != raw {
        acc.push(Variant {
            view: View::Decoded,
            text: Cow::Owned(decoded.clone()),
            via: via.clone(),
            heuristic: None,
        });
    }

    for (heuristic, text) in heuristics::all(&decoded) {
        acc.push(Variant {
            view: View::Deobfuscated,
            text: Cow::Owned(text),
            via: via.clone(),
            heuristic: Some(heuristic),
        });
    }
    acc.out
}

fn decode_to_fixed_point(raw: &str, acc: &mut Acc<'_, '_>) -> (String, Vec<DecodeStep>) {
    let mut current = raw.to_owned();
    let mut via = Vec::new();
    let mut depth: u8 = 0;
    loop {
        let mut steps = Vec::new();
        let mut next: Option<String> = None;
        if let Some(t) = escapes::decode(next.as_deref().unwrap_or(&current), &mut steps) {
            next = Some(t);
        }
        if let Some(t) = fold::fold(next.as_deref().unwrap_or(&current)) {
            push_step(&mut steps, DecodeStep::Unicode);
            next = Some(t);
        }
        let mut found = Vec::new();
        if let Some(t) = blobs::decode(
            next.as_deref().unwrap_or(&current),
            &mut steps,
            &mut found,
            acc.limits.max_variant_bytes,
            &mut acc.out.skipped,
        ) {
            next = Some(t);
        }
        for kind in found {
            if !acc.out.blobs.contains(&kind) {
                acc.out.blobs.push(kind);
            }
        }
        let Some(next) = next.filter(|t| *t != current) else {
            break;
        };
        if depth >= acc.limits.max_depth {
            acc.skip(SkipReason::DecodeDepth);
            break;
        }
        if next.len() > acc.limits.max_variant_bytes {
            acc.skip(SkipReason::BudgetExhausted);
            break;
        }
        current = next;
        via.extend(steps);
        depth = depth.saturating_add(1);
    }
    acc.out.max_depth = depth;
    (current, via)
}

pub(crate) fn push_step(steps: &mut Vec<DecodeStep>, step: DecodeStep) {
    if !steps.contains(&step) {
        steps.push(step);
    }
}

struct Acc<'a, 'l> {
    out: Normalized<'a>,
    used: usize,
    limits: &'l Limits,
}

impl<'a> Acc<'a, '_> {
    fn skip(&mut self, reason: SkipReason) {
        if !self.out.skipped.contains(&reason) {
            self.out.skipped.push(reason);
        }
    }

    fn push(&mut self, v: Variant<'a>) {
        if self.out.variants.iter().any(|x| x.text == v.text) {
            return;
        }
        let len = v.text.len();
        if self.out.variants.len() >= self.limits.max_variants
            || len > self.limits.max_variant_bytes
            || self.used.saturating_add(len) > self.limits.max_total_bytes
        {
            self.skip(SkipReason::BudgetExhausted);
            return;
        }
        self.used = self.used.saturating_add(len);
        self.out.variants.push(v);
    }
}
