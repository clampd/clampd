//! Matchers and the literals the prefilter needs from them (doc 01 §6.2–6.3).

use super::redact;
use super::spec::Conditions;
use super::validators;
use super::{Lists, NameList};
use crate::normalize::signals::shannon_entropy;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use regex::bytes::{Regex, RegexBuilder};
use regex_syntax::hir::literal::{ExtractKind, Extractor};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::OnceLock;

/// Shortest regex-derived literal worth indexing (S3).
const MIN_REGEX_LITERAL: usize = 3;
/// Bound on literal extraction per pattern.
const LITERAL_LIMIT: usize = 64;
/// Regex matches checked by a match-scoped validator or entropy test.
const MAX_SCOPED_MATCHES: usize = 64;
/// Bytes on each side of a match that `near` searches, by default.
const NEAR_WINDOW: usize = 80;
/// The widest `near_window` a detector may set.
const MAX_NEAR_WINDOW: usize = 1024;
const REGEX_SIZE_LIMIT: usize = 4 << 20;
const REGEX_NEST_LIMIT: u32 = 64;

/// A value under test.
#[derive(Debug, Clone, Copy)]
pub(super) enum Val<'a> {
    Text(&'a str),
    Bool(bool),
    Int(i64),
}

/// A regex compiled on first use. A full compile validates and pre-fills
/// it; a verified bundle (doc 10 §5.3, OI-89) leaves it empty, so only the
/// regexes the prefilter selects for a call are ever built.
pub(super) struct LazyRegex {
    src: String,
    unicode: bool,
    cell: OnceLock<Option<Regex>>,
    /// The ASCII digits every match contains, found when the prefilter
    /// reads the regex's literals: a text with fewer is not searched, so a
    /// digits-only pattern is not built for it (doc 23 §19, OI-176).
    min_digits: OnceLock<usize>,
}

pub(super) fn build_regex(src: &str, unicode: bool) -> Result<Regex, regex::Error> {
    RegexBuilder::new(src)
        .unicode(unicode)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .nest_limit(REGEX_NEST_LIMIT)
        .build()
}

impl LazyRegex {
    pub(super) fn new(src: &str, unicode: bool, verified: bool) -> Result<Self, String> {
        let cell = OnceLock::new();
        if !verified {
            let re = build_regex(src, unicode).map_err(|e| format!("regex {src:?}: {e}"))?;
            let _ = cell.set(Some(re));
        }
        Ok(Self {
            src: src.to_owned(),
            unicode,
            cell,
            min_digits: OnceLock::new(),
        })
    }

    pub(super) fn get(&self) -> Option<&Regex> {
        // Validated at compile time; `None` only if a cached bundle was corrupted.
        self.cell
            .get_or_init(|| build_regex(&self.src, self.unicode).ok())
            .as_ref()
    }

    pub(super) fn is_match(&self, text: &str) -> bool {
        self.may_match(text) && self.get().is_some_and(|r| r.is_match(text.as_bytes()))
    }

    /// False when `text` has fewer ASCII digits than every match needs.
    pub(super) fn may_match(&self, text: &str) -> bool {
        match self.min_digits.get() {
            None | Some(0) => true,
            Some(&n) => text.bytes().filter(u8::is_ascii_digit).take(n).count() == n,
        }
    }

    /// Required literals (lowercased) of every match, or `None` if there is
    /// no usable set. Unicode-mode regexes have none: ASCII case-insensitive
    /// search would not be a superset for Unicode case folding.
    pub(super) fn literals(&self) -> Option<Vec<Vec<u8>>> {
        if self.unicode {
            return None;
        }
        let hir = regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .nest_limit(REGEX_NEST_LIMIT)
            .build()
            .parse(&without_leading_i(&self.src))
            .ok()?;
        let _ = self.min_digits.set(required_digits(&hir));
        for kind in [ExtractKind::Prefix, ExtractKind::Suffix] {
            let mut ex = Extractor::new();
            ex.kind(kind).limit_total(LITERAL_LIMIT);
            let seq = ex.extract(&hir);
            let Some(lits) = seq.literals() else { continue };
            if lits.is_empty() || lits.iter().any(|l| l.as_bytes().len() < MIN_REGEX_LITERAL) {
                continue;
            }
            let mut out: Vec<Vec<u8>> = lits
                .iter()
                .map(|l| l.as_bytes().to_ascii_lowercase())
                .collect();
            out.sort();
            out.dedup();
            return Some(out);
        }
        None
    }
}

/// The ASCII digits every match of `hir` contains: a sequence adds its
/// parts, an alternation takes its smallest branch, a repetition its
/// minimum times one copy, a class counts only if it holds digits alone.
fn required_digits(hir: &regex_syntax::hir::Hir) -> usize {
    use regex_syntax::hir::{Class, HirKind};
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => 0,
        HirKind::Literal(l) => l.0.iter().filter(|b| b.is_ascii_digit()).count(),
        HirKind::Class(Class::Unicode(c)) => {
            let r = c.ranges();
            usize::from(!r.is_empty() && r.iter().all(|r| r.start() >= '0' && r.end() <= '9'))
        }
        HirKind::Class(Class::Bytes(c)) => {
            let r = c.ranges();
            usize::from(!r.is_empty() && r.iter().all(|r| r.start() >= b'0' && r.end() <= b'9'))
        }
        HirKind::Repetition(r) => usize::try_from(r.min)
            .unwrap_or(usize::MAX)
            .saturating_mul(required_digits(&r.sub)),
        HirKind::Capture(c) => required_digits(&c.sub),
        HirKind::Concat(subs) => subs
            .iter()
            .map(required_digits)
            .fold(0, usize::saturating_add),
        HirKind::Alternation(subs) => subs.iter().map(required_digits).min().unwrap_or(0),
    }
}

/// Drop the `i` flag from a leading flag group (`(?i)`, `(?is)`). Sound for
/// literal extraction: in ASCII mode every match of `(?i)R` is an ASCII case
/// variant of a match of `R`, and the prefilter searches ASCII
/// case-insensitively (spike S3).
fn without_leading_i(src: &str) -> String {
    if let Some(rest) = src.strip_prefix("(?")
        && let Some(end) = rest.find(')')
    {
        let flags = rest.get(..end).unwrap_or_default();
        if !flags.is_empty()
            && flags.bytes().all(|b| b.is_ascii_alphabetic())
            && flags.contains('i')
        {
            let kept: String = flags.chars().filter(|c| *c != 'i').collect();
            let tail = rest.get(end + 1..).unwrap_or_default();
            return if kept.is_empty() {
                tail.to_owned()
            } else {
                format!("(?{kept}){tail}")
            };
        }
    }
    src.to_owned()
}

#[derive(Clone, Copy)]
pub(super) enum Validator {
    Luhn,
    Iban,
    AwsAccessKeyId,
    Card,
    Gstin,
    Isikukood,
    Aadhaar,
    Pan,
    Nino,
    Ssn,
}

impl Validator {
    fn parse(name: &str) -> Result<Self, String> {
        Ok(match name {
            "luhn" => Self::Luhn,
            "iban" => Self::Iban,
            "aws_access_key_id" => Self::AwsAccessKeyId,
            "card" => Self::Card,
            "gstin" => Self::Gstin,
            "isikukood" => Self::Isikukood,
            "aadhaar" => Self::Aadhaar,
            "pan" => Self::Pan,
            "nino" => Self::Nino,
            "ssn" => Self::Ssn,
            other => return Err(format!("unknown validator {other:?}")),
        })
    }

    /// The name a test list's entries carry (`card:…`), if it has one.
    fn kind(self) -> Option<&'static str> {
        Some(match self {
            Self::Iban => "iban",
            Self::Card => "card",
            Self::Gstin => "gstin",
            Self::Isikukood => "isikukood",
            Self::Aadhaar => "aadhaar",
            Self::Pan => "pan",
            Self::Nino => "nino",
            Self::Ssn => "ssn",
            Self::Luhn | Self::AwsAccessKeyId => return None,
        })
    }

    fn check(self, s: &str) -> bool {
        match self {
            Self::Luhn => validators::luhn(s),
            Self::Iban => {
                validators::iban(s) && !validators::made_up(s.get(4..).unwrap_or_default())
            }
            Self::AwsAccessKeyId => validators::aws_access_key_id(s),
            Self::Card => validators::card(s),
            Self::Gstin => validators::gstin(s),
            Self::Isikukood => validators::isikukood(s),
            Self::Aadhaar => validators::aadhaar(s),
            Self::Pan => validators::pan(s),
            Self::Nino => validators::nino(s),
            Self::Ssn => validators::ssn(s),
        }
    }
}

struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl Cidr {
    fn parse(s: &str) -> Option<Self> {
        let (ip, bits) = s.split_once('/')?;
        let net: IpAddr = ip.parse().ok()?;
        let bits: u8 = bits.parse().ok()?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        (bits <= max).then_some(Self { net, bits })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.bits)).unwrap_or(0);
                u32::from(n) & mask == u32::from(a) & mask
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.bits))
                    .unwrap_or(0);
                u128::from(n) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

enum Cond {
    Regex(LazyRegex),
    RegexSet(Vec<LazyRegex>),
    LiteralAny {
        ac: AhoCorasick,
        lits: Vec<String>,
        case_sensitive: bool,
    },
    EqualsAny {
        values: Vec<String>,
        case_sensitive: bool,
    },
    Glob(GlobSet),
    Cidr(Vec<Cidr>),
    DomainSuffix(Vec<String>),
    NameIn(Arc<NameList>),
    Near(Arc<NameList>),
    NumGt(i64),
    NumLt(i64),
    Is(bool),
}

impl Cond {
    fn eval(&self, v: Val<'_>) -> bool {
        match (self, v) {
            (Self::Regex(r), Val::Text(t)) => r.is_match(t),
            (Self::RegexSet(rs), Val::Text(t)) => rs.iter().any(|r| r.is_match(t)),
            (
                Self::LiteralAny {
                    ac,
                    lits,
                    case_sensitive,
                },
                Val::Text(t),
            ) => {
                if *case_sensitive {
                    lits.iter().any(|l| t.contains(l.as_str()))
                } else {
                    ac.is_match(t)
                }
            }
            (
                Self::EqualsAny {
                    values,
                    case_sensitive,
                },
                Val::Text(t),
            ) => values.iter().any(|x| {
                if *case_sensitive {
                    x == t
                } else {
                    x.eq_ignore_ascii_case(t)
                }
            }),
            (Self::Glob(g), Val::Text(t)) => g.is_match(t),
            (Self::Cidr(nets), Val::Text(t)) => {
                let Ok(ip) = t
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                else {
                    return false;
                };
                let mapped = match ip {
                    IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4),
                    IpAddr::V4(_) => None,
                };
                nets.iter()
                    .any(|n| n.contains(ip) || mapped.is_some_and(|m| n.contains(m)))
            }
            (Self::DomainSuffix(suffixes), Val::Text(t)) => {
                let host = t.trim().trim_end_matches('.').to_ascii_lowercase();
                suffixes.iter().any(|s| {
                    host == *s
                        || host
                            .strip_suffix(s.as_str())
                            .is_some_and(|p| p.ends_with('.'))
                })
            }
            (Self::NameIn(list), Val::Text(t)) => {
                list.contains(t)
                    || split_form(t).is_some_and(|(bare, _, v)| v.is_some() && list.contains(bare))
            }
            (Self::Near(list), Val::Text(t)) => near(list, t),
            (Self::NumGt(n), v) => num(v).is_some_and(|x| x > *n),
            (Self::NumLt(n), v) => num(v).is_some_and(|x| x < *n),
            (Self::Is(b), Val::Bool(x)) => *b == x,
            _ => false,
        }
    }

    fn literals(&self) -> Option<Vec<Vec<u8>>> {
        match self {
            Self::Regex(r) => r.literals(),
            Self::RegexSet(rs) => {
                let mut all = Vec::new();
                for r in rs {
                    all.extend(r.literals()?);
                }
                Some(all)
            }
            Self::LiteralAny { lits, .. } => Some(
                lits.iter()
                    .map(|l| l.as_bytes().to_ascii_lowercase())
                    .collect(),
            ),
            Self::EqualsAny { values, .. } => Some(
                values
                    .iter()
                    .map(|l| l.as_bytes().to_ascii_lowercase())
                    .collect(),
            ),
            _ => None,
        }
    }
}

/// A `pkg.install` form split as `(ecosystem:name, name, version)`. An npm
/// scope's leading `@` is part of the name.
fn split_form(t: &str) -> Option<(&str, &str, Option<&str>)> {
    let (eco, rest) = t.split_once(':')?;
    let at = rest.get(1..).and_then(|r| r.rfind('@')).map(|i| i + 1);
    Some(match at {
        Some(i) => (
            t.get(..eco.len() + 1 + i)?,
            rest.get(..i)?,
            rest.get(i + 1..),
        ),
        None => (t, rest, None),
    })
}

/// Shortest listed name the edit rules compare: one edit from a 4-letter
/// name is another real package too often (`ms`/`mx`, `glob`/`blob`).
const NEAR_MIN_LEN: usize = 5;
/// What a squatter adds to a listed name.
const NEAR_AFFIXES: [(&str, &str); 4] = [("", "-js"), ("", "js"), ("", "-py"), ("python-", "")];

/// Whether `t`'s name is not in `list` but one edit, one transposition or
/// one affix away from a listed name of the same ecosystem.
fn near(list: &NameList, t: &str) -> bool {
    let Some((bare, name, _)) = split_form(t) else {
        return false;
    };
    if list.contains(bare) {
        return false;
    }
    let eco_len = bare.len() - name.len();
    let Some(prefix) = bare.get(..eco_len) else {
        return false;
    };
    // Entries are sorted, so one ecosystem's are a contiguous run.
    list.starting_with(prefix)
        // A listed version is no popular name to be near.
        .filter_map(|e| match split_form(e) {
            Some((_, listed, None)) => Some(listed),
            _ => None,
        })
        .any(|listed| {
            (listed.len() >= NEAR_MIN_LEN && one_edit(name.as_bytes(), listed.as_bytes()))
                || NEAR_AFFIXES.iter().any(|(pre, post)| {
                    name.strip_prefix(pre)
                        .and_then(|n| n.strip_suffix(post))
                        .is_some_and(|n| n == listed && n.len() + 2 <= name.len())
                })
        })
}

/// Exactly one substitution, insertion, deletion or swap of neighbours.
fn one_edit(a: &[u8], b: &[u8]) -> bool {
    if a == b || a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let pre = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (
        a.get(pre..).unwrap_or_default(),
        b.get(pre..).unwrap_or_default(),
    );
    match a.len().cmp(&b.len()) {
        std::cmp::Ordering::Less => a == b.get(1..).unwrap_or_default(),
        std::cmp::Ordering::Greater => b == a.get(1..).unwrap_or_default(),
        std::cmp::Ordering::Equal => {
            a.get(1..) == b.get(1..)
                || (a.len() >= 2
                    && a.first() == b.get(1)
                    && a.get(1) == b.first()
                    && a.get(2..) == b.get(2..))
        }
    }
}

fn num(v: Val<'_>) -> Option<i64> {
    match v {
        Val::Int(i) => Some(i),
        Val::Text(t) => t.trim().parse().ok(),
        Val::Bool(_) => None,
    }
}

/// Conditions that, with a `regex` in the same block, apply to each match.
pub(super) struct Scoped {
    validator: Option<Validator>,
    entropy_gt: Option<f64>,
    /// Characters that may not come right before the match (`.` for the
    /// digits of a decimal fraction, doc 23 §18).
    not_after: Vec<char>,
    /// A regex that must match within `near_window` bytes of the match.
    near: Option<LazyRegex>,
    near_window: usize,
    /// A test list the match, in the validator's list form, is not on.
    not_in: Option<Arc<NameList>>,
}

impl Scoped {
    /// The scoped conditions of a block: `validator`, `entropy_gt`,
    /// `not_after`, `near`, `near_window` and `not_in_list`.
    pub(super) fn compile(
        c: &Conditions,
        unicode: bool,
        lists: Lists<'_>,
        verified: bool,
    ) -> Result<Self, String> {
        let validator = c.validator.as_deref().map(Validator::parse).transpose()?;
        if let Some(e) = c.entropy_gt
            && !(0.0..=8.0).contains(&e)
        {
            return Err(format!("entropy_gt {e} is outside 0..=8"));
        }
        let near_window = c.near_window.unwrap_or(NEAR_WINDOW);
        if c.near_window.is_some() && c.near.is_none() {
            return Err("near_window needs near".into());
        }
        if near_window == 0 || near_window > MAX_NEAR_WINDOW {
            return Err(format!("near_window must be 1 to {MAX_NEAR_WINDOW} bytes"));
        }
        let not_in = match &c.not_in_list {
            None => None,
            Some(id) => {
                if validator.and_then(Validator::kind).is_none() {
                    return Err("not_in_list needs a validator with a list form (card, iban, gstin, isikukood, aadhaar, pan, nino, ssn)".into());
                }
                Some(Arc::clone(lists.names.get(id).ok_or_else(|| {
                    format!("not_in_list: no name list {id:?} in the bundle")
                })?))
            }
        };
        Ok(Self {
            validator,
            entropy_gt: c.entropy_gt,
            not_after: c.not_after.as_deref().unwrap_or_default().chars().collect(),
            near: c
                .near
                .as_deref()
                .map(|r| LazyRegex::new(r, unicode, verified))
                .transpose()?,
            near_window,
            not_in,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.validator.is_none()
            && self.entropy_gt.is_none()
            && self.not_after.is_empty()
            && self.near.is_none()
            && self.not_in.is_none()
    }

    /// Whether the match `t[start..end]` passes every scoped condition.
    pub(super) fn check(&self, t: &str, start: usize, end: usize) -> bool {
        let Some(s) = t.get(start..end) else {
            return false;
        };
        if self
            .not_after
            .iter()
            .any(|c| t.get(..start).is_some_and(|b| b.ends_with(*c)))
        {
            return false;
        }
        if !self.validator.is_none_or(|v| v.check(s))
            || !self
                .entropy_gt
                .is_none_or(|e| shannon_entropy(s.as_bytes()) > e)
        {
            return false;
        }
        if let (Some(list), Some(form)) = (
            &self.not_in,
            self.validator
                .and_then(Validator::kind)
                .and_then(|k| validators::list_form(k, s)),
        ) && list.contains(&form)
        {
            return false;
        }
        self.near.as_ref().is_none_or(|re| {
            let from = redact::floor(t, start.saturating_sub(self.near_window));
            let to = redact::ceil(t, end.saturating_add(self.near_window).min(t.len()));
            t.get(from..to).is_some_and(|w| re.is_match(w))
        })
    }
}

/// All conditions of one table (a block or its `unless`).
pub(super) struct AllOf {
    conds: Vec<Cond>,
    scoped: Scoped,
    /// [`Self::literals`], found once: compile reads it for its warning and
    /// the prefilter again on the first call (spike S22).
    literals: OnceLock<Option<Vec<Vec<u8>>>>,
}

impl AllOf {
    pub(super) fn compile(
        c: Conditions,
        unicode: bool,
        lists: Lists<'_>,
        verified: bool,
    ) -> Result<Self, String> {
        let scoped = Scoped::compile(&c, unicode, lists, verified)?;
        let case_sensitive = c.case_sensitive.unwrap_or(false);
        let mut conds = Vec::new();
        if let Some(r) = c.regex {
            conds.push(Cond::Regex(LazyRegex::new(&r, unicode, verified)?));
        }
        if let Some(rs) = c.regex_set {
            conds.push(Cond::RegexSet(
                rs.iter()
                    .map(|r| LazyRegex::new(r, unicode, verified))
                    .collect::<Result<_, _>>()?,
            ));
        }
        if let Some(lits) = c.literal_any {
            if lits.iter().any(String::is_empty) {
                return Err("literal_any has an empty literal".into());
            }
            let ac = AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(&lits)
                .map_err(|e| format!("literal_any: {e}"))?;
            conds.push(Cond::LiteralAny {
                ac,
                lits,
                case_sensitive,
            });
        }
        if let Some(values) = c.equals_any {
            conds.push(Cond::EqualsAny {
                values,
                case_sensitive,
            });
        }
        if let Some(globs) = c.glob {
            let mut b = GlobSetBuilder::new();
            for g in &globs {
                b.add(
                    GlobBuilder::new(g)
                        .literal_separator(true)
                        .build()
                        .map_err(|e| format!("glob {g:?}: {e}"))?,
                );
            }
            conds.push(Cond::Glob(b.build().map_err(|e| format!("glob: {e}"))?));
        }
        if let Some(cidrs) = c.host_in_cidr {
            let nets = cidrs
                .iter()
                .map(|s| Cidr::parse(s).ok_or_else(|| format!("bad CIDR {s:?}")))
                .collect::<Result<_, _>>()?;
            conds.push(Cond::Cidr(nets));
        }
        if let Some(s) = c.domain_suffix_in {
            conds.push(Cond::DomainSuffix(
                s.iter()
                    .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
                    .collect(),
            ));
        }
        if let Some(id) = c.host_in_list {
            let list = lists
                .hosts
                .get(&id)
                .ok_or_else(|| format!("host_in_list: no host list {id:?} in the bundle"))?;
            conds.push(if list.suffix {
                Cond::DomainSuffix(list.hosts.clone())
            } else {
                Cond::EqualsAny {
                    values: list.hosts.clone(),
                    case_sensitive: false,
                }
            });
        }
        if let Some(id) = c.value_in_list {
            let values = lists
                .values
                .get(&id)
                .ok_or_else(|| format!("value_in_list: no value list {id:?} in the bundle"))?;
            conds.push(Cond::EqualsAny {
                values: values.clone(),
                case_sensitive: true,
            });
        }
        for (id, near) in [(c.name_in_list, false), (c.near_list, true)] {
            let Some(id) = id else { continue };
            let list = lists.names.get(&id).ok_or_else(|| {
                let key = if near { "near_list" } else { "name_in_list" };
                format!("{key}: no name list {id:?} in the bundle")
            })?;
            conds.push(if near {
                Cond::Near(Arc::clone(list))
            } else {
                Cond::NameIn(Arc::clone(list))
            });
        }
        if let Some(n) = c.num_gt {
            conds.push(Cond::NumGt(n));
        }
        if let Some(n) = c.num_lt {
            conds.push(Cond::NumLt(n));
        }
        if let Some(b) = c.is {
            conds.push(Cond::Is(b));
        }
        Ok(Self {
            conds,
            scoped,
            literals: OnceLock::new(),
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.conds.is_empty() && self.scoped.is_empty()
    }

    /// Whether running this block without a prefilter costs regex work.
    pub(super) fn has_regex(&self) -> bool {
        self.conds
            .iter()
            .any(|c| matches!(c, Cond::Regex(_) | Cond::RegexSet(_)))
    }

    pub(super) fn eval(&self, v: Val<'_>) -> bool {
        if !self.conds.iter().all(|c| c.eval(v)) {
            return false;
        }
        if self.scoped.is_empty() {
            return true;
        }
        let Val::Text(t) = v else { return false };
        let regex = self.conds.iter().find_map(|c| match c {
            Cond::Regex(r) => r.get(),
            _ => None,
        });
        match regex {
            // Validators and entropy apply to each regex match.
            Some(re) => re
                .find_iter(t.as_bytes())
                .take(MAX_SCOPED_MATCHES)
                .any(|m| self.scoped.check(t, m.start(), m.end())),
            None => self.scoped.check(t, 0, t.len()),
        }
    }

    /// The byte ranges of this block's regex matches in `t`, empty matches
    /// left out: what a response detector withholds (doc 23 §16).
    /// A match of the block's first `regex` must pass the scoped checks,
    /// as in `eval`.
    pub(super) fn spans(&self, t: &str, out: &mut Vec<(usize, usize)>) {
        let mut first_regex = true;
        for c in &self.conds {
            let (regexes, scoped) = match c {
                Cond::Regex(r) => {
                    let scoped = first_regex && !self.scoped.is_empty();
                    first_regex = false;
                    (std::slice::from_ref(r), scoped)
                }
                Cond::RegexSet(rs) => (rs.as_slice(), false),
                _ => continue,
            };
            for re in regexes.iter().filter_map(LazyRegex::get) {
                out.extend(
                    re.find_iter(t.as_bytes())
                        .filter(|m| m.end() > m.start())
                        .filter(|m| !scoped || self.scoped.check(t, m.start(), m.end()))
                        .map(|m| (m.start(), m.end())),
                );
            }
        }
    }

    /// The best required-literal set among the positive conditions: the one
    /// whose shortest literal is longest. `None` means always run.
    pub(super) fn literals(&self) -> Option<Vec<Vec<u8>>> {
        self.literals
            .get_or_init(|| {
                self.conds
                    .iter()
                    .filter_map(Cond::literals)
                    .filter(|l| !l.is_empty())
                    .max_by_key(|l| l.iter().map(Vec::len).min().unwrap_or(0))
            })
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARD: &str = r"\b(\d{13,16}|\d{4} \d{4} \d{4} \d{4}|\d{4}-\d{4}-\d{4}-\d{4}|3[47]\d{2} \d{6} \d{5}|3[47]\d{2}-\d{6}-\d{5})\b";
    const IBAN: &str = r"\b[A-Z]{2}\d{2}([A-Z0-9]{11,30}|( [A-Z0-9]{4}){2,7}( [A-Z0-9]{1,4})?)\b";

    fn digits_of(src: &str) -> Option<usize> {
        let re = LazyRegex::new(src, false, true).ok()?;
        let _ = re.literals();
        re.min_digits.get().copied()
    }

    #[test]
    fn required_digits_follow_the_pattern() {
        assert_eq!(digits_of(CARD), Some(13));
        assert_eq!(digits_of(IBAN), Some(2));
        assert_eq!(digits_of(r"\b\d{3}-\d{2}-\d{4}\b"), Some(9));
        assert_eq!(digits_of(r"(?i)ssn\s*\d+"), Some(1));
        assert_eq!(
            digits_of(r"x[0-9a-f]{8}"),
            Some(0),
            "a class with letters counts nothing"
        );
        assert_eq!(digits_of(r"v1\.2|v\d"), Some(1), "the smaller branch");
        assert_eq!(digits_of(r"curl"), Some(0));
    }

    /// The gate never hides a match: random texts over digits, letters and
    /// separators, checked against the regex alone.
    #[test]
    fn the_gate_never_hides_a_match() {
        let alphabet = b"0123456789 -.ADEGRTZ4242";
        let mut seed: u64 = 0x2026_1231;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % 1024).unwrap_or(0)
        };
        for src in [CARD, IBAN, r"\b\d{3}-\d{2}-\d{4}\b", r"\b[1-6]\d{10}\b"] {
            let gated = LazyRegex::new(src, false, true);
            let plain = build_regex(src, false);
            assert!(gated.is_ok() && plain.is_ok(), "{src}");
            let (Ok(gated), Ok(plain)) = (gated, plain) else {
                return;
            };
            let _ = gated.literals();
            for _ in 0..4000 {
                let len = next() % 40;
                let t: String = (0..len)
                    .map(|_| {
                        char::from(
                            alphabet
                                .get(next() % alphabet.len())
                                .copied()
                                .unwrap_or(b'0'),
                        )
                    })
                    .collect();
                assert_eq!(
                    gated.is_match(&t),
                    plain.is_match(t.as_bytes()),
                    "{src} on {t:?}"
                );
            }
        }
    }
}
