//! A script's own paths (doc 22 §10.2, S18): a recursive delete of a
//! temporary folder the script made itself counts as inside the workspace.
//!
//! Only `mktemp` results count. A folder made with `mkdir -p`, `git clone`
//! or `cp` may have existed before the script ran (`mkdir -p` succeeds on
//! an existing folder), so it is never the script's own.
//!
//! The script is walked twice. Pass 1 collects what every assignment to each
//! variable is, anywhere in the script (functions, loops, branches,
//! subshells, prefix assignments). A variable can be own only if each of them
//! is a `mktemp` result, empty, or a plain sub-path of another own variable,
//! and nothing else can set it (`read`, `for`, `getopts`, `printf -v`,
//! `${X:=…}`, `eval`, `source`, namerefs). Pass 2 follows the script in
//! order: a variable is own at a point only once it has certainly been
//! assigned there. Entering or leaving a block (`if`, a loop, `case`, a
//! function body, a subshell) keeps only what holds whenever that code runs.
//!
//! Inside `$( )`, process substitutions and nested shells nothing is own.

use std::collections::{BTreeMap, BTreeSet};

/// What a variable certainly holds at a point of pass 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum St {
    /// A path `mktemp` made, under `set -e`: never empty.
    Temp,
    /// Empty, or a path `mktemp` made.
    MaybeEmpty,
}

/// Every assignment to one variable in the whole script (pass 1).
#[derive(Debug, Default, Clone)]
struct Kinds {
    /// A `mktemp` result that cannot be empty.
    temp: bool,
    /// Empty, or a `mktemp` result that may be empty.
    maybe_empty: bool,
    /// Anything else, or set in a way not tracked.
    other: bool,
    /// `$BASE` or `$BASE/sub`: (base, no suffix).
    derived: BTreeSet<(String, bool)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Block {
    /// `if`, `while`, `until`, `for`, `select`, `{` (also function bodies).
    Group,
    Case,
    Subshell,
}

/// What an assigned value is.
enum Value {
    Empty,
    /// `$(mktemp …)`.
    Mktemp,
    /// `$BASE` (true) or `$BASE/plain/sub` (false).
    Derived(String, bool),
    Other,
}

const MAX_RERUNS: usize = 4;
const MAX_DEPTH: usize = 8;

#[derive(Debug, Default)]
pub(crate) struct Own {
    /// Pass 1 is collecting.
    collecting: bool,
    kinds: BTreeMap<String, Kinds>,
    /// The script can change variables in ways not tracked.
    taint_all: bool,
    /// `set +e` somewhere: a `mktemp` failure may not stop the script.
    errexit_unreliable: bool,
    /// `set -e` is on at this point (top level only).
    errexit: bool,
    state: BTreeMap<String, St>,
    stack: Vec<(Block, BTreeMap<String, St>)>,
    /// Nested code (substitutions, inline shells) being walked.
    off: u32,
    /// Pass 2: `X=$B/sub` ran while `$B` was not certainly own.
    failed_derived: BTreeSet<String>,
}

impl Own {
    pub(crate) fn collecting() -> Self {
        Self {
            collecting: true,
            ..Self::default()
        }
    }

    /// The pass-2 walker from pass 1's result, or `None` when nothing in
    /// the script can be own.
    pub(crate) fn checking(pass1: &Self) -> Self {
        let mut kinds = pass1.kinds.clone();
        if pass1.errexit_unreliable {
            for k in kinds.values_mut() {
                if k.temp {
                    k.temp = false;
                    k.maybe_empty = true;
                }
            }
        }
        Self {
            kinds,
            taint_all: pass1.taint_all,
            errexit_unreliable: pass1.errexit_unreliable,
            ..Self::default()
        }
    }

    /// After pass 2: the walker for a rerun, when an assignment derived from
    /// a variable that was not certainly own at the time. `None`: no rerun.
    pub(crate) fn rerun(&self, reruns: usize) -> Option<Self> {
        // After the last allowed rerun nothing is own, and a pass with
        // nothing own needs no other.
        if self.failed_derived.is_empty() || self.taint_all {
            return None;
        }
        let mut next = Self {
            kinds: self.kinds.clone(),
            taint_all: self.taint_all || reruns >= MAX_RERUNS,
            errexit_unreliable: self.errexit_unreliable,
            ..Self::default()
        };
        for n in &self.failed_derived {
            next.kinds.entry(n.clone()).or_default().other = true;
        }
        Some(next)
    }

    fn capable(&self, name: &str, depth: usize) -> bool {
        if self.taint_all || depth > MAX_DEPTH {
            return false;
        }
        let Some(k) = self.kinds.get(name) else {
            return false;
        };
        !k.other
            && k.derived.iter().all(|(b, bare)| {
                if *bare {
                    self.capable(b, depth + 1)
                } else {
                    self.temp_only(b, depth + 1)
                }
            })
    }

    fn temp_only(&self, name: &str, depth: usize) -> bool {
        self.capable(name, depth)
            && self.kinds.get(name).is_some_and(|k| {
                !k.maybe_empty && k.derived.iter().all(|(b, _)| self.temp_only(b, depth + 1))
            })
    }

    /// What holds for an established variable wherever it is read later.
    fn normalized(&self, state: &BTreeMap<String, St>) -> BTreeMap<String, St> {
        state
            .keys()
            .filter(|n| self.capable(n, 0))
            .map(|n| {
                let st = if self.temp_only(n, 0) {
                    St::Temp
                } else {
                    St::MaybeEmpty
                };
                (n.clone(), st)
            })
            .collect()
    }

    pub(crate) fn enter_nested(&mut self) {
        self.off += 1;
    }

    pub(crate) fn leave_nested(&mut self) {
        self.off = self.off.saturating_sub(1);
    }

    /// Whether a delete or write target is under one of the script's own
    /// temporary folders at this point: `"$T"`, or `"$T/plain/sub"` when
    /// `$T` cannot be empty. Never a glob or `..` (with `$T` empty, `"$T"/*`
    /// is `/*`).
    pub(crate) fn is_own(&self, word: &str) -> bool {
        if self.collecting || self.off > 0 {
            return false;
        }
        let Some((name, rest)) = leading_var(word) else {
            return false;
        };
        match self.state.get(name) {
            Some(_) if rest.is_empty() => true,
            Some(St::Temp) => plain_sub(rest),
            _ => false,
        }
    }

    fn open(&mut self, block: Block) {
        let entry = self.normalized(&self.state);
        self.stack.push((block, entry.clone()));
        self.state = entry;
    }

    fn close(&mut self) {
        if let Some((_, entry)) = self.stack.pop() {
            self.state = entry;
        } else {
            self.state = self.normalized(&self.state);
        }
    }

    /// `else`, `elif` or the next `case` item: back to the block's entry.
    fn reset(&mut self) {
        if let Some((_, entry)) = self.stack.last() {
            self.state = entry.clone();
        }
    }

    /// `(` and `)` (also `f()` and `case` patterns).
    pub(crate) fn paren(&mut self, open: bool) {
        if self.off > 0 {
            return;
        }
        if open {
            self.open(Block::Subshell);
        } else {
            match self.stack.last().map(|(b, _)| *b) {
                Some(Block::Subshell) => self.close(),
                Some(Block::Case) => self.reset(),
                _ => {}
            }
        }
    }

    /// One top-level pipeline: its blocks, assignments and the commands
    /// that set variables. `effective`: a single command that runs in this
    /// shell (not part of a pipe, not in the background). `conditional`: it
    /// may not run (after `&&` or `||`).
    pub(crate) fn pipeline(&mut self, stages: &[&[String]], effective: bool, conditional: bool) {
        if self.off > 0 {
            return;
        }
        for words in stages {
            self.stage(words, effective && stages.len() == 1, conditional);
        }
    }

    fn stage(&mut self, words: &[String], effective: bool, conditional: bool) {
        for w in words {
            self.default_assignments(w);
        }
        let mut i = 0;
        while let Some(w) = words.get(i) {
            match w.as_str() {
                "if" | "while" | "until" | "{" => self.open(Block::Group),
                "for" | "select" => {
                    self.open(Block::Group);
                    if let Some(n) = words.get(i + 1) {
                        self.other(n);
                    }
                    return;
                }
                "case" => {
                    self.open(Block::Case);
                    return;
                }
                "fi" | "done" | "esac" | "}" => self.close(),
                "else" | "elif" => self.reset(),
                "then" | "do" | "!" | "in" => {}
                "function" => i += 1,
                _ => break,
            }
            i += 1;
        }
        let rest = words.get(i..).unwrap_or_default();
        let Some(first) = rest.first() else { return };
        let decl = matches!(
            first.as_str(),
            "export" | "declare" | "typeset" | "readonly" | "local"
        );
        if decl {
            let opts = rest.iter().skip(1).take_while(|w| w.starts_with('-'));
            if opts.clone().any(|o| o != "--" && o.contains('n')) {
                self.taint_all = true;
            }
            for item in rest.iter().skip(1).filter(|w| !w.starts_with('-')) {
                match item.split_once('=') {
                    Some((name, value)) => {
                        self.assign_word(name, value, true, effective, conditional);
                    }
                    // `local x` makes a new, empty variable.
                    None if first == "local" => {
                        self.assign(item, Value::Empty, true, effective, conditional);
                    }
                    None => {}
                }
            }
            return;
        }
        let n = rest.iter().take_while(|w| assignment(w).is_some()).count();
        let only_assignments = n == rest.len();
        for w in rest.iter().take(n) {
            if let Some((name, value)) = assignment(w) {
                // A prefix assignment sets the variable for that command
                // only (and for a function it calls): pass 1 counts it.
                self.assign_word(
                    name,
                    value,
                    false,
                    effective && only_assignments,
                    conditional,
                );
            }
        }
        let Some(cmd) = rest.get(n) else { return };
        let args = rest.get(n + 1..).unwrap_or_default();
        self.command(cmd, args, effective, conditional);
    }

    fn command(&mut self, cmd: &str, args: &[String], effective: bool, conditional: bool) {
        let operands = |takes: &[&str]| -> Vec<String> {
            let mut out = Vec::new();
            let mut skip = false;
            for a in args {
                if skip {
                    skip = false;
                } else if takes.contains(&a.as_str()) {
                    skip = true;
                } else if !a.starts_with('-') {
                    out.push(a.clone());
                }
            }
            out
        };
        match cmd {
            "eval" | "source" | "." => self.taint_all = true,
            "read" => {
                for n in operands(&["-p", "-d", "-n", "-N", "-t", "-u", "-i"]) {
                    self.other(&n);
                }
                if let Some(p) = args.iter().position(|a| a == "-a")
                    && let Some(n) = args.get(p + 1)
                {
                    self.other(n);
                }
                self.other("REPLY");
            }
            "getopts" => {
                if let Some(n) = operands(&[]).get(1) {
                    self.other(n);
                }
            }
            "mapfile" | "readarray" => {
                for n in operands(&["-d", "-n", "-O", "-s", "-u", "-C", "-c"]) {
                    self.other(&n);
                }
                self.other("MAPFILE");
            }
            "printf" => {
                if let Some(p) = args.iter().position(|a| a == "-v")
                    && let Some(n) = args.get(p + 1)
                {
                    self.other(n);
                }
            }
            "unset" => {
                if !args.iter().any(|a| a == "-f") {
                    for n in operands(&[]) {
                        self.assign(&n, Value::Empty, false, effective, conditional);
                    }
                }
            }
            "set" => {
                let on = args
                    .iter()
                    .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('e'))
                    || pair(args, "-o", "errexit");
                let off = args.iter().any(|a| a.starts_with('+') && a.contains('e'))
                    || pair(args, "+o", "errexit");
                if off {
                    self.errexit_unreliable = true;
                    self.errexit = false;
                } else if on && effective && !conditional && self.stack.is_empty() {
                    self.errexit = true;
                }
            }
            _ => {}
        }
    }

    /// `${X:=…}` and `${X=…}` assign.
    fn default_assignments(&mut self, word: &str) {
        let mut rest = word;
        while let Some(at) = rest.find("${") {
            let after = rest.get(at + 2..).unwrap_or_default();
            let end = after
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(after.len());
            let name = after.get(..end).unwrap_or_default();
            let tail = after.get(end..).unwrap_or_default();
            if !name.is_empty() && (tail.starts_with(":=") || tail.starts_with('=')) {
                let name = name.to_owned();
                self.other(&name);
            }
            rest = after;
        }
    }

    fn other(&mut self, name: &str) {
        self.kinds.entry(name.to_owned()).or_default().other = true;
        if !self.collecting {
            self.state.remove(name);
        }
    }

    fn assign_word(
        &mut self,
        name: &str,
        value: &str,
        masked: bool,
        effective: bool,
        conditional: bool,
    ) {
        // `X+=…` and `X[i]=…` change the value in ways not tracked.
        let base = name.trim_end_matches('+');
        let base = base.split('[').next().unwrap_or(base);
        if base != name || !is_name(base) {
            if is_name(base) {
                self.other(base);
            }
            return;
        }
        let v = classify(value);
        let v = match v {
            Value::Mktemp if masked || !self.errexit || self.errexit_unreliable => {
                // `local x=$(mktemp)` hides a failure even under `set -e`.
                self.assign(name, Value::Mktemp, true, effective, conditional);
                return;
            }
            v => v,
        };
        self.assign(name, v, false, effective, conditional);
    }

    /// `may_be_empty`: a `mktemp` result whose failure may go unnoticed.
    fn assign(
        &mut self,
        name: &str,
        value: Value,
        may_be_empty: bool,
        effective: bool,
        conditional: bool,
    ) {
        if self.collecting {
            let k = self.kinds.entry(name.to_owned()).or_default();
            match &value {
                Value::Empty => k.maybe_empty = true,
                Value::Mktemp if may_be_empty => k.maybe_empty = true,
                Value::Mktemp => k.temp = true,
                Value::Derived(b, bare) => {
                    k.derived.insert((b.clone(), *bare));
                }
                Value::Other => k.other = true,
            }
            return;
        }
        if !effective {
            return;
        }
        if !self.capable(name, 0) {
            self.state.remove(name);
            return;
        }
        let new = match value {
            Value::Empty => St::MaybeEmpty,
            Value::Mktemp if may_be_empty => St::MaybeEmpty,
            Value::Mktemp => St::Temp,
            Value::Derived(b, bare) => match (self.state.get(&b), bare) {
                (Some(St::Temp), _) => St::Temp,
                (Some(St::MaybeEmpty), true) => St::MaybeEmpty,
                _ => {
                    self.failed_derived.insert(name.to_owned());
                    self.state.remove(name);
                    return;
                }
            },
            Value::Other => {
                self.state.remove(name);
                return;
            }
        };
        if conditional {
            // It may not have run: only what held already stays.
            if self.state.contains_key(name) {
                let n = self.normalized(&BTreeMap::from([(name.to_owned(), new)]));
                self.state.extend(n);
            }
        } else {
            self.state.insert(name.to_owned(), new);
        }
    }
}

/// `a b` appears in `args`.
fn pair(args: &[String], a: &str, b: &str) -> bool {
    args.windows(2)
        .any(|w| w.first().is_some_and(|x| x == a) && w.get(1).is_some_and(|x| x == b))
}

fn is_name(n: &str) -> bool {
    n.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `NAME=value`, also `NAME+=` and `NAME[i]=` (as their full name part).
fn assignment(w: &str) -> Option<(&str, &str)> {
    let (name, value) = w.split_once('=')?;
    let base = name.trim_end_matches('+');
    let base = base.split('[').next().unwrap_or(base);
    is_name(base).then_some((name, value))
}

/// `$NAME…` or `${NAME}…`: the name and what follows it.
pub(super) fn leading_var(w: &str) -> Option<(&str, &str)> {
    if let Some(r) = w.strip_prefix("${") {
        let (n, rest) = r.split_once('}')?;
        return is_name(n).then_some((n, rest));
    }
    let r = w.strip_prefix('$')?;
    let end = r
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(r.len());
    let n = r.get(..end)?;
    is_name(n).then(|| (n, r.get(end..).unwrap_or_default()))
}

/// `/a/b`: no glob, no `..`, no expansion.
fn plain_sub(rest: &str) -> bool {
    rest.starts_with('/')
        && !rest.contains(['*', '?', '[', '$', '`', '{', '\\'])
        && !rest.split('/').any(|p| p == ".." || p == ".")
}

fn classify(value: &str) -> Value {
    let v = value.trim();
    if v.is_empty() || v == "''" || v == "\"\"" {
        return Value::Empty;
    }
    let inner = v
        .strip_prefix("$(")
        .and_then(|r| r.strip_suffix(')'))
        .or_else(|| v.strip_prefix('`').and_then(|r| r.strip_suffix('`')));
    if let Some(inner) = inner {
        let words: Vec<&str> = inner.split_whitespace().collect();
        let safe = !inner.contains(['(', ')', '`', ';', '|', '&', '<', '>', '\n']);
        let dry_run = words.iter().any(|w| {
            *w == "--dry-run" || (w.starts_with('-') && !w.starts_with("--") && w.contains('u'))
        });
        return if safe && words.first() == Some(&"mktemp") && !dry_run {
            Value::Mktemp
        } else {
            Value::Other
        };
    }
    if let Some((base, rest)) = leading_var(v) {
        if rest.is_empty() {
            return Value::Derived(base.to_owned(), true);
        }
        if plain_sub(rest) {
            return Value::Derived(base.to_owned(), false);
        }
    }
    Value::Other
}
