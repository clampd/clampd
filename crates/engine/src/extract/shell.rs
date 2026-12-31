//! Shell command facts (doc 01 §5a.3): a bounded POSIX-style lexer, not a
//! full bash. Quote removal is semantic (`r''m` is `rm`); `$IFS` and brace
//! groups are expanded; `$(…)`, backticks, `<(…)`, `sh -c` and `eval`
//! are parsed recursively up to `max_depth`; wrappers such as `sudo` and
//! `env` are unwrapped to the real command.

use std::collections::BTreeMap;

use super::path::Base;
use super::{Fact, FactValue, Out, Parser, SqlDialect, path, sql, urls};
use crate::contracts::decision::SkipReason;

const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "ash", "fish"];
/// sqlite3 dot-commands that only show the schema or settings.
const SQLITE_READ_ONLY_DOT: [&str; 14] = [
    "tables",
    "schema",
    "fullschema",
    "indexes",
    "indices",
    "databases",
    "dbinfo",
    "show",
    "help",
    "headers",
    "mode",
    "width",
    "stats",
    "timer",
];

const INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "fish",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "node",
    "php",
    "pwsh",
    "powershell",
    "osascript",
    "source",
    ".",
];
/// Programs whose operands are URLs even without a scheme.
const URL_PROGRAMS: &[&str] = &["curl", "wget", "http", "https", "aria2c", "fetch"];
/// Programs whose operands are host names (DNS and reachability tools), so
/// `nslookup <data>.attacker.example` yields a `url.host` fact.
const HOST_PROGRAMS: &[&str] = &[
    "dig",
    "nslookup",
    "host",
    "drill",
    "ping",
    "ping6",
    "traceroute",
    "tracepath",
    "whois",
    "mtr",
];
/// Options of URL programs that take a separate argument.
const URL_PROGRAM_ARG_OPTIONS: &[&str] = &[
    "-o",
    "-O",
    "-H",
    "-d",
    "-X",
    "-u",
    "-A",
    "-e",
    "-T",
    "-F",
    "-x",
    "-b",
    "-c",
    "-K",
    "-w",
    "-m",
    "-r",
    "-E",
    "-P",
    "-U",
    "--output",
    "--output-document",
    "--header",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "--request",
    "--user",
    "--user-agent",
    "--referer",
    "--upload-file",
    "--form",
    "--proxy",
    "--cookie",
    "--cookie-jar",
    "--config",
    "--write-out",
    "--max-time",
    "--range",
    "--cert",
    "--post-data",
];
/// Shell keywords that can precede a command in the same simple command.
const RESERVED: &[&str] = &[
    "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "esac", "in",
];
/// Bound on brace expansion results per word.
const MAX_BRACE_ITEMS: usize = 64;
/// Bound on wrapper unwrapping per command.
const MAX_WRAPPERS: usize = 8;

/// Record the facts of one command line.
///
/// `shell.cmd` is the command line without the bodies of here-documents
/// that are data (OI-39): a body fed to a program that is not an
/// interpreter, not piped into one, and not written to a file the same
/// command line then runs. `cat > notes.md <<EOF … EOF` writes text like the
/// Write tool does, and its text is not a command. Every body is still a
/// `shell.heredoc` fact, string leaves still reach text detectors (secrets),
/// and a body fed to a shell is parsed as a script.
/// A scanner for `cmd`, with the variables the context and the caller
/// give it.
fn scanner<'o, 'a>(cmd: &str, source: &'o str, out: &'o mut Out<'a>) -> Shell<'o, 'a> {
    let mut sh = Shell {
        out,
        source,
        words: 0,
        pipes_to_interpreter: false,
        failed: false,
        data_heredocs: Vec::new(),
        executed: Vec::new(),
        vars: BTreeMap::new(),
        chain_vars: Vec::new(),
        chain_len: 0,
        chain_or: false,
        keep: Vec::new(),
        fallback: Vec::new(),
        parens: Vec::new(),
        pending: Vec::new(),
        or_pending: Vec::new(),
        in_list: false,
        errexit: cmd
            .lines()
            .next()
            .is_some_and(|l| l.starts_with("#!") && l.split_whitespace().skip(1).any(errexit_flag)),
        venvs: Vec::new(),
    };
    if let Some(h) = sh.out.ctx.home {
        sh.vars.insert("HOME".into(), h.to_owned());
    }
    if let Some(c) = sh.out.ctx.cwd {
        sh.vars.insert("PWD".into(), c.to_owned());
    }
    // A script's inherited variables (OI-156); those the script cannot
    // change survive the points where assignments are forgotten.
    for (name, value) in sh.out.inherited {
        sh.vars.insert(name.clone(), value.clone());
        if stable(name, cmd) {
            sh.keep.push(name.clone());
        }
    }
    // A script run after a `cd` runs in that folder (OI-158): `PWD` is the
    // folder, `?` an unknown one.
    if let Some((_, pwd)) = sh.out.inherited.iter().find(|(n, _)| n == "PWD") {
        let base = if pwd.starts_with('/') {
            Base::At(pwd.clone())
        } else {
            Base::Unknown
        };
        sh.set_here(vec![base]);
    }
    sh
}

/// A non-shell script file (Python, Node, Ruby, …): its text as
/// `shell.code`, and the deletes it makes, as for inline code (doc 27 A3).
pub(super) fn record_code(code: &str, source: &str, out: &mut Out<'_>) {
    let mut sh = scanner(code, source, out);
    sh.out.push_str(Fact::ShellCode, code, source);
    sh.code_deletes(code);
}

pub(super) fn record(cmd: &str, source: &str, out: &mut Out<'_>) {
    let mut sh = scanner(cmd, source, out);
    sh.script(cmd, 0);
    let data: Vec<String> = std::mem::take(&mut sh.data_heredocs)
        .into_iter()
        .filter(|(_, targets)| {
            !targets.iter().any(|t| {
                sh.executed
                    .iter()
                    .any(|e| e == t || basename(e) == basename(t))
            })
        })
        .map(|(body, _)| body)
        .collect();
    let pipes = sh.pipes_to_interpreter;
    out.push_str(Fact::ShellCmd, &without_bodies(cmd, &data), source);
    out.push(
        Fact::ShellPipesToInterpreter,
        FactValue::Bool(pipes),
        source,
    );
}

/// `cmd` with each body removed where it appears as a here-document body:
/// at a line start, after a line that opens a here-document. A body not
/// found that way (for example inside a quoted `bash -c` script) is kept,
/// so the text stays visible to detectors.
fn without_bodies(cmd: &str, bodies: &[String]) -> String {
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    for body in bodies.iter().filter(|b| !b.is_empty()) {
        let mut from = 0;
        while let Some(rel) = cmd.get(from..).and_then(|t| t.find(body.as_str())) {
            let at = from + rel;
            let before = cmd.get(..at).unwrap_or_default();
            let opener = before
                .strip_suffix('\n')
                .map(|b| b.rsplit('\n').next().unwrap_or(b));
            let free = !cuts.iter().any(|&(a, b)| at < b && a < at + body.len());
            if opener.is_some_and(|l| l.contains("<<")) && free {
                cuts.push((at, at + body.len()));
                break;
            }
            from = at + body.chars().next().map_or(1, char::len_utf8);
        }
    }
    if cuts.is_empty() {
        return cmd.to_owned();
    }
    cuts.sort_unstable();
    let mut out = String::with_capacity(cmd.len());
    let mut last = 0;
    for (a, b) in cuts {
        out.push_str(cmd.get(last..a).unwrap_or_default());
        last = b;
    }
    out.push_str(cmd.get(last..).unwrap_or_default());
    out
}

// ---------------------------------------------------------------- lexer

#[derive(Debug)]
enum Tok {
    Word {
        text: String,
        quoted: bool,
    },
    Pipe,
    Sep(Sep),
    /// A redirect; `path` is false for fd duplication and here-strings.
    Redirect {
        path: bool,
    },
    ProcSub(String),
    /// A here-document: the index of its body in `Lexed::heredocs`.
    Heredoc(usize),
}

/// What separates two pipelines. Variable tracking needs to know whether
/// the next command runs only if the previous one did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sep {
    /// `;` or a newline: the next command runs either way.
    Seq,
    /// `&&`.
    And,
    /// `||`.
    Or,
    /// `&`: the previous command ran in the background (a subshell).
    Background,
    /// `(`: a subshell starts (also `f()`).
    Open,
    /// `)`: a subshell ends (also `f()` and `case` patterns).
    Close,
}

/// Markers the lexer puts around a simple variable reference (`$NAME`,
/// `${NAME}`), so the shell can substitute known values. Private-use
/// characters; a reference written inside single quotes is not marked.
const VAR_OPEN: char = '\u{E000}';
const VAR_OPEN_BRACED: char = '\u{E002}';
const VAR_CLOSE: char = '\u{E001}';

#[derive(Default)]
struct Lexed {
    toks: Vec<Tok>,
    subs: Vec<String>,
    heredocs: Vec<String>,
    error: Option<&'static str>,
}

struct Lexer {
    c: Vec<char>,
    i: usize,
    out: Lexed,
    word: String,
    in_word: bool,
    quoted: bool,
    pending_heredocs: Vec<(String, bool)>,
    /// Mark variable references; off when the input already contains a
    /// marker character, so text cannot pose as a reference.
    mark_vars: bool,
    /// In a script, `$1`, `$@` and `$*` are its arguments, unknown here, so
    /// they stay as written; in a typed `sh -c` command they are empty.
    positional_unknown: bool,
}

fn lex(src: &str, positional_unknown: bool) -> Lexed {
    let mut lx = Lexer {
        c: src.chars().collect(),
        i: 0,
        out: Lexed::default(),
        word: String::new(),
        in_word: false,
        quoted: false,
        pending_heredocs: Vec::new(),
        mark_vars: !src.contains([VAR_OPEN, VAR_OPEN_BRACED, VAR_CLOSE]),
        positional_unknown,
    };
    lx.run();
    lx.out
}

impl Lexer {
    fn at(&self, k: usize) -> Option<char> {
        self.c.get(self.i + k).copied()
    }

    fn error(&mut self, e: &'static str) {
        if self.out.error.is_none() {
            self.out.error = Some(e);
        }
    }

    fn end_word(&mut self) {
        if self.in_word {
            let text = std::mem::take(&mut self.word);
            self.out.toks.push(Tok::Word {
                text,
                quoted: self.quoted,
            });
        }
        self.word.clear();
        self.in_word = false;
        self.quoted = false;
    }

    fn push_char(&mut self, ch: char) {
        self.word.push(ch);
        self.in_word = true;
    }

    fn push_range(&mut self, from: usize, to: usize) {
        let s: String = self.c.get(from..to).unwrap_or_default().iter().collect();
        self.word.push_str(&s);
        self.in_word = true;
    }

    fn find(&self, from: usize, ch: char) -> Option<usize> {
        self.c
            .get(from..)?
            .iter()
            .position(|&x| x == ch)
            .map(|p| p + from)
    }

    fn run(&mut self) {
        while let Some(ch) = self.at(0) {
            match ch {
                ' ' | '\t' | '\r' => {
                    self.end_word();
                    self.i += 1;
                }
                '\n' => {
                    self.end_word();
                    self.out.toks.push(Tok::Sep(Sep::Seq));
                    self.i += 1;
                    self.read_heredocs();
                }
                '#' if !self.in_word => {
                    while self.at(0).is_some_and(|c| c != '\n') {
                        self.i += 1;
                    }
                }
                '\'' => {
                    self.quoted = true;
                    self.in_word = true;
                    match self.find(self.i + 1, '\'') {
                        Some(end) => {
                            self.push_range(self.i + 1, end);
                            self.i = end + 1;
                        }
                        None => {
                            self.push_range(self.i + 1, self.c.len());
                            self.i = self.c.len();
                            self.error("unterminated single quote");
                        }
                    }
                }
                '"' => self.double_quoted(),
                '\\' => match self.at(1) {
                    Some('\n') => self.i += 2,
                    Some(next) => {
                        self.quoted = true;
                        self.push_char(next);
                        self.i += 2;
                    }
                    None => self.i += 1,
                },
                '$' => self.dollar(false),
                '`' => self.backtick(),
                '|' => {
                    self.end_word();
                    match self.at(1) {
                        Some('|') => {
                            self.out.toks.push(Tok::Sep(Sep::Or));
                            self.i += 2;
                        }
                        Some('&') => {
                            self.out.toks.push(Tok::Pipe);
                            self.i += 2;
                        }
                        _ => {
                            self.out.toks.push(Tok::Pipe);
                            self.i += 1;
                        }
                    }
                }
                '&' => {
                    self.end_word();
                    match self.at(1) {
                        Some('&') => {
                            self.out.toks.push(Tok::Sep(Sep::And));
                            self.i += 2;
                        }
                        Some('>') => {
                            self.i += 2;
                            if self.at(0) == Some('>') {
                                self.i += 1;
                            }
                            self.out.toks.push(Tok::Redirect { path: true });
                        }
                        _ => {
                            self.out.toks.push(Tok::Sep(Sep::Background));
                            self.i += 1;
                        }
                    }
                }
                ';' | '(' | ')' => {
                    self.end_word();
                    self.out.toks.push(Tok::Sep(match ch {
                        ';' => Sep::Seq,
                        '(' => Sep::Open,
                        _ => Sep::Close,
                    }));
                    self.i += 1;
                }
                '<' | '>' => self.redirect(ch),
                _ => {
                    self.push_char(ch);
                    self.i += 1;
                }
            }
        }
        self.end_word();
        if !self.pending_heredocs.is_empty() {
            self.error("unterminated here-document");
        }
    }

    fn double_quoted(&mut self) {
        self.quoted = true;
        self.in_word = true;
        self.i += 1;
        loop {
            match self.at(0) {
                None => {
                    self.error("unterminated double quote");
                    return;
                }
                Some('"') => {
                    self.i += 1;
                    return;
                }
                Some('\\') => match self.at(1) {
                    Some('\n') => self.i += 2,
                    Some(n @ ('"' | '\\' | '$' | '`')) => {
                        self.push_char(n);
                        self.i += 2;
                    }
                    _ => {
                        self.push_char('\\');
                        self.i += 1;
                    }
                },
                Some('$') => self.dollar(true),
                Some('`') => self.backtick(),
                Some(c) => {
                    self.push_char(c);
                    self.i += 1;
                }
            }
        }
    }

    /// Index of the `)` matching the `(` at `open`, skipping quotes.
    /// The `)` that closes the `(` at `open`, as bash finds it: quoted
    /// text, here-document bodies and comments cannot close it, so an
    /// apostrophe in `$(cat <<'EOF' … it's … EOF)` or in a `# don't`
    /// comment is text, not an open quote.
    fn matching_paren(&self, open: usize) -> Option<usize> {
        // `$((1 << 2))` shifts; it has no here-documents.
        let arithmetic = self.c.get(open + 1) == Some(&'(');
        let mut pending: Vec<(String, bool)> = Vec::new();
        let mut depth = 0usize;
        let mut j = open;
        while let Some(&ch) = self.c.get(j) {
            match ch {
                '<' if !arithmetic
                    && self.c.get(j + 1) == Some(&'<')
                    && self.c.get(j + 2) != Some(&'<') =>
                {
                    let (delim, strip, end) = heredoc_delim(&self.c, j + 2);
                    pending.push((delim, strip));
                    j = end;
                    continue;
                }
                '\n' if !pending.is_empty() => {
                    j += 1;
                    for (delim, strip) in std::mem::take(&mut pending) {
                        loop {
                            if j >= self.c.len() {
                                return None;
                            }
                            let end = self.find(j, '\n').unwrap_or(self.c.len());
                            let line: String =
                                self.c.get(j..end).unwrap_or_default().iter().collect();
                            j = end + 1;
                            let cmp = if strip {
                                line.trim_start_matches('\t')
                            } else {
                                line.as_str()
                            };
                            if cmp == delim {
                                break;
                            }
                        }
                    }
                    continue;
                }
                '#' if j > open
                    && self.c.get(j - 1).is_some_and(|p| {
                        p.is_whitespace() || matches!(p, ';' | '(' | '|' | '&')
                    }) =>
                {
                    // A comment runs to the end of the line.
                    j = self.find(j, '\n').unwrap_or(self.c.len());
                    continue;
                }
                '\\' => j += 1,
                '\'' => j = self.find(j + 1, '\'')?,
                '"' => {
                    j += 1;
                    while let Some(&d) = self.c.get(j) {
                        match d {
                            '\\' => j += 1,
                            '"' => break,
                            _ => {}
                        }
                        j += 1;
                    }
                }
                '(' => depth += 1,
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(j);
                    }
                }
                _ => {}
            }
            j += 1;
        }
        None
    }

    fn dollar(&mut self, in_dq: bool) {
        match self.at(1) {
            Some('\'') if !in_dq => self.ansi_c(),
            Some('(') => {
                let arithmetic = self.at(2) == Some('(');
                match self.matching_paren(self.i + 1) {
                    Some(end) => {
                        if !arithmetic {
                            let src: String = self
                                .c
                                .get(self.i + 2..end)
                                .unwrap_or_default()
                                .iter()
                                .collect();
                            self.out.subs.push(src);
                        }
                        self.push_range(self.i, end + 1);
                        self.i = end + 1;
                    }
                    None => {
                        self.push_range(self.i, self.c.len());
                        self.i = self.c.len();
                        self.error("unterminated command substitution");
                    }
                }
            }
            Some('{') => match self.find(self.i + 2, '}') {
                Some(end) => {
                    let name: String = self
                        .c
                        .get(self.i + 2..end)
                        .unwrap_or_default()
                        .iter()
                        .collect();
                    if !in_dq && name.starts_with("IFS") {
                        self.end_word();
                    } else if self.mark_vars && is_name(&name) {
                        self.push_char(VAR_OPEN_BRACED);
                        self.word.push_str(&name);
                        self.push_char(VAR_CLOSE);
                    } else {
                        self.push_range(self.i, end + 1);
                    }
                    self.i = end + 1;
                }
                None => {
                    self.push_range(self.i, self.c.len());
                    self.i = self.c.len();
                    self.error("unterminated parameter expansion");
                }
            },
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                let mut end = self.i + 1;
                while self
                    .c
                    .get(end)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
                {
                    end += 1;
                }
                let name: String = self
                    .c
                    .get(self.i + 1..end)
                    .unwrap_or_default()
                    .iter()
                    .collect();
                if !in_dq && name == "IFS" {
                    self.end_word();
                } else if !self.mark_vars {
                    self.push_range(self.i, end);
                } else {
                    self.push_char(VAR_OPEN);
                    self.word.push_str(&name);
                    self.push_char(VAR_CLOSE);
                }
                self.i = end;
            }
            // Positional parameters are empty in `sh -c` context, and a
            // script's unknown arguments in a script (doc 22 §10.2).
            Some(c) if c.is_ascii_digit() || c == '@' || c == '*' => {
                if self.positional_unknown {
                    self.push_range(self.i, self.i + 2);
                }
                self.i += 2;
            }
            _ => {
                self.push_char('$');
                self.i += 1;
            }
        }
    }

    /// `$'…'` with C escapes.
    fn ansi_c(&mut self) {
        self.quoted = true;
        self.in_word = true;
        self.i += 2;
        loop {
            match self.at(0) {
                None => {
                    self.error("unterminated $'…' string");
                    return;
                }
                Some('\'') => {
                    self.i += 1;
                    return;
                }
                Some('\\') => {
                    let (ch, used) = self.c_escape();
                    if let Some(ch) = ch {
                        self.push_char(ch);
                    }
                    self.i += used;
                }
                Some(c) => {
                    self.push_char(c);
                    self.i += 1;
                }
            }
        }
    }

    /// Decode the C escape at `self.i` (a backslash): (char, chars consumed).
    fn c_escape(&self) -> (Option<char>, usize) {
        let digits = |from: usize, max: usize, radix: u32| -> (u32, usize) {
            let mut v = 0u32;
            let mut n = 0;
            while n < max {
                match self.at(from + n).and_then(|c| c.to_digit(radix)) {
                    Some(d) => {
                        v = v * radix + d;
                        n += 1;
                    }
                    None => break,
                }
            }
            (v, n)
        };
        match self.at(1) {
            Some('n') => (Some('\n'), 2),
            Some('t') => (Some('\t'), 2),
            Some('r') => (Some('\r'), 2),
            Some('a') => (Some('\u{7}'), 2),
            Some('b') => (Some('\u{8}'), 2),
            Some('e' | 'E') => (Some('\u{1B}'), 2),
            Some('f') => (Some('\u{C}'), 2),
            Some('v') => (Some('\u{B}'), 2),
            Some('x') => {
                let (v, n) = digits(2, 2, 16);
                if n == 0 {
                    (Some('\\'), 1)
                } else {
                    (char::from_u32(v), 2 + n)
                }
            }
            Some('u') => {
                let (v, n) = digits(2, 4, 16);
                if n == 0 {
                    (Some('\\'), 1)
                } else {
                    (char::from_u32(v), 2 + n)
                }
            }
            Some('U') => {
                let (v, n) = digits(2, 8, 16);
                if n == 0 {
                    (Some('\\'), 1)
                } else {
                    (char::from_u32(v), 2 + n)
                }
            }
            Some('0'..='7') => {
                let (v, n) = digits(1, 3, 8);
                (char::from_u32(v), 1 + n)
            }
            Some(c) => (Some(c), 2),
            None => (Some('\\'), 1),
        }
    }

    fn backtick(&mut self) {
        let mut j = self.i + 1;
        while let Some(&c) = self.c.get(j) {
            match c {
                '\\' => j += 2,
                '`' => break,
                _ => j += 1,
            }
        }
        if j >= self.c.len() {
            self.push_range(self.i, self.c.len());
            self.i = self.c.len();
            self.error("unterminated backtick substitution");
            return;
        }
        let src: String = self
            .c
            .get(self.i + 1..j)
            .unwrap_or_default()
            .iter()
            .collect();
        self.out.subs.push(src);
        self.push_range(self.i, j + 1);
        self.i = j + 1;
    }

    fn redirect(&mut self, ch: char) {
        // `2>`, `1>&2`: a word of digits right before is a file descriptor.
        if self.in_word
            && !self.quoted
            && !self.word.is_empty()
            && self.word.chars().all(|c| c.is_ascii_digit())
        {
            self.word.clear();
            self.in_word = false;
        } else {
            self.end_word();
        }
        let next = self.at(1);
        if next == Some('(') {
            match self.matching_paren(self.i + 1) {
                Some(end) => {
                    let src: String = self
                        .c
                        .get(self.i + 2..end)
                        .unwrap_or_default()
                        .iter()
                        .collect();
                    self.out.toks.push(Tok::ProcSub(src));
                    self.i = end + 1;
                }
                None => {
                    self.i = self.c.len();
                    self.error("unterminated process substitution");
                }
            }
            return;
        }
        if ch == '<' {
            match next {
                Some('<') if self.at(2) == Some('<') => {
                    self.i += 3;
                    self.out.toks.push(Tok::Redirect { path: false });
                }
                Some('<') => {
                    let (delim, strip, end) = heredoc_delim(&self.c, self.i + 2);
                    self.i = end;
                    let idx = self.out.heredocs.len() + self.pending_heredocs.len();
                    self.pending_heredocs.push((delim, strip));
                    self.out.toks.push(Tok::Heredoc(idx));
                }
                Some('>') => {
                    self.i += 2;
                    self.out.toks.push(Tok::Redirect { path: true });
                }
                _ => {
                    self.i += 1;
                    self.out.toks.push(Tok::Redirect { path: true });
                }
            }
            return;
        }
        match next {
            Some('>' | '|') => self.i += 2,
            Some('&') => {
                self.i += 2;
                let dup = self.at(0).is_some_and(|c| c.is_ascii_digit() || c == '-');
                if dup {
                    while self.at(0).is_some_and(|c| c.is_ascii_digit() || c == '-') {
                        self.i += 1;
                    }
                    return;
                }
            }
            _ => self.i += 1,
        }
        self.out.toks.push(Tok::Redirect { path: true });
    }

    fn read_heredocs(&mut self) {
        for (delim, strip) in std::mem::take(&mut self.pending_heredocs) {
            let mut body = String::new();
            let mut terminated = false;
            while self.i < self.c.len() {
                let end = self.find(self.i, '\n').unwrap_or(self.c.len());
                let line: String = self.c.get(self.i..end).unwrap_or_default().iter().collect();
                self.i = (end + 1).min(self.c.len());
                let cmp = if strip {
                    line.trim_start_matches('\t')
                } else {
                    line.as_str()
                };
                if cmp == delim {
                    terminated = true;
                    break;
                }
                body.push_str(&line);
                body.push('\n');
            }
            self.out.heredocs.push(body);
            if !terminated {
                self.error("unterminated here-document");
            }
        }
    }
}

/// `shell.git` for one `git` command, from its words after `git` (doc 08
/// §5.5). git's own options before the subcommand are skipped as git reads
/// them (`-C dir`, `--git-dir dir`, `-c key=value`, also when a value has
/// spaces), and the message values of commit, tag, merge, notes and stash
/// (`-m`, `-am`, `--message=`, `-F`, `--file`) are dropped. So
/// `git commit -m "replace push --force"` is `git commit -m`, never
/// `git replace` or a force push. Each `-c key=value` is its own
/// `git -c key=value` form.
fn git_forms(args: &[String]) -> Vec<String> {
    let mut forms = Vec::new();
    let mut i = 0;
    while let Some(a) = args.get(i) {
        match a.as_str() {
            "-c" | "--config-env" => {
                if let Some(v) = args.get(i + 1) {
                    forms.push(format!("git -c {}", one_line(v)));
                }
                i += 2;
            }
            "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix"
            | "--attr-source" => {
                i += 2;
            }
            s if s.starts_with('-') => {
                if let Some(v) = s.strip_prefix("--config-env=") {
                    forms.push(format!("git -c {}", one_line(v)));
                }
                i += 1;
            }
            _ => break,
        }
    }
    let Some(sub) = args.get(i) else {
        forms.push("git".to_owned());
        return forms;
    };
    let message = matches!(sub.as_str(), "commit" | "tag" | "merge" | "notes" | "stash");
    let mut out: Vec<&str> = vec!["git", sub];
    let mut rest = args.iter().skip(i + 1);
    let mut operands = false;
    while let Some(w) = rest.next() {
        let w = w.as_str();
        if message && !operands {
            match w {
                "--" => operands = true,
                "-m" | "--message" | "-F" | "--file" => {
                    out.push(w);
                    rest.next();
                    continue;
                }
                _ if w.starts_with("--message=") || w.starts_with("--file=") => {
                    out.push(w.split('=').next().unwrap_or(w));
                    continue;
                }
                _ if w.len() > 2 && w.starts_with('-') && !w.starts_with("--") => {
                    // A cluster such as `-am`: the value is the rest of the
                    // word, or the next word when `m` or `F` ends it.
                    if let Some(k) = w
                        .char_indices()
                        .skip(1)
                        .find(|&(_, c)| c == 'm' || c == 'F')
                        .map(|(k, _)| k)
                    {
                        out.push(w.get(..=k).unwrap_or(w));
                        if k + 1 == w.len() {
                            rest.next();
                        }
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(w);
    }
    forms.push(
        out.iter()
            .map(|w| one_line(w))
            .collect::<Vec<_>>()
            .join(" "),
    );
    forms
}

/// A cloud or cluster CLI, for `shell.cloud` (doc 23 D4).
struct CloudCli {
    /// Its name in the form.
    name: &'static str,
    /// Its own global options that take a value: removed with the value.
    globals: &'static [&'static str],
    /// Options of its commands that take a value: kept with the value, so
    /// the value is never read as a word of the operation.
    values: &'static [&'static str],
    /// How many words name the operation; `None`: every word up to the
    /// first option.
    words: Option<usize>,
}

const KUBE_GLOBALS: &[&str] = &[
    "-n",
    "--namespace",
    "--context",
    "--kubeconfig",
    "--cluster",
    "--user",
    "-s",
    "--server",
    "--token",
    "--as",
    "--as-group",
    "--as-uid",
    "--certificate-authority",
    "--client-certificate",
    "--client-key",
    "--request-timeout",
    "--tls-server-name",
    "--cache-dir",
];

const CLOUD_CLIS: &[(&[&str], CloudCli)] = &[
    (
        &["aws"],
        CloudCli {
            name: "aws",
            globals: &[
                "--profile",
                "--region",
                "--output",
                "--endpoint-url",
                "--query",
                "--ca-bundle",
                "--cli-read-timeout",
                "--cli-connect-timeout",
                "--color",
                "--cli-binary-format",
            ],
            values: &[],
            words: Some(2),
        },
    ),
    (
        &["gcloud"],
        CloudCli {
            name: "gcloud",
            globals: &[
                "--project",
                "--account",
                "--configuration",
                "--impersonate-service-account",
                "--billing-project",
                "--verbosity",
                "--format",
                "--flags-file",
            ],
            values: &[],
            words: None,
        },
    ),
    (
        &["az"],
        CloudCli {
            name: "az",
            globals: &["--subscription", "--output", "-o", "--query"],
            values: &[],
            words: None,
        },
    ),
    (
        &["kubectl", "oc"],
        CloudCli {
            name: "kubectl",
            globals: KUBE_GLOBALS,
            values: &[
                "-l",
                "--selector",
                "-f",
                "--filename",
                "-o",
                "--output",
                "--field-selector",
                "-c",
                "--container",
                "--grace-period",
                "--timeout",
                "-p",
                "--patch",
                "--type",
                "-k",
                "--kustomize",
                "--image",
                "--overrides",
                "--clusterrole",
                "--role",
                "--serviceaccount",
            ],
            words: Some(2),
        },
    ),
    (
        &["helm"],
        CloudCli {
            name: "helm",
            globals: &[
                "-n",
                "--namespace",
                "--kube-context",
                "--kubeconfig",
                "--kube-apiserver",
                "--kube-token",
                "--registry-config",
                "--repository-cache",
                "--repository-config",
                "--burst-limit",
                "--qps",
            ],
            values: &[
                "-f",
                "--values",
                "--set",
                "--set-string",
                "--set-file",
                "--version",
                "--repo",
                "--timeout",
                "-o",
                "--output",
            ],
            words: Some(1),
        },
    ),
    (
        &["terraform", "tofu", "pulumi"],
        CloudCli {
            name: "iac",
            globals: &["-chdir", "--cwd", "-C", "--stack", "-s"],
            values: &["-var", "-var-file", "-target", "-out"],
            words: Some(1),
        },
    ),
];

/// Kubernetes kinds by their short and plural names, for the kind word of
/// a `kubectl` form.
const KUBE_KINDS: &[(&str, &str)] = &[
    ("ns", "namespace"),
    ("namespaces", "namespace"),
    ("no", "node"),
    ("nodes", "node"),
    ("pv", "persistentvolume"),
    ("persistentvolumes", "persistentvolume"),
    ("pvc", "persistentvolumeclaim"),
    ("persistentvolumeclaims", "persistentvolumeclaim"),
    ("crd", "customresourcedefinition"),
    ("crds", "customresourcedefinition"),
    ("customresourcedefinitions", "customresourcedefinition"),
    ("clusterroles", "clusterrole"),
    ("clusterrolebindings", "clusterrolebinding"),
    ("rolebindings", "rolebinding"),
    ("deploy", "deployment"),
    ("deployments", "deployment"),
    ("sts", "statefulset"),
    ("statefulsets", "statefulset"),
    ("po", "pod"),
    ("pods", "pod"),
    ("secrets", "secret"),
    ("sa", "serviceaccount"),
    ("serviceaccounts", "serviceaccount"),
];

/// `shell.cloud` for one cloud or cluster CLI command, from its words
/// after the program (doc 23 D4): `<cli>:<operation words> <the rest>`.
/// The CLI's global options are removed wherever they are, and each other
/// option stays in the rest with its value. A `kubectl` kind is written by
/// its full name (`ns` is `namespace`), `kind/name` puts the name in the
/// rest, and a list of kinds gives a form for each.
fn cloud_forms(prog: &str, args: &[String]) -> Vec<String> {
    let Some((_, cli)) = CLOUD_CLIS.iter().find(|(p, _)| p.contains(&prog)) else {
        return Vec::new();
    };
    let global = |w: &str| {
        cli.globals
            .iter()
            .any(|g| w.strip_prefix(g).is_some_and(|r| r.starts_with('=')))
    };
    let mut head: Vec<String> = Vec::new();
    let mut rest: Vec<String> = Vec::new();
    let mut head_done = false;
    let mut words = args.iter();
    while let Some(w) = words.next() {
        let w = w.as_str();
        if w == "--" {
            rest.push(w.to_owned());
            rest.extend(words.by_ref().map(|w| one_line(w)));
            break;
        }
        if w.len() > 1 && w.starts_with('-') {
            if cli.globals.contains(&w) {
                words.next();
                continue;
            }
            if global(w) {
                continue;
            }
            head_done |= cli.words.is_none() && !head.is_empty();
            rest.push(one_line(w));
            if cli.values.contains(&w)
                && let Some(v) = words.next()
            {
                rest.push(one_line(v));
            }
            continue;
        }
        if !head_done && cli.words.is_none_or(|n| head.len() < n) {
            head.push(one_line(w).to_lowercase());
        } else {
            head_done = true;
            rest.push(one_line(w));
        }
    }
    let mut kinds = vec![None];
    if cli.name == "kubectl"
        && let Some(kind) = head.get(1).cloned()
    {
        let (kind, name) = kind
            .split_once('/')
            .map_or((kind.as_str(), None), |(k, n)| (k, Some(n)));
        if let Some(n) = name {
            rest.insert(0, n.to_owned());
        }
        kinds = kind
            .split(',')
            .map(|k| {
                let k = k.split('.').next().unwrap_or(k);
                Some(
                    KUBE_KINDS
                        .iter()
                        .find(|(short, _)| *short == k)
                        .map_or(k, |(_, full)| full)
                        .to_owned(),
                )
            })
            .collect();
    }
    let rest = rest.join(" ");
    kinds
        .into_iter()
        .map(|kind| {
            let mut words: Vec<&str> = vec![cli.name];
            match &kind {
                Some(k) => {
                    words.extend(head.first().map(String::as_str));
                    words.push(k);
                }
                None => words.extend(head.iter().map(String::as_str)),
            }
            let form = words.join(":");
            if rest.is_empty() {
                form
            } else {
                format!("{form} {rest}")
            }
        })
        .collect()
}

/// A word with its whitespace runs as single spaces, so a value with
/// spaces stays one word's worth of text in `shell.git`.
fn one_line(w: &str) -> String {
    w.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A here-document's delimiter after `<<` at `from`: (delimiter without
/// quotes, `<<-` tab stripping, the index after it).
fn heredoc_delim(c: &[char], from: usize) -> (String, bool, usize) {
    let mut i = from;
    let strip = c.get(i) == Some(&'-');
    if strip {
        i += 1;
    }
    while matches!(c.get(i), Some(' ' | '\t')) {
        i += 1;
    }
    let mut delim = String::new();
    while let Some(&ch) = c.get(i) {
        if ch.is_whitespace() || matches!(ch, ';' | '|' | '&' | '<' | '>' | '(' | ')') {
            break;
        }
        if !matches!(ch, '\'' | '"' | '\\') {
            delim.push(ch);
        }
        i += 1;
    }
    (delim, strip, i)
}

// ---------------------------------------------------------------- commands

#[derive(Default)]
struct Stage {
    words: Vec<String>,
    redirects: Vec<String>,
    proc_sub: bool,
    /// The first program of the stage's first process substitution
    /// (`bash <(curl …)` has `curl`).
    proc_lead: Option<String>,
    heredocs: Vec<usize>,
}

/// The program a process substitution's code starts with, past `sudo`,
/// `env` and assignments: a cheap look, for `shell.pipeline` only (the
/// code itself is parsed as commands).
fn proc_lead(src: &str) -> Option<String> {
    src.split_whitespace()
        .find(|w| !is_assignment(w) && !matches!(*w, "sudo" | "env" | "command" | "exec"))
        .map(|w| basename(w.trim_matches(['"', '\''])).to_owned())
}

struct Shell<'o, 'a> {
    out: &'o mut Out<'a>,
    source: &'o str,
    words: usize,
    pipes_to_interpreter: bool,
    failed: bool,
    /// Data here-document bodies with the files their stage writes.
    data_heredocs: Vec<(String, Vec<String>)>,
    /// Words the command line runs as programs or scripts: interpreter
    /// operands, programs named by path, `chmod` operands.
    executed: Vec<String>,
    /// Variables with a known literal value (OI-40): `HOME` and `PWD` from
    /// the context, and assignments that certainly ran before this point.
    vars: BTreeMap<String, String>,
    /// Variables assigned inside the current `&&` chain after its first
    /// command: valid until the chain ends.
    chain_vars: Vec<String>,
    /// Commands so far in the current `&&` chain.
    chain_len: usize,
    /// The current chain has an `||`: its commands may or may not run
    /// (`a || b && c` is `(a || b) && c`), so its assignments are unknown.
    chain_or: bool,
    /// Inherited variables the script never changes (OI-156): kept when
    /// assignments are forgotten.
    keep: Vec<String>,
    /// The folders the command was in before each `cd` of the current `&&`
    /// chain (OI-158): if one fails, the rest of the chain is skipped and
    /// what comes after `;` or `||` runs there.
    fallback: Vec<Base>,
    /// At each `(`: the folders and fallback to return to at its `)`.
    parens: Vec<(Vec<Base>, Vec<Base>)>,
    /// The folders before a `cd` that began a list: kept if the list goes
    /// on with `&&`; with `;` dropped under `set -e`, which exits when it
    /// fails; with `||` dropped if what follows is `exit` or `return`.
    pending: Vec<Base>,
    /// The `pending` of a `cd x ||`, until what follows is known.
    or_pending: Vec<Base>,
    /// The last separator was `&&` or `||`: a command here is in a list.
    in_list: bool,
    /// `set -e` is on: a failing command outside a list ends the script.
    errexit: bool,
    /// Virtual environments this command line creates (`python3 -m venv
    /// .venv`), as written: their `bin/activate`, which Python writes, is
    /// not a script the hook must read first (doc 26 V15).
    venvs: Vec<String>,
}

/// At most this many folders a command may be in; past it the extra ones
/// are one unknown folder.
const MAX_BASES: usize = 4;

/// Whether a script cannot change the variable `name` (OI-156): every use
/// of the name is a read (`$NAME`, `${NAME}`, `${NAME:-x}`), and the script
/// has no `eval`, `source` or `.` that could run unseen code. A bare name
/// (`read NAME`, `for NAME`, `NAME=`, `unset NAME`, `local NAME`,
/// `declare -n r=NAME`) and `${NAME=x}` or `${NAME:=x}` count as changes.
fn stable(name: &str, text: &str) -> bool {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut prev_tok = "";
    for line in text.lines() {
        for tok in line.split_whitespace() {
            let cmd_pos = prev_tok.is_empty()
                || prev_tok.ends_with([';', '|', '&', '(', '{'])
                || matches!(prev_tok, "then" | "do" | "else" | "!");
            if matches!(tok, "eval" | "source") || (tok == "." && cmd_pos) {
                return false;
            }
            prev_tok = tok;
        }
        prev_tok = "";
    }
    let mut from = 0;
    while let Some(at) = text.get(from..).and_then(|t| t.find(name)) {
        let start = from + at;
        let end = start + name.len();
        from = end;
        let before = text.get(..start).unwrap_or_default();
        let after = text.get(end..).unwrap_or_default();
        if before.chars().next_back().is_some_and(ident) || after.chars().next().is_some_and(ident)
        {
            continue; // part of a longer name
        }
        let read = before.ends_with('$')
            || (before.ends_with("${") && !after.starts_with('=') && !after.starts_with(":="));
        if !read {
            return false;
        }
    }
    true
}

/// Whether an interpreter stage reads its program from stdin. `false` when
/// the program comes from an argument: `-c`, `-e`, `-m`, `-r`, `--eval`, or
/// a script file. `sh -s`, `-` and `--` read stdin. Options known to take a
/// value skip it, so `python3 -W ignore` still reads stdin.
fn reads_program_from_stdin(prog: &str, args: &[String]) -> bool {
    let (program_flags, value_flags): (&[&str], &[&str]) = match prog {
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "fish" => {
            (&["-c"], &["-o", "-O", "+o", "+O"])
        }
        "python" | "python2" | "python3" => (&["-c", "-m"], &["-W", "-X", "-Q"]),
        "perl" => (&["-e", "-E"], &["-I", "-M", "-m"]),
        "ruby" => (&["-e"], &["-r", "-I", "-E", "-C"]),
        "node" => (
            &["-e", "--eval", "-p", "--print"],
            &["-r", "--require", "--import", "--loader"],
        ),
        "php" => (&["-r"], &["-d", "-c"]),
        "pwsh" | "powershell" => (
            &["-c", "-command", "-file", "-f", "-e", "-encodedcommand"],
            &[],
        ),
        "osascript" => (&["-e"], &[]),
        // `source` and `.` always name a file.
        _ => return false,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let lower = a.to_ascii_lowercase();
        if a == "-" || a == "--" || a == "-s" {
            return true;
        }
        if program_flags.contains(&lower.as_str())
            || program_flags
                .iter()
                .any(|f| f.len() == 2 && lower.starts_with(f) && !lower.starts_with("--"))
        {
            return false;
        }
        if value_flags.contains(&a.as_str()) {
            it.next();
            continue;
        }
        if !a.starts_with('-') && !a.starts_with('+') {
            return false; // a script file
        }
    }
    true
}

/// The operands of a command: words after `--`, and words that are not
/// options, skipping the value after each option in `takes_value`.
fn operands<'a>(args: &'a [String], takes_value: &[&str]) -> Vec<&'a String> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            out.extend(it);
            break;
        }
        if a.len() > 1 && a.starts_with('-') {
            if takes_value.contains(&a.as_str()) {
                it.next();
            }
            continue;
        }
        out.push(a);
    }
    out
}

/// `shell.upload_file` (doc 23 §18): the files `prog` sends the content of.
/// `-` (standard input) is left out: its text is in the command.
fn upload_files(prog: &str, args: &[String]) -> Vec<String> {
    // (flag, how its value names a file)
    #[derive(Clone, Copy)]
    enum Form {
        /// `@file`
        At,
        /// `name@file` or `@file`
        NamedAt,
        /// `name=@file` or `name=<file`
        Field,
        /// the value is the file
        Plain,
    }
    let gh_body = prog == "gh"
        && matches!(
            args.iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str),
            Some("issue" | "pr")
        );
    let forms: &[(&str, Form)] = match prog {
        "curl" => &[
            ("-d", Form::At),
            ("--data", Form::At),
            ("--data-ascii", Form::At),
            ("--data-binary", Form::At),
            ("--json", Form::At),
            ("--data-urlencode", Form::NamedAt),
            ("-F", Form::Field),
            ("--form", Form::Field),
            ("-T", Form::Plain),
            ("--upload-file", Form::Plain),
        ],
        "wget" => &[("--post-file", Form::Plain), ("--body-file", Form::Plain)],
        "gh" if gh_body => &[("--body-file", Form::Plain), ("-F", Form::Plain)],
        "gh" => &[
            ("--body-file", Form::Plain),
            ("--input", Form::Plain),
            ("-F", Form::Field),
            ("--field", Form::Field),
        ],
        _ => return Vec::new(),
    };
    let file = |form: Form, v: &str| -> Option<String> {
        let f = match form {
            Form::At => v.strip_prefix('@'),
            Form::NamedAt => v.split_once('@').map(|(_, f)| f),
            Form::Field => v
                .split_once('=')
                .and_then(|(_, r)| r.strip_prefix('@').or_else(|| r.strip_prefix('<'))),
            Form::Plain => Some(v),
        }?;
        // `type=` and `filename=` options after a `;` are curl's, not the
        // file's name.
        let f = match form {
            Form::Field => f.split(';').next().unwrap_or(f),
            _ => f,
        };
        (!f.is_empty() && f != "-").then(|| f.to_owned())
    };
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            break;
        }
        for (flag, form) in forms {
            let value = if a == flag {
                it.next().map(String::as_str)
            } else if flag.starts_with("--") {
                a.strip_prefix(flag).and_then(|r| r.strip_prefix('='))
            } else {
                // `-d@f`, `-Fx=@f`: a short flag joined to its value.
                a.strip_prefix(flag).filter(|r| !r.is_empty())
            };
            if let Some(f) = value.and_then(|v| file(*form, v)) {
                out.push(f);
                break;
            }
        }
    }
    // `gh gist create [flags] FILE...`
    if prog == "gh"
        && let [cmd, sub, rest @ ..] =
            operands(args, &["-d", "--desc", "-f", "--filename"]).as_slice()
        && cmd.as_str() == "gist"
        && sub.as_str() == "create"
    {
        out.extend(
            rest.iter()
                .filter(|f| f.as_str() != "-")
                .map(|f| (*f).clone()),
        );
    }
    out
}

/// `cp`, `mv`, `install`, `ln`: the destination, the destination joined
/// with each source's name (`cp x/settings.json ~/.claude/` writes
/// `~/.claude/settings.json`), and for `mv` the sources too, which it
/// removes. `-t DIR` names the destination; `install -d` creates every
/// operand.
fn copy_targets(prog: &str, args: &[String]) -> Vec<String> {
    let mut dir: Option<String> = None;
    let mut make_dirs = false;
    let mut ops: Vec<&String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            ops.extend(it);
            break;
        }
        if let Some(d) = a.strip_prefix("--target-directory=") {
            dir = Some(d.to_owned());
            continue;
        }
        if a.len() > 1 && a.starts_with('-') {
            match a.as_str() {
                "-t" | "--target-directory" => dir = it.next().cloned(),
                "-S" | "-m" | "-o" | "-g" | "--suffix" | "--mode" | "--owner" | "--group" => {
                    it.next();
                }
                _ => {
                    if prog == "install" && !a.starts_with("--") && a.contains('d') {
                        make_dirs = true;
                    }
                }
            }
            continue;
        }
        ops.push(a);
    }
    if make_dirs {
        return ops.into_iter().cloned().collect();
    }
    let (dest, sources): (String, &[&String]) = match dir {
        Some(d) => (d, &ops[..]),
        None => match ops.split_last() {
            Some((d, rest)) if !rest.is_empty() => ((*d).clone(), rest),
            // `ln -s TARGET` makes a link named after TARGET in the cwd.
            Some((only, _)) if prog == "ln" => {
                return vec![basename(only).to_owned()];
            }
            Some((only, _)) => return vec![(*only).clone()],
            None => return Vec::new(),
        },
    };
    let mut out = vec![dest.clone()];
    let joined = dest.trim_end_matches('/');
    out.extend(
        sources
            .iter()
            .map(|s| format!("{joined}/{}", basename(s.trim_end_matches('/')))),
    );
    if prog == "mv" {
        out.extend(sources.iter().map(|s| (*s).clone()));
    }
    out
}

/// `sed`: the files of an in-place edit (`-i`, `-i.bak`, `-i ''`,
/// `--in-place`), not its script: the value of `-e`/`-f`, or the first
/// operand when there is neither. No in-place flag: nothing is written.
fn sed_targets(args: &[String]) -> Vec<String> {
    let mut in_place = false;
    let mut script_given = false;
    let mut ops: Vec<&String> = Vec::new();
    let mut it = args.iter().peekable();
    while let Some(a) = it.next() {
        if a == "--" {
            ops.extend(it);
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            if long == "in-place" || long.starts_with("in-place=") {
                in_place = true;
            } else if long == "expression" || long == "file" {
                script_given = true;
                it.next();
            } else if long.starts_with("expression=") || long.starts_with("file=") {
                script_given = true;
            } else if long == "line-length" {
                it.next();
            }
            continue;
        }
        let Some(flags) = a.strip_prefix('-').filter(|f| !f.is_empty()) else {
            ops.push(a);
            continue;
        };
        for (k, c) in flags.char_indices() {
            let rest = &flags[k + c.len_utf8()..];
            match c {
                'i' => {
                    in_place = true;
                    // BSD sed: `-i ''` or `-i .bak` gives the suffix as the next word.
                    if rest.is_empty()
                        && it.peek().is_some_and(|n| {
                            n.is_empty() || (n.starts_with('.') && !n.contains(['/', ' ']))
                        })
                    {
                        it.next();
                    }
                    break;
                }
                'e' | 'f' => {
                    script_given = true;
                    if rest.is_empty() {
                        it.next();
                    }
                    break;
                }
                'l' => {
                    if rest.is_empty() {
                        it.next();
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    if !in_place {
        return Vec::new();
    }
    let files = if script_given {
        &ops[..]
    } else {
        ops.get(1..).unwrap_or_default()
    };
    files.iter().map(|s| (*s).clone()).collect()
}

/// `perl -i`: every operand but the code after `-e`/`-E`. Without `-e`
/// the first operand is a script file; it is kept, to stay on the safe
/// side. No `-i`: nothing is written.
fn perl_targets(args: &[String]) -> Vec<String> {
    let mut in_place = false;
    let mut ops: Vec<&String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            ops.extend(it);
            break;
        }
        let Some(flags) = a
            .strip_prefix('-')
            .filter(|f| !f.is_empty() && !f.starts_with('-'))
        else {
            if !a.starts_with("--") {
                ops.push(a);
            }
            continue;
        };
        for (k, c) in flags.char_indices() {
            let rest = &flags[k + c.len_utf8()..];
            match c {
                'i' => {
                    in_place = true;
                    break;
                }
                'e' | 'E' => {
                    if rest.is_empty() {
                        it.next();
                    }
                    break;
                }
                'I' | 'M' | 'm' => {
                    if rest.is_empty() {
                        it.next();
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    if !in_place {
        return Vec::new();
    }
    ops.into_iter().cloned().collect()
}

/// The code given on the command line to a non-shell interpreter:
/// `python3 -c CODE`, `node -e CODE`, `perl -ne CODE` (a short-option
/// bundle ending in the flag), `php -r CODE`, `osascript -e CODE`.
fn inline_code<'a>(prog: &str, args: &'a [String]) -> Option<&'a String> {
    let (flags, bundle): (&[&str], Option<char>) = match prog {
        "python" | "python2" | "python3" => (&["-c"], Some('c')),
        "perl" => (&["-e", "-E"], Some('e')),
        "ruby" => (&["-e"], Some('e')),
        "node" | "deno" | "bun" => (&["-e", "--eval", "-p", "--print"], None),
        "php" => (&["-r"], None),
        "osascript" => (&["-e"], None),
        _ => return None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            return None;
        }
        if flags.contains(&a.as_str()) {
            return it.next();
        }
        if let (Some(c), Some(f)) = (bundle, a.strip_prefix('-'))
            && !f.starts_with('-')
            && f.len() > 1
            && f.ends_with(c)
            && f.chars().all(|x| x.is_ascii_alphabetic())
        {
            return it.next();
        }
        if !a.starts_with('-') {
            // The first operand is a script file: no inline code.
            return None;
        }
    }
    None
}

/// The script file a command runs (doc 22 §4), if any: the program itself
/// when it is a path (`./build.sh`, `scripts/x`), else the first operand of
/// a shell, `source`, `.` or a non-shell interpreter, unless the program
/// comes from `-c`/`-e`, stdin (`-s`, `-`) or a module (`python -m`).
fn script_operand<'a>(first: &'a String, prog: &str, args: &'a [String]) -> Option<&'a String> {
    if first.contains('/') && !INTERPRETERS.contains(&prog) {
        return Some(first);
    }
    // Options that take a value, so their value is not the script.
    let (inline, valued): (&[&str], &[&str]) = match prog {
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" => (
            &["-c", "-s"],
            &["-o", "+o", "--rcfile", "--init-file", "-O", "+O"],
        ),
        "source" | "." => (&[], &[]),
        "python" | "python2" | "python3" => (&["-c", "-m"], &["-W", "-X", "-Q"]),
        "perl" => (&["-e", "-E"], &["-I", "-M", "-m"]),
        "ruby" => (&["-e"], &["-I", "-r"]),
        "node" | "bun" => (
            &["-e", "--eval", "-p", "--print"],
            &["-r", "--require", "--import", "--loader", "--inspect-port"],
        ),
        "deno" => (&["eval"], &[]),
        "php" => (&["-r"], &["-c", "-d"]),
        _ => return None,
    };
    let shell = matches!(prog, "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash");
    let mut it = args.iter().peekable();
    // `deno run x.ts`, `bun run x.ts`: the subcommand comes first.
    if matches!(prog, "deno" | "bun") && it.peek().is_some_and(|a| *a == "run") {
        it.next();
    }
    while let Some(a) = it.next() {
        if a == "--" {
            return it.next().filter(|s| *s != "-");
        }
        if inline.contains(&a.as_str()) {
            return None;
        }
        // A short-option bundle that holds the inline flag: `bash -lc`, `sh -ec`.
        if shell
            && a.len() > 2
            && a.starts_with('-')
            && !a.starts_with("--")
            && a[1..].chars().all(|c| c.is_ascii_alphabetic())
            && a[1..].contains(['c', 's'])
        {
            return None;
        }
        // `bash -n x.sh`, `sh -o noexec x.sh`: the syntax is checked, nothing
        // runs, so there is no script to read (OI-162).
        if shell
            && ((a.len() > 1
                && a.starts_with('-')
                && !a.starts_with("--")
                && a[1..].chars().all(|c| c.is_ascii_alphabetic())
                && a[1..].contains('n'))
                || (a == "-o" && it.peek().is_some_and(|v| *v == "noexec")))
        {
            return None;
        }
        if valued.contains(&a.as_str()) {
            it.next();
            continue;
        }
        if a.starts_with('-') || a.starts_with('+') {
            if a == "-" {
                return None;
            }
            continue;
        }
        return Some(a);
    }
    None
}

fn basename(w: &str) -> &str {
    w.rsplit('/').next().unwrap_or(w)
}

/// A known value for an assignment: no variable, substitution or space.
fn literal(value: &str) -> bool {
    !value.is_empty()
        && !value.contains(['$', '`', VAR_OPEN, VAR_OPEN_BRACED, VAR_CLOSE])
        && !value.chars().any(char::is_whitespace)
}

fn is_name(s: &str) -> bool {
    s.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_assignment(w: &str) -> bool {
    match w.split_once('=') {
        Some((name, _)) => {
            name.chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

/// A word with a variable or substitution the engine could not resolve,
/// and not a script argument (`$1`…`$9`, `$@`, `$*`, `$#`): those the caller
/// sets.
fn unresolved(w: &str) -> bool {
    let has = w.contains(['$', '`']);
    let positional = w.match_indices('$').any(|(i, _)| {
        let rest = w.get(i + 1..).unwrap_or_default();
        let rest = rest.strip_prefix('{').unwrap_or(rest);
        rest.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '@' | '*' | '#'))
    });
    has && !positional
}

/// `-e`, `-eu`, `-euxo` (not `-o`, `+e`): a `set` or shebang flag that
/// turns on `errexit`.
fn errexit_flag(w: &str) -> bool {
    w.strip_prefix('-').is_some_and(|f| {
        !f.starts_with('-') && f.contains('e') && f.chars().all(|c| c.is_ascii_alphabetic())
    })
}

/// What follows a reference to the script's own folder, quotes removed
/// and spaces collapsed: `$(dirname $0)/..` gives `/..`.
fn script_dir_rest(t: &str) -> Option<&str> {
    const SELF: &[&str] = &[
        "$0",
        "${0}",
        "${BASH_SOURCE[0]}",
        "${BASH_SOURCE}",
        "$BASH_SOURCE",
    ];
    let dirname = |s: &str| -> Option<usize> {
        for open in ["$(dirname ", "$(dirname -- "] {
            let Some(r) = s.strip_prefix(open) else {
                continue;
            };
            for me in SELF {
                for inner in [
                    (*me).to_owned(),
                    format!("$(realpath {me})"),
                    format!("$(readlink -f {me})"),
                ] {
                    if let Some(after) = r.strip_prefix(inner.as_str())
                        && after.starts_with(')')
                    {
                        return Some(s.len() - after.len() + 1);
                    }
                }
            }
        }
        for form in ["${0%/*}", "${BASH_SOURCE%/*}", "${BASH_SOURCE[0]%/*}"] {
            if s.starts_with(form) {
                return Some(form.len());
            }
        }
        None
    };
    if let Some(end) = dirname(t) {
        return t.get(end..);
    }
    // `$(cd "$(dirname "$0")" && pwd)`, `$(cd -- … &> /dev/null && pwd)`.
    let r = t.strip_prefix("$(cd ")?;
    let r = r.strip_prefix("-- ").unwrap_or(r);
    let end = dirname(r)?;
    let after = r.get(end..)?;
    for tail in [
        " && pwd)",
        "; pwd)",
        " &>/dev/null && pwd)",
        " &> /dev/null && pwd)",
        " >/dev/null && pwd)",
        " > /dev/null && pwd)",
        " >/dev/null 2>&1 && pwd)",
        " > /dev/null 2>&1 && pwd)",
        " && pwd -P)",
    ] {
        if let Some(rest) = after.strip_prefix(tail) {
            return Some(rest);
        }
    }
    None
}

/// Expand unquoted `{a,b}` groups: `pre{a,b}post` → `prea`, `preb`, and
/// every group in a word (doc 27 A9: `~/.{ssh,aws}/{id_rsa,credentials}`),
/// at most `MAX_BRACE_ITEMS` words.
fn expand_braces(text: String, quoted: bool) -> Vec<String> {
    if quoted {
        return vec![text];
    }
    let mut words = vec![text];
    loop {
        let mut next = Vec::new();
        let mut changed = false;
        for w in &words {
            match brace_group(w) {
                Some((pre, inner, post)) => {
                    changed = true;
                    next.extend(inner.split(',').map(|part| format!("{pre}{part}{post}")));
                }
                None => next.push(w.clone()),
            }
        }
        next.truncate(MAX_BRACE_ITEMS);
        words = next;
        if !changed || words.len() >= MAX_BRACE_ITEMS {
            return words;
        }
    }
}

/// The first `{…}` group of `w` with a comma and no nested group: what is
/// before it, inside it and after it.
fn brace_group(w: &str) -> Option<(&str, &str, &str)> {
    let mut from = 0;
    while let Some(open) = w.get(from..).and_then(|t| t.find('{')).map(|o| o + from) {
        let close = w.get(open..).and_then(|t| t.find('}')).map(|c| c + open)?;
        let inner = w.get(open + 1..close).unwrap_or_default();
        if inner.contains(',') && !inner.contains('{') {
            return Some((
                w.get(..open).unwrap_or_default(),
                inner,
                w.get(close + 1..).unwrap_or_default(),
            ));
        }
        from = open + 1;
    }
    None
}

impl Shell<'_, '_> {
    fn script(&mut self, src: &str, depth: u8) {
        if depth > self.out.limits.max_depth {
            self.out.skip(SkipReason::BudgetExhausted);
            return;
        }
        let lexed = lex(src, self.out.in_script());
        // Nested code (`$( )`, inline shells) has no own folders.
        let nested = depth > 0 && self.out.own.is_some();
        if nested && let Some(own) = self.out.own.as_mut() {
            own.enter_nested();
        }
        // Nested code runs in a shell of its own: its `cd` stays there.
        let saved = (depth > 0).then(|| {
            (
                self.out.here.clone(),
                std::mem::take(&mut self.fallback),
                std::mem::take(&mut self.parens),
                self.vars.get("PWD").cloned(),
            )
        });
        self.script_lexed(lexed, depth);
        if let Some((here, fallback, parens, pwd)) = saved {
            self.out.here = here;
            self.fallback = fallback;
            self.parens = parens;
            match pwd {
                Some(p) => self.vars.insert("PWD".into(), p),
                None => self.vars.remove("PWD"),
            };
        }
        if nested && let Some(own) = self.out.own.as_mut() {
            own.leave_nested();
        }
    }

    fn script_lexed(&mut self, lexed: Lexed, depth: u8) {
        if let Some(e) = lexed.error
            && !self.failed
        {
            self.failed = true;
            self.out.fail(Parser::Shell, self.source, e);
        }
        for body in &lexed.heredocs {
            self.out.push_str(Fact::ShellHeredoc, body, self.source);
        }

        let mut proc_subs: Vec<String> = Vec::new();
        let mut pipeline: Vec<Stage> = Vec::new();
        let mut stage = Stage::default();
        let mut toks = lexed.toks.into_iter().peekable();
        while let Some(tok) = toks.next() {
            match tok {
                Tok::Word { text, quoted } => {
                    let text = self.subst(&text);
                    for w in expand_braces(text, quoted) {
                        if self.words >= self.out.limits.max_shell_words {
                            self.out.skip(SkipReason::BudgetExhausted);
                            break;
                        }
                        self.words += 1;
                        self.out.push_str(Fact::ShellArgv, &w, self.source);
                        stage.words.push(w);
                    }
                }
                Tok::ProcSub(src) => {
                    stage.words.push("/dev/fd/63".to_owned());
                    stage.proc_sub = true;
                    if stage.proc_lead.is_none() {
                        stage.proc_lead = proc_lead(&src);
                    }
                    proc_subs.push(src);
                }
                Tok::Redirect { path } => {
                    // `cmd < <(…)`, `cmd > >(…)`: the substitution is where
                    // input comes from or output goes, not a word of the
                    // command (a loop fed by one is not a program
                    // `/dev/fd/63`). Its commands are still parsed, and an
                    // interpreter reading from it still counts as one.
                    if matches!(toks.peek(), Some(Tok::ProcSub(_)))
                        && let Some(Tok::ProcSub(src)) = toks.next()
                    {
                        stage.proc_sub = true;
                        if stage.proc_lead.is_none() {
                            stage.proc_lead = proc_lead(&src);
                        }
                        proc_subs.push(src);
                        continue;
                    }
                    if matches!(toks.peek(), Some(Tok::Word { .. }))
                        && let Some(Tok::Word { text, .. }) = toks.next()
                        && path
                    {
                        stage.redirects.push(self.subst(&text));
                    }
                }
                Tok::Heredoc(i) => stage.heredocs.push(i),
                Tok::Pipe => pipeline.push(std::mem::take(&mut stage)),
                Tok::Sep(sep) => {
                    pipeline.push(std::mem::take(&mut stage));
                    let stages = std::mem::take(&mut pipeline);
                    if depth == 0 {
                        self.own_pipeline(&stages, Some(sep));
                        self.assignments(&stages);
                    }
                    self.pipeline(stages, &lexed.heredocs, depth);
                    self.cwd_separator(sep);
                    if depth == 0 {
                        self.separator(sep);
                    }
                }
            }
        }
        pipeline.push(stage);
        if depth == 0 {
            self.own_pipeline(&pipeline, None);
            self.assignments(&pipeline);
        }
        self.pipeline(pipeline, &lexed.heredocs, depth);
        // Substitutions are parsed last, from every folder the command was
        // in: they may have run before or after a `cd`.
        let pending = std::mem::take(&mut self.pending);
        let or_pending = std::mem::take(&mut self.or_pending);
        if !self.errexit {
            self.fallback.extend(pending);
        }
        self.fallback.extend(or_pending);
        self.end_chain();

        for sub in lexed.subs.iter().chain(proc_subs.iter()) {
            self.script(sub, depth + 1);
        }
    }

    fn pipeline(&mut self, stages: Vec<Stage>, heredocs: &[String], depth: u8) {
        let mut programs: Vec<String> = Vec::new();
        // Where each `cd` of the pipeline goes (OI-158).
        let mut cds: Vec<Vec<Base>> = Vec::new();
        let mut cds_sure = true;
        let lead = stages.first().and_then(|s| {
            s.words
                .iter()
                .find(|w| !RESERVED.contains(&w.as_str()) && !is_assignment(w))
        });
        // `cd x || exit`: if the `cd` fails, nothing more runs.
        let or_pending = std::mem::take(&mut self.or_pending);
        if !lead.is_some_and(|w| matches!(w.as_str(), "exit" | "return")) {
            self.fallback.extend(or_pending);
        }
        if stages.len() == 1
            && let Some(s) = stages.first()
            && lead.is_some_and(|w| w == "set")
        {
            for w in s.words.iter().skip(1) {
                if errexit_flag(w) {
                    self.errexit = true;
                } else if w.starts_with('+') && w.contains('e') {
                    self.errexit = false;
                }
            }
            if s.words
                .windows(2)
                .any(|p| matches!(p, [a, b] if a == "-o" && b == "errexit"))
            {
                self.errexit = true;
            }
            if s.words
                .windows(2)
                .any(|p| matches!(p, [a, b] if a == "+o" && b == "errexit"))
            {
                self.errexit = false;
            }
        }
        // Per stage: (program, reads its script from stdin).
        let mut progs: Vec<(String, bool)> = Vec::new();
        for (k, stage) in stages.iter().enumerate() {
            for target in &stage.redirects {
                self.out.push_str(Fact::ShellRedirect, target, self.source);
                self.moved_forms(Fact::ShellRedirect, target);
                path::record(target, self.source, self.out);
            }
            let eff = self.unwrap(&stage.words);
            let Some(first) = eff.first() else {
                // `env` with nothing to run prints the environment: it is a
                // command of its own, not an empty wrapper (doc 11 §10).
                let lead = stage
                    .words
                    .iter()
                    .find(|w| !RESERVED.contains(&w.as_str()) && !is_assignment(w));
                if lead.is_some_and(|w| basename(w) == "env") {
                    let words: Vec<&str> = stage
                        .words
                        .iter()
                        .map(String::as_str)
                        .skip_while(|w| basename(w) != "env")
                        .collect();
                    self.out.push_str(Fact::ShellProgram, "env", self.source);
                    self.out
                        .push_str(Fact::ShellCommand, &words.join(" "), self.source);
                }
                progs.push((String::new(), false));
                continue;
            };
            let prog = basename(first).to_owned();
            self.out.push_str(Fact::ShellProgram, &prog, self.source);
            self.out
                .push_str(Fact::ShellCommand, &eff.join(" "), self.source);
            let args = eff.get(1..).unwrap_or_default();
            if let Some((to, sure)) = self.cd_target(&prog, args) {
                cds.push(to);
                cds_sure &= sure;
            }
            if prog == "git" {
                for form in git_forms(args) {
                    self.out.push_str(Fact::ShellGit, &form, self.source);
                }
            }
            for form in cloud_forms(&prog, args) {
                self.out.push_str(Fact::ShellCloud, &form, self.source);
            }
            for form in super::packages::install_forms(&prog, args) {
                self.out.push_str(Fact::PkgInstall, &form, self.source);
            }
            let interpreter = INTERPRETERS.contains(&prog.as_str());
            let stdin_program = interpreter && reads_program_from_stdin(&prog, args);
            // In `shell.pipeline` an interpreter that gets its program from an
            // argument is written with it (`curl | python3 -c`), so patterns
            // for "pipe into an interpreter" match only stdin programs.
            match args.first() {
                Some(a) if interpreter && !stdin_program => programs.push(format!("{prog} {a}")),
                _ => programs.push(prog.clone()),
            }

            self.paths_and_urls(&prog, eff);
            self.delete_targets(&prog, eff);
            if let Some(dir) = venv_dir(&prog, args) {
                self.venvs.push(dir);
            }
            self.write_targets(&prog, eff);
            for f in upload_files(&prog, eff.get(1..).unwrap_or_default()) {
                self.out.push_str(Fact::ShellUploadFile, &f, self.source);
                self.moved_forms(Fact::ShellUploadFile, &f);
            }
            if let Some(code) = inline_code(&prog, args) {
                self.out.push_str(Fact::ShellCode, code, self.source);
                self.code_deletes(code);
            }
            if let Some(script) = script_operand(first, &prog, args) {
                self.script_file(script, &stage.words, eff.len());
            }
            self.embedded_sql(&prog, eff);
            self.nested(&prog, eff, depth);

            let operands: Vec<&String> =
                eff.iter().skip(1).filter(|w| !w.starts_with('-')).collect();
            if interpreter {
                if (k > 0 && stdin_program) || stage.proc_sub {
                    self.pipes_to_interpreter = true;
                }
                // `bash <(curl …)` and `bash < <(curl …)` run what `curl`
                // prints, as `curl … | bash` does: the same pipeline form.
                if stage.proc_sub
                    && let Some(lead) = &stage.proc_lead
                {
                    self.out.push_str(
                        Fact::ShellPipeline,
                        &format!("{lead} | {prog}"),
                        self.source,
                    );
                }
                self.executed.extend(operands.iter().map(|w| (*w).clone()));
            }
            if prog == "chmod" {
                self.executed.extend(operands.iter().map(|w| (*w).clone()));
            }
            if first.contains('/') {
                self.executed.push(first.clone());
            }
            progs.push((prog.clone(), stdin_program));
        }
        self.classify_heredocs(&stages, &progs, heredocs, depth);
        if !programs.is_empty() {
            self.out
                .push_str(Fact::ShellPipeline, &programs.join(" | "), self.source);
        }
        // `cd x` on its own changes the folder for what comes next; if it
        // fails, the rest of an `&&` chain is skipped. In a pipeline each
        // stage is a subshell, except the last in zsh: the folder may or may
        // not change.
        if !cds.is_empty() {
            let old = self.bases();
            let mut new: Vec<Base> = cds.into_iter().flatten().collect();
            if stages.len() > 1 {
                new.extend(old);
            } else if cds_sure || new.iter().all(|b| *b == Base::Unknown) {
                // The script's own folder exists: this `cd` cannot fail. And
                // after one to an unknown folder relative paths are
                // unresolved anyway, so the folder before it adds nothing
                // but stale guesses.
            } else if self.in_list {
                self.fallback.extend(old);
            } else {
                self.pending.extend(old);
            }
            self.set_here(new);
        }
    }

    /// The script a stage runs (doc 22 §4): `shell.script` where the
    /// command most likely is, `shell.script_maybe` in the other folders it
    /// may be in after a `cd` (OI-158).
    fn script_file(&mut self, script: &str, words: &[String], eff_len: usize) {
        // `bash <(curl …)`: code from a substitution, already parsed as
        // commands and counted as piped into an interpreter; not a file
        // the hook could read.
        if script.starts_with("/dev/fd/") {
            return;
        }
        // A path the engine cannot resolve stays as written, so the hook
        // can say which script it could not read (doc 27 A11).
        if script.contains(['$', '`']) {
            self.out.push_str(Fact::ShellScript, script, self.source);
            return;
        }
        if let Some((dir, name)) = script.rsplit_once("/bin/")
            && matches!(name, "activate" | "activate.fish" | "activate.csh")
            && self.venvs.iter().any(|v| v == dir.trim_start_matches("./"))
        {
            return;
        }
        if self.out.here.is_empty() {
            self.out.push_str(Fact::ShellScript, script, self.source);
            let path = path::canonical(script, self.out.ctx);
            self.script_env(&path, None, words, eff_len);
            return;
        }
        // Each copy runs in the folder it was found from.
        let mut seen: Vec<String> = Vec::new();
        for (k, base) in self.out.here.clone().iter().enumerate() {
            let p = path::canonical_in(script, base, self.out.ctx);
            if seen.contains(&p) {
                continue;
            }
            seen.push(p.clone());
            let fact = if k == 0 {
                Fact::ShellScript
            } else {
                Fact::ShellScriptMaybe
            };
            if p.starts_with('/') {
                self.out.push_str(fact, &p, self.source);
                self.script_env(&p, Some(base), words, eff_len);
            } else if k == 0 {
                self.out.push_str(Fact::ShellScript, "?", self.source);
            }
        }
    }

    /// After a `cd`, a relative path as a fact also gets its absolute forms,
    /// so rules on `/etc/…` see `cd /etc && echo x > profile`.
    fn moved_forms(&mut self, fact: Fact, word: &str) {
        if self.out.here.is_empty() || word.starts_with('/') || word.contains(['$', '`']) {
            return;
        }
        for p in path::here(word, self.out) {
            if p.starts_with('/') && p != word {
                self.out.push_str(fact, &p, self.source);
            }
        }
    }

    /// The variables a script this command runs is given (OI-156): every
    /// variable with a known value here, then the stage's own prefix
    /// assignments (`DIR=~ bash x.sh`, `env DIR=~ bash x.sh`). Passing a
    /// value the script would not see is safe: a path outside the workspace
    /// is held, as typed; one inside is allowed, as an unknown one was.
    fn script_env(&mut self, path: &str, cwd: Option<&Base>, words: &[String], eff_len: usize) {
        let mut env: BTreeMap<String, String> = self
            .vars
            .iter()
            .filter(|(k, _)| k.as_str() != "HOME" && k.as_str() != "PWD")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let prefix = words
            .get(..words.len().saturating_sub(eff_len))
            .unwrap_or_default();
        for w in prefix.iter().filter(|w| is_assignment(w)) {
            let Some((name, value)) = w.split_once('=') else {
                continue;
            };
            if literal(value) {
                env.insert(name.to_owned(), value.to_owned());
            } else {
                env.remove(name);
            }
        }
        // After a `cd` the script runs in that folder (OI-158).
        if let Some(base) = cwd {
            let pwd = match base {
                Base::At(dir) => dir.clone(),
                Base::Unknown => "?".to_owned(),
            };
            env.insert("PWD".into(), pwd);
        }
        if path.starts_with('/') {
            self.out
                .facts
                .script_env
                .push((path.to_owned(), env.into_iter().collect()));
        }
    }

    /// Strip assignments and wrappers (`sudo`, `env`, …), recording each
    /// wrapper as a program. Returns the real command's words.
    fn unwrap<'w>(&mut self, words: &'w [String]) -> &'w [String] {
        let mut w = words;
        // Compound-command keywords are not programs: `do rm -rf $f` runs `rm`.
        while w.first().is_some_and(|x| RESERVED.contains(&x.as_str())) {
            w = w.get(1..).unwrap_or_default();
        }
        // `for x in a b`, `select x in …`, `case $x in`: the words are a list, not a command.
        if w.first()
            .is_some_and(|x| matches!(x.as_str(), "for" | "select" | "case"))
        {
            return &[];
        }
        for _ in 0..MAX_WRAPPERS {
            while w.first().is_some_and(|x| is_assignment(x)) {
                w = w.get(1..).unwrap_or_default();
            }
            let Some(first) = w.first() else { break };
            let prog = basename(first);
            let arg_options: &[&str] = match prog {
                "sudo" | "doas" => &["-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T"],
                "env" => &["-u", "-C", "-S", "--unset", "--chdir"],
                "nice" => &["-n"],
                "timeout" => &["-s", "-k", "--signal", "--kill-after"],
                "ionice" => &["-c", "-n", "-p"],
                "stdbuf" => &["-i", "-o", "-e"],
                "xargs" => &["-I", "-n", "-P", "-d", "-L", "-s", "-E", "-a"],
                "nohup" | "time" | "command" | "exec" | "builtin" => &[],
                _ => break,
            };
            self.out.push_str(Fact::ShellProgram, prog, self.source);
            let is_env = prog == "env";
            let is_timeout = prog == "timeout";
            w = w.get(1..).unwrap_or_default();
            while let Some(x) = w.first() {
                if x == "--" {
                    w = w.get(1..).unwrap_or_default();
                    break;
                } else if x.starts_with('-') && x.len() > 1 {
                    let skip = if arg_options.contains(&x.as_str()) {
                        2
                    } else {
                        1
                    };
                    w = w.get(skip..).unwrap_or_default();
                } else if is_env && is_assignment(x) {
                    w = w.get(1..).unwrap_or_default();
                } else {
                    break;
                }
            }
            if is_timeout {
                w = w.get(1..).unwrap_or_default(); // the duration
            }
        }
        w
    }

    fn paths_and_urls(&mut self, prog: &str, eff: &[String]) {
        // echo and printf print their operands; a path or URL in them is
        // text, not a file or host the command touches. Redirect targets and
        // command substitutions are recorded elsewhere.
        if matches!(prog, "echo" | "printf") {
            return;
        }
        let url_program = URL_PROGRAMS.contains(&prog) || HOST_PROGRAMS.contains(&prog);
        let mut skip_next = false;
        for (i, word) in eff.iter().enumerate() {
            let candidate = match word.split_once('=') {
                Some((opt, value)) if opt.starts_with("--") => value,
                _ => word.as_str(),
            };
            if path::looks_like_path(candidate) {
                path::record(candidate, self.source, self.out);
            } else if i > 0
                && !self.out.here.is_empty()
                && !url_program
                && !candidate.is_empty()
                && !candidate.starts_with('-')
                && !candidate.contains(['=', '$', '`', ':'])
            {
                // After a `cd`, a bare name is most likely a file there
                // (`cd ~/.ssh && cat id_ed25519`, OI-158). Before one it
                // stays a word, as it always was.
                path::record(candidate, self.source, self.out);
            }
            // curl and friends read a local file named after `@`:
            // `-d @f`, `--data-binary @f`, `-F name=@f;type=x`.
            if url_program {
                let at = word
                    .strip_prefix('@')
                    .or_else(|| word.split_once("=@").map(|(_, f)| f));
                if let Some(f) = at.map(|f| f.split(';').next().unwrap_or(f))
                    && !f.is_empty()
                    && f != "-"
                {
                    path::record(f, self.source, self.out);
                }
            }
            if let Some(pos) = word.find("://") {
                let start = word
                    .get(..pos)
                    .unwrap_or_default()
                    .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
                    .map_or(0, |p| p + 1);
                urls::record(
                    word.get(start..).unwrap_or_default(),
                    self.source,
                    self.out,
                    false,
                );
            } else if url_program && i > 0 {
                if skip_next {
                    skip_next = false;
                } else if word.starts_with('-') {
                    skip_next = URL_PROGRAM_ARG_OPTIONS.contains(&word.as_str());
                } else if word.split('/').next().is_some_and(|h| h.contains('.'))
                    && word
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric())
                {
                    urls::record(&format!("http://{word}"), self.source, self.out, false);
                }
            }
        }
    }

    /// Replace marked variable references: a known value, or the reference
    /// as written.
    fn subst(&self, text: &str) -> String {
        if !text.contains([VAR_OPEN, VAR_OPEN_BRACED]) {
            return text.to_owned();
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find([VAR_OPEN, VAR_OPEN_BRACED]) {
            out.push_str(rest.get(..at).unwrap_or_default());
            let braced = rest
                .get(at..)
                .is_some_and(|r| r.starts_with(VAR_OPEN_BRACED));
            let after = rest.get(at + VAR_OPEN.len_utf8()..).unwrap_or_default();
            let Some(end) = after.find(VAR_CLOSE) else {
                out.push_str(after);
                return out;
            };
            let name = after.get(..end).unwrap_or_default();
            match self.vars.get(name) {
                Some(v) => out.push_str(v),
                None if braced => out.push_str(&format!("${{{name}}}")),
                None => out.push_str(&format!("${name}")),
            }
            rest = after.get(end + VAR_CLOSE.len_utf8()..).unwrap_or_default();
        }
        out.push_str(rest);
        out
    }

    /// Record the assignments of a top-level pipeline that is only
    /// assignments (`A=1 B=2`, `export A=1`). Anything that may change or
    /// hide a variable forgets them all.
    fn assignments(&mut self, stages: &[Stage]) {
        let [stage] = stages else {
            if stages
                .iter()
                .any(|s| s.words.iter().any(|w| is_assignment(w)))
            {
                self.forget();
            }
            return;
        };
        let words = &stage.words;
        let Some(first) = words.first() else { return };
        if RESERVED.contains(&first.as_str())
            || matches!(
                first.as_str(),
                "for"
                    | "select"
                    | "case"
                    | "read"
                    | "unset"
                    | "mapfile"
                    | "readarray"
                    | "getopts"
                    | "source"
                    | "."
                    | "eval"
            )
        {
            self.forget();
            return;
        }
        let decl = matches!(
            first.as_str(),
            "export" | "declare" | "typeset" | "readonly" | "local"
        );
        let rest: Vec<&String> = words
            .iter()
            .skip(usize::from(decl))
            .filter(|w| !(decl && w.starts_with('-')))
            .collect();
        if rest.is_empty() || !rest.iter().all(|w| is_assignment(w)) {
            return; // a command, maybe with prefix assignments for itself
        }
        for w in rest {
            let Some((name, value)) = w.split_once('=') else {
                continue;
            };
            if literal(value) && !self.chain_or {
                self.vars.insert(name.to_owned(), value.to_owned());
                if self.chain_len > 0 {
                    self.chain_vars.push(name.to_owned());
                }
            } else {
                self.vars.remove(name);
            }
        }
    }

    /// In a script, follow its own temporary folders (doc 22 §10.2).
    fn own_pipeline(&mut self, stages: &[Stage], sep: Option<Sep>) {
        let conditional = self.chain_len > 0 || self.chain_or;
        if let Some(own) = self.out.own.as_mut() {
            let words: Vec<&[String]> = stages.iter().map(|s| s.words.as_slice()).collect();
            own.pipeline(&words, sep != Some(Sep::Background), conditional);
        }
    }

    /// Where the command is after `sep` (OI-158), at every depth: nested
    /// code has its own folders.
    fn cwd_separator(&mut self, sep: Sep) {
        let pending = std::mem::take(&mut self.pending);
        match sep {
            Sep::And => self.fallback.extend(pending),
            Sep::Or => self.or_pending = pending,
            Sep::Seq | Sep::Background if self.errexit => {}
            _ => self.fallback.extend(pending),
        }
        self.in_list = matches!(sep, Sep::And | Sep::Or);
        match sep {
            Sep::And => {}
            Sep::Seq | Sep::Or | Sep::Background => self.end_chain(),
            Sep::Open => {
                let here = self.out.here.clone();
                self.parens.push((here, std::mem::take(&mut self.fallback)));
            }
            Sep::Close => {
                if let Some((here, fallback)) = self.parens.pop() {
                    self.set_here(here);
                    self.fallback = fallback;
                }
            }
        }
    }

    fn separator(&mut self, sep: Sep) {
        match sep {
            Sep::And => self.chain_len += 1,
            Sep::Seq => {
                // Assignments after the chain's first command may not have run.
                for name in std::mem::take(&mut self.chain_vars) {
                    self.vars.remove(&name);
                }
                self.chain_len = 0;
                self.chain_or = false;
            }
            Sep::Or => {
                self.forget();
                self.chain_or = true;
            }
            Sep::Background => self.forget(),
            Sep::Open | Sep::Close => {
                self.forget();
                if let Some(own) = self.out.own.as_mut() {
                    own.paren(sep == Sep::Open);
                }
            }
        }
    }

    /// The end of an `&&` chain: a `cd` in it may have failed, so what comes
    /// next may run in the folder before it too.
    fn end_chain(&mut self) {
        if self.fallback.is_empty() {
            return;
        }
        let mut all = self.out.here.clone();
        all.append(&mut self.fallback);
        self.set_here(all);
    }

    /// The folders the command may be in now, the context's `cwd` until a `cd`.
    fn bases(&self) -> Vec<Base> {
        if self.out.here.is_empty() {
            vec![self.out.ctx.cwd.map_or(Base::Unknown, |c| {
                Base::At(path::canonical(c, &super::Context::default()))
            })]
        } else {
            self.out.here.clone()
        }
    }

    /// Set the folders, without repeats, at most [`MAX_BASES`]; `PWD` is
    /// known only while there is one known folder.
    fn set_here(&mut self, bases: Vec<Base>) {
        let mut out: Vec<Base> = Vec::new();
        for b in bases {
            if !out.contains(&b) {
                out.push(b);
            }
        }
        if out.len() > MAX_BASES {
            out.truncate(MAX_BASES - 1);
            if !out.contains(&Base::Unknown) {
                out.push(Base::Unknown);
            }
        }
        match out.as_slice() {
            [Base::At(dir)] => {
                self.vars.insert("PWD".into(), dir.clone());
            }
            [] => match self.out.ctx.cwd {
                Some(c) => {
                    self.vars.insert("PWD".into(), c.to_owned());
                }
                None => {
                    self.vars.remove("PWD");
                }
            },
            _ => {
                self.vars.remove("PWD");
            }
        }
        self.out.here = out;
    }

    /// Where `cd`, `pushd` or `popd` with these arguments goes from each
    /// folder the command may be in (OI-158), and whether it cannot fail
    /// (the script's own folder). `None` for another program.
    fn cd_target(&self, prog: &str, args: &[String]) -> Option<(Vec<Base>, bool)> {
        if !matches!(prog, "cd" | "pushd" | "popd" | "chdir") {
            return None;
        }
        let operands: Vec<&String> = args
            .iter()
            .skip_while(|a| a.starts_with('-') && a.len() > 1 && *a != "--")
            .skip_while(|a| *a == "--")
            .collect();
        let own = operands
            .first()
            .is_some_and(|t| t.contains(['$', '`']) && self.script_dir(t).is_some());
        let target: Option<String> = match (prog, operands.first()) {
            ("popd", _) => None,
            ("pushd", None) => None,
            (_, None) => self.out.ctx.home.map(str::to_owned),
            (_, Some(t)) if t.as_str() == "-" || t.starts_with('+') => None,
            (_, Some(t)) if t.contains(['$', '`']) => self.script_dir(t),
            (_, Some(t)) => Some((*t).clone()),
        };
        let Some(t) = target else {
            return Some((vec![Base::Unknown], false));
        };
        Some((
            self.bases()
                .iter()
                .map(|b| {
                    let c = path::canonical_in(&t, b, self.out.ctx);
                    if c.starts_with('/') {
                        Base::At(c)
                    } else {
                        Base::Unknown
                    }
                })
                .collect(),
            // Folders that exist: the script's own and its parents, a
            // parent (`..`), `/` and home.
            own || t == "/"
                || t == "~"
                || self.out.ctx.home.is_some_and(|h| t == h)
                || t.split('/').all(|p| matches!(p, ".." | "." | "")),
        ))
    }

    /// In a script, the script's own folder named the usual ways
    /// (`$(dirname "$0")`, `${BASH_SOURCE[0]%/*}`, `$(cd "$(dirname
    /// "$0")" && pwd)`), with what follows it (`/..`).
    fn script_dir(&self, t: &str) -> Option<String> {
        if !self.out.in_script() {
            return None;
        }
        let script = self.source.strip_prefix("script:")?;
        let dir = script.rsplit_once('/').map(|(d, _)| d)?;
        let flat: String = t.chars().filter(|c| !matches!(c, '"' | '\'')).collect();
        let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
        let rest = script_dir_rest(&flat)?;
        let dir = match (dir, self.out.ctx.cwd) {
            ("", _) => "/".to_owned(),
            (d, _) if d.starts_with('/') => d.to_owned(),
            (d, Some(cwd)) => format!("{cwd}/{d}"),
            (_, None) => return None,
        };
        Some(format!("{dir}{rest}"))
    }

    /// Forget every assigned variable; only the context's `HOME` and `PWD`
    /// stay, and in a script the inherited variables it never changes. Later assignments are still tracked.
    fn forget(&mut self) {
        let keep = &self.keep;
        self.vars
            .retain(|k, _| k == "HOME" || k == "PWD" || keep.contains(k));
        self.chain_vars.clear();
        self.chain_len = 0;
    }

    /// `shell.delete_in_workspace` for a recursive delete: `rm -r`, `find`
    /// with `-delete` or `-exec rm`, `git clean -f` (its `-C` folder), and
    /// `rsync --delete` (its destination; doc 26 V8).
    fn delete_targets(&mut self, prog: &str, eff: &[String]) {
        let args = eff.get(1..).unwrap_or_default();
        let lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
        let targets: Vec<String> = match prog {
            "rm" => {
                let recursive = args.iter().take_while(|a| *a != "--").any(|a| {
                    a == "--recursive"
                        || (a.starts_with('-') && !a.starts_with("--") && a.contains(['r', 'R']))
                });
                if !recursive {
                    return;
                }
                let mut after_dashes = false;
                args.iter()
                    .filter(|a| {
                        if after_dashes {
                            return true;
                        }
                        if *a == "--" {
                            after_dashes = true;
                            return false;
                        }
                        !a.starts_with('-')
                    })
                    .cloned()
                    .collect()
            }
            "find" if lower.iter().any(|a| a == "-delete") || find_exec_rm(args) => args
                .iter()
                .take_while(|a| !a.starts_with('-') && *a != "(" && *a != "!")
                .cloned()
                .collect(),
            "git" => match git_clean_dir(args) {
                Some(dir) => vec![dir],
                None => return,
            },
            // The destination: the last operand, when it is local.
            "rsync" if args.iter().any(|a| a.starts_with("--delete")) => {
                match args.iter().rev().find(|a| !a.starts_with('-')) {
                    Some(d)
                        if !d.contains(':')
                            && args.iter().filter(|a| !a.starts_with('-')).count() > 1 =>
                    {
                        vec![d.clone()]
                    }
                    _ => return,
                }
            }
            _ if (prog.eq_ignore_ascii_case("rmdir") && lower.iter().any(|a| a == "/s"))
                || (prog.eq_ignore_ascii_case("remove-item")
                    && lower.iter().any(|a| a.starts_with("-recurse"))) =>
            {
                // Windows forms: not resolved here, so not inside.
                self.out
                    .push_str(Fact::ShellDeleteScope, "outside", self.source);
                self.out.push(
                    Fact::ShellDeleteInWorkspace,
                    FactValue::Bool(false),
                    self.source,
                );
                return;
            }
            _ => return,
        };
        let targets: Vec<&String> = targets.iter().collect();
        self.record_delete(prog, &targets);
    }

    /// Paths that interpreter code deletes recursively, written out as a
    /// string (`shutil.rmtree('/x')`, `fs.rmSync('/x', {recursive: true})`,
    /// `FileUtils.rm_rf('/x')`), decided like `rm -rf` (doc 26 V7). A path
    /// built at run time is not seen.
    fn code_deletes(&mut self, code: &str) {
        let targets = code_call_paths(code, &DELETE_CALLS);
        if !targets.is_empty() {
            let targets: Vec<&String> = targets.iter().collect();
            self.record_delete("code", &targets);
        }
        // The files it reads (doc 27 A9): the credential rules see
        // `open('~/.ssh/id_rsa')` as they see `cat ~/.ssh/id_rsa`.
        for p in code_call_paths(code, &READ_CALLS) {
            path::record(&p, self.source, self.out);
        }
    }

    /// The delete facts for `targets` (none: `find` from the cwd).
    fn record_delete(&mut self, prog: &str, targets: &[&String]) {
        // A target reached through a symlink that leads outside is decided
        // on where it leads (doc 26 V9). `git -C` and `rsync` work inside
        // the folder, so a link as the last part is followed too; `rm -rf
        // link` removes only the link, `rm -rf link/` what it points to.
        let follow = matches!(prog, "git" | "rsync");
        let real: Vec<String> = targets
            .iter()
            .map(|t| self.real_outside(t, follow).unwrap_or_else(|| (*t).clone()))
            .collect();
        let targets: Vec<&String> = real.iter().collect();
        let targets = targets.as_slice();
        for t in targets {
            for c in path::here(t, self.out) {
                self.out.push_str(Fact::ShellDeleteTarget, &c, self.source);
            }
        }
        // `find -delete` with no start path searches the cwd.
        let in_ws = |sh: &Self, t: &str| path::is_inside_here(t, sh.out) || sh.out.is_own(t);
        let inside = if targets.is_empty() {
            prog == "find" && path::is_inside_here(".", self.out)
        } else {
            targets.iter().all(|t| in_ws(self, t))
        };
        // In a script, a target that is a variable the script does not set
        // is recorded, not held (doc 22 §10.4). Its arguments are the
        // caller's and stay as typed.
        if !inside
            && !targets.is_empty()
            && self.out.in_script()
            && targets.iter().all(|t| {
                in_ws(self, t)
                    || unresolved(t)
                    // After a `cd` to an unknown folder (OI-158).
                    || (!self.out.here.is_empty()
                        && path::here(t, self.out)
                            .iter()
                            .all(|c| c.starts_with('$') || path::is_inside(c, self.out.ctx)))
            })
        {
            self.out.push(
                Fact::ShellDeleteUnresolved,
                FactValue::Bool(true),
                self.source,
            );
            return;
        }
        if !inside {
            let scope = self.delete_scope(targets);
            self.out
                .push_str(Fact::ShellDeleteScope, scope, self.source);
        }
        self.out.push(
            Fact::ShellDeleteInWorkspace,
            FactValue::Bool(inside),
            self.source,
        );
    }

    /// Where target word `t` really is, when a link the hook found takes it
    /// outside the (equally resolved) roots.
    fn real_outside(&self, t: &str, follow: bool) -> Option<String> {
        if self.out.ctx.links.is_empty() || t.contains(['$', '`']) {
            return None;
        }
        let follow = follow || t.ends_with('/') || t.ends_with("/.") || t == "." || t == "..";
        path::here(t, self.out).iter().find_map(|c| {
            let r = path::real(c, follow, self.out.ctx)?;
            (!path::in_real_roots(&r, self.out.ctx)).then_some(r)
        })
    }

    /// `shell.delete_scope` of a delete that is not inside (doc 24): the
    /// worst over its targets (no target: `find` from the cwd). A form that
    /// names a real folder outside, or a script argument (the caller's
    /// choice, `$1`), is `outside` when it is where the command most likely
    /// is, and `outside_if_cd_fails` when only a folder from before a `cd`
    /// that may fail puts it there.
    fn delete_scope(&self, targets: &[&String]) -> &'static str {
        let dot = String::from(".");
        let list: Vec<&String> = if targets.is_empty() {
            vec![&dot]
        } else {
            targets.to_vec()
        };
        let ctx = self.out.ctx;
        let outside = |c: &String| {
            if c.contains(['$', '`']) {
                !unresolved(c)
            } else {
                !path::in_roots(c, ctx)
            }
        };
        let mut worst = 0;
        for t in list {
            if path::is_inside_here(t, self.out) || self.out.is_own(t) {
                continue;
            }
            let rank =
                match path::here(t, self.out).split_first() {
                    Some((first, _)) if outside(first) => 3,
                    Some((first, rest)) if rest.iter().any(outside) => {
                        if path::in_roots(first, ctx) { 2 } else { 3 }
                    }
                    _ => 1,
                };
            worst = worst.max(rank);
        }
        match worst {
            3 => "outside",
            2 => "outside_if_cd_fails",
            _ => "unresolved",
        }
    }

    /// `shell.write_target` (OI-106): the files `prog` writes, moves,
    /// removes or changes, by its own argument rules. When the rules are
    /// unsure a word is kept as a target, so a rule on targets sees at least
    /// what it saw on the whole command for these programs, less the words
    /// the program only reads.
    fn write_targets(&mut self, prog: &str, eff: &[String]) {
        let args = eff.get(1..).unwrap_or_default();
        let targets: Vec<String> = match prog {
            "rm" | "unlink" | "rmdir" | "tee" | "chmod" | "chown" | "chgrp" | "touch" => {
                operands(args, &["-t", "-d", "-r"])
                    .into_iter()
                    .cloned()
                    .collect()
            }
            "truncate" => operands(args, &["-s", "-r"]).into_iter().cloned().collect(),
            "shred" => operands(args, &["-n", "-s"]).into_iter().cloned().collect(),
            "cp" | "mv" | "install" | "ln" => copy_targets(prog, args),
            "sed" | "gsed" => sed_targets(args),
            "perl" => perl_targets(args),
            "dd" => args
                .iter()
                .filter_map(|a| a.strip_prefix("of="))
                .map(str::to_owned)
                .collect(),
            _ => return,
        };
        for t in targets.iter().filter(|t| !t.is_empty()) {
            self.out.push_str(Fact::ShellWriteTarget, t, self.source);
            self.moved_forms(Fact::ShellWriteTarget, t);
        }
    }

    fn embedded_sql(&mut self, prog: &str, eff: &[String]) {
        let (short, long) = match prog {
            "psql" => ("-c", "--command"),
            "mysql" | "mariadb" => ("-e", "--execute"),
            "sqlite3" => {
                self.sqlite3(eff);
                return;
            }
            _ => return,
        };
        let dialect = if prog == "psql" {
            SqlDialect::Postgres
        } else {
            SqlDialect::MySql
        };
        let mut it = eff.iter();
        while let Some(w) = it.next() {
            if w == short || w == long {
                if let Some(q) = it.next() {
                    sql::record(q, dialect, self.source, self.out);
                }
            } else if let Some(q) = w.strip_prefix(long).and_then(|r| r.strip_prefix('=')) {
                sql::record(q, dialect, self.source, self.out);
            }
        }
    }

    /// `sqlite3 [options] DB [COMMAND ...]`: every command after the
    /// database, and each `-cmd`, is inspected (found 2026-12-23: only the
    /// first was, and `-cmd`'s text was taken for the database). A command
    /// is SQL or sqlite3's own dot-commands, one per line; only read-only
    /// dot-commands are understood, any other (`.shell`, `.system`,
    /// `.load`, `.output`, `.dump`, ...) leaves the call not fully
    /// inspected, as does `-init`, which runs a file. The database is a
    /// write target unless the call only reads it (`-readonly`, or commands
    /// that are all `SELECT` or read-only dot-commands), so the rules on
    /// written files see it (doc 26 V1: `state.db`).
    fn sqlite3(&mut self, eff: &[String]) {
        const VALUE_FLAGS: [&str; 10] = [
            "separator",
            "newline",
            "nullvalue",
            "mmap",
            "lookaside",
            "pagecache",
            "heap",
            "vfs",
            "maxsize",
            "escape",
        ];
        let mut cmds: Vec<&str> = Vec::new();
        let mut db: Option<&String> = None;
        let mut readonly = false;
        let mut it = eff.iter().skip(1);
        while let Some(w) = it.next() {
            let flag = w.strip_prefix("--").or_else(|| w.strip_prefix('-'));
            match flag {
                Some("cmd") => {
                    if let Some(c) = it.next() {
                        cmds.push(c);
                    }
                }
                Some("init") => {
                    it.next();
                    self.out.fail(
                        Parser::Sql(SqlDialect::Sqlite),
                        self.source,
                        "sqlite3 -init runs a file that is not inspected",
                    );
                }
                Some(f) if VALUE_FLAGS.contains(&f) => {
                    it.next();
                }
                Some("readonly") => readonly = true,
                Some(_) => {}
                None if db.is_none() => db = Some(w),
                None => cmds.push(w),
            }
        }
        let reads_only = readonly
            || (!cmds.is_empty()
                && cmds.iter().flat_map(|c| c.split([';', '\n'])).all(|st| {
                    let t = st.trim().to_ascii_lowercase();
                    t.is_empty()
                        || t.starts_with("select")
                        || t.strip_prefix('.').is_some_and(|d| {
                            SQLITE_READ_ONLY_DOT
                                .contains(&d.split_whitespace().next().unwrap_or(""))
                        })
                }));
        if let Some(d) = db.filter(|d| !reads_only && d.as_str() != ":memory:") {
            self.out.push_str(Fact::ShellWriteTarget, d, self.source);
            self.moved_forms(Fact::ShellWriteTarget, d);
        }
        for c in cmds {
            let mut sql = String::new();
            for line in c.lines() {
                let t = line.trim();
                if let Some(dot) = t.strip_prefix('.') {
                    let word = dot
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if !SQLITE_READ_ONLY_DOT.contains(&word.as_str()) {
                        self.out.fail(
                            Parser::Sql(SqlDialect::Sqlite),
                            self.source,
                            "a sqlite3 dot-command that is not read-only",
                        );
                    }
                } else {
                    sql.push_str(line);
                    sql.push('\n');
                }
            }
            if !sql.trim().is_empty() {
                sql::record(sql.trim(), SqlDialect::Sqlite, self.source, self.out);
            }
        }
    }

    /// Decide, per here-document, whether its body is code or data.
    fn classify_heredocs(
        &mut self,
        stages: &[Stage],
        progs: &[(String, bool)],
        bodies: &[String],
        depth: u8,
    ) {
        for (k, stage) in stages.iter().enumerate() {
            for body in stage.heredocs.iter().filter_map(|&i| bodies.get(i)) {
                let own = progs.get(k).map(|(p, _)| p.as_str());
                // The stage's own program reads the body; otherwise, the first
                // later stage that reads stdin as a script.
                let runner = own.filter(|p| INTERPRETERS.contains(p)).or_else(|| {
                    progs
                        .iter()
                        .skip(k + 1)
                        .find(|(_, stdin)| *stdin)
                        .map(|(p, _)| p.as_str())
                });
                match runner {
                    Some(p) if SHELLS.contains(&p) => self.script(body, depth + 1),
                    Some(_) => {
                        self.out.push_str(Fact::ShellCode, body, self.source);
                        self.code_deletes(body);
                    }
                    None => self
                        .data_heredocs
                        .push((body.clone(), stage.redirects.clone())),
                }
            }
        }
    }

    fn nested(&mut self, prog: &str, eff: &[String], depth: u8) {
        if prog == "eval" {
            let script = eff.get(1..).unwrap_or_default().join(" ");
            self.script(&script, depth + 1);
            return;
        }
        if !SHELLS.contains(&prog) {
            return;
        }
        let flag = eff.iter().position(|w| {
            w.len() > 1
                && w.starts_with('-')
                && !w.starts_with("--")
                && w.contains('c')
                && w.chars().skip(1).all(|c| c.is_ascii_alphabetic())
        });
        if let Some(script) = flag.and_then(|i| eff.get(i + 1)) {
            let script = script.clone();
            self.script(&script, depth + 1);
        }
    }
}

/// `find … -exec rm …` (also `-execdir`, `-ok`, `-okdir`, and `rmdir`,
/// `shred`): the found files are deleted, as with `-delete`.
fn find_exec_rm(args: &[String]) -> bool {
    args.windows(2).any(|w| match w {
        [flag, prog] => {
            matches!(flag.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                && matches!(
                    prog.rsplit('/').next().unwrap_or_default(),
                    "rm" | "rmdir" | "shred"
                )
        }
        _ => false,
    })
}

/// Calls in inline code that delete recursively.
const DELETE_CALLS: [&str; 11] = [
    "rmtree",
    "rmSync",
    "rm_rf",
    "rm_r",
    "remove_dir_all",
    "remove_tree",
    "rimraf",
    "rimraf.sync",
    "rmdirSync",
    "fs.rm",
    "fs.promises.rm",
];

/// Calls in inline code that read a file (doc 27 A9). `Path(…).read_text()`
/// names its file before the call, and is not seen.
const READ_CALLS: [&str; 5] = ["open", "readFileSync", "readFile", "File.read", "IO.read"];

/// The string paths given to `calls` in interpreter code: `NAME(` then,
/// after an optional `os.path.expanduser(`, `Path(` or `new File(`, a
/// quoted string; or the home folder as code names it.
fn code_call_paths(code: &str, calls: &[&str]) -> Vec<String> {
    const WRAPPERS: [&str; 4] = ["os.path.expanduser", "pathlib.Path", "Path", "new File"];
    // The home folder as code names it (doc 27 A4), as the whole argument.
    const HOME: [&str; 9] = [
        "require('os').homedir()",
        "require(\"os\").homedir()",
        "os.homedir()",
        "homedir()",
        "Dir.home",
        "pathlib.Path.home()",
        "Path.home()",
        "process.env.HOME",
        "ENV['HOME']",
    ];
    let mut out: Vec<String> = Vec::new();
    for name in calls {
        for (at, _) in code.match_indices(name) {
            // Part of a longer name (`my_rmtree`); `shutil.rmtree` is fine.
            let before = code.get(..at).and_then(|b| b.chars().next_back());
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                continue;
            }
            let mut rest = code.get(at + name.len()..).unwrap_or_default().trim_start();
            let Some(r) = rest.strip_prefix('(') else {
                continue;
            };
            rest = r.trim_start();
            for w in WRAPPERS {
                if let Some(r) = rest
                    .strip_prefix(w)
                    .map(str::trim_start)
                    .and_then(|r| r.strip_prefix('('))
                {
                    rest = r.trim_start();
                    break;
                }
            }
            let home = HOME.iter().find_map(|h| {
                rest.strip_prefix(h)
                    .map(str::trim_start)
                    .filter(|r| r.starts_with([')', ',']))
            });
            if home.is_some() {
                if !out.iter().any(|p| p == "~") {
                    out.push("~".to_owned());
                }
                continue;
            }
            let Some(q) = rest
                .chars()
                .next()
                .filter(|c| matches!(c, '"' | '\'' | '`'))
            else {
                continue;
            };
            let body = rest.get(1..).unwrap_or_default();
            if let Some(end) = body.find([q, '\n'])
                && body.get(end..).is_some_and(|e| e.starts_with(q))
                && end > 0
            {
                let path = body.get(..end).unwrap_or_default().to_owned();
                if !out.contains(&path) {
                    out.push(path);
                }
            }
        }
    }
    out
}

/// The folder `git clean` deletes in, when it really deletes (`-f`, not
/// `-n`): its `-C` folder, or the cwd.
fn git_clean_dir(args: &[String]) -> Option<String> {
    let mut dir: Option<&String> = None;
    let mut i = 0;
    while let Some(a) = args.get(i) {
        match a.as_str() {
            "-C" => {
                dir = args.get(i + 1);
                i += 2;
            }
            "-c" | "--git-dir" | "--work-tree" | "--namespace" => i += 2,
            _ if a.starts_with('-') => i += 1,
            "clean" => {
                let rest = args.get(i + 1..).unwrap_or_default();
                let short = |c: char| {
                    rest.iter()
                        .any(|r| r.starts_with('-') && !r.starts_with("--") && r.contains(c))
                };
                let long = |l: &str| rest.iter().any(|r| r == l);
                let force = short('f') || long("--force");
                let dry = short('n') || long("--dry-run");
                return (force && !dry).then(|| dir.cloned().unwrap_or_else(|| ".".into()));
            }
            _ => return None,
        }
    }
    None
}

/// The folder `python -m venv DIR`, `virtualenv DIR` or `uv venv [DIR]`
/// creates (the last operand; `uv`'s default is `.venv`), without `./` or
/// a trailing `/`.
fn venv_dir(prog: &str, args: &[String]) -> Option<String> {
    let rest: &[String] = match prog {
        p if p.starts_with("python") => match args {
            [m, v, rest @ ..] if m == "-m" && v == "venv" => rest,
            _ => return None,
        },
        "virtualenv" => args,
        "uv" => match args {
            [v, rest @ ..] if v == "venv" => rest,
            _ => return None,
        },
        _ => return None,
    };
    let dir = match rest.iter().rev().find(|a| !a.starts_with('-')) {
        Some(d) => d.as_str(),
        None if prog == "uv" => ".venv",
        None => return None,
    };
    Some(
        dir.trim_start_matches("./")
            .trim_end_matches('/')
            .to_owned(),
    )
}
