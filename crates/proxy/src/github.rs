//! GitHub's own hosts in CI network mode (doc 16 §11): which hosts are
//! decrypted, which repository a request names, the `Authorization` swap,
//! the refs a push updates, and the job's secret values in what is sent.
//!
//! Everything here is pure: bytes and strings in, answers out. The proxy
//! turns the answers into facts for the engine (the engine cannot compare
//! two values itself, as for `net.sni_mismatch`).

use aho_corasick::AhoCorasick;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// The hosts the proxy decrypts. Every other host is tunnelled.
pub const HOSTS: [&str; 4] = [
    "github.com",
    "api.github.com",
    "uploads.github.com",
    "codeload.github.com",
];

/// Whether `host` (an SNI or `Host`, any case, an optional port) is one of
/// [`HOSTS`].
#[must_use]
pub fn is_github(host: &str) -> bool {
    let host = host.split(':').next().unwrap_or_default();
    HOSTS.iter().any(|h| h.eq_ignore_ascii_case(host))
}

/// A repository, lowercase (GitHub's names are case-insensitive).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repo {
    /// Owner (user or organisation).
    pub owner: String,
    /// Name, without `.git`.
    pub name: String,
}

impl Repo {
    /// `owner/name`, as `GITHUB_REPOSITORY` gives it.
    #[must_use]
    pub fn parse(full: &str) -> Option<Self> {
        let (owner, name) = full.split_once('/')?;
        Self::of(owner, name)
    }

    fn of(owner: &str, name: &str) -> Option<Self> {
        let name = name.strip_suffix(".git").unwrap_or(name);
        let ok = |s: &str| {
            !s.is_empty()
                && s.len() <= 100
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                && s != "."
                && s != ".."
        };
        (ok(owner) && ok(name)).then(|| Self {
            owner: owner.to_ascii_lowercase(),
            name: name.to_ascii_lowercase(),
        })
    }
}

/// The first segments of a `github.com` path that are not an owner.
/// A request to one of these names no repository.
const NOT_OWNERS: [&str; 18] = [
    "login",
    "logout",
    "session",
    "sessions",
    "settings",
    "orgs",
    "organizations",
    "new",
    "notifications",
    "marketplace",
    "apps",
    "features",
    "search",
    "topics",
    "users",
    "gist",
    "codespaces",
    "sponsors",
];

/// The repository a request names, if any. `path` is the request target
/// (query allowed, dropped here).
///
/// - `api.github.com`: `/repos/{owner}/{repo}/…`
/// - `uploads.github.com`: `/repos/{owner}/{repo}/releases/…`
/// - `github.com`, `codeload.github.com`: `/{owner}/{repo}[.git]/…`
#[must_use]
pub fn repo_of(host: &str, path: &str) -> Option<Repo> {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let mut segs = path.split('/').filter(|s| !s.is_empty());
    let host = host
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match host.as_str() {
        "api.github.com" | "uploads.github.com" => {
            if segs.next()? != "repos" {
                return None;
            }
            Repo::of(segs.next()?, segs.next()?)
        }
        "github.com" | "codeload.github.com" => {
            let owner = segs.next()?;
            if NOT_OWNERS.iter().any(|n| n.eq_ignore_ascii_case(owner)) {
                return None;
            }
            Repo::of(owner, segs.next()?)
        }
        _ => None,
    }
}

/// What a request's `Authorization` carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Auth {
    /// No `Authorization`.
    None,
    /// The job's placeholder, as a token or as a Basic password.
    Placeholder,
    /// The job's real token itself: sent by a step that was given it, such
    /// as `actions/github-script` (doc 16 §12.4 D1). Decided like the
    /// placeholder, and forwarded as it came.
    Job,
    /// Anything else: a credential the agent brought.
    Foreign,
}

impl Auth {
    /// The fact value (`http.auth`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Placeholder => "placeholder",
            Self::Job => "job",
            Self::Foreign => "foreign",
        }
    }
}

/// How `value` (an `Authorization` header) relates to the placeholder,
/// and the value to send upstream: the real token in the placeholder's
/// place, or `None` when nothing is swapped.
///
/// The placeholder is accepted as `token X`, `Bearer X`, and as the
/// password of `Basic` (`x-access-token:X`, git's form; any user name);
/// the real token in the same forms is the job's own (`Auth::Job`).
#[must_use]
pub fn swap(value: Option<&str>, placeholder: &str, real: &str) -> (Auth, Option<String>) {
    let Some(value) = value.map(str::trim) else {
        return (Auth::None, None);
    };
    let (scheme, rest) = value.split_once(' ').unwrap_or((value, ""));
    let rest = rest.trim();
    if scheme.eq_ignore_ascii_case("token") || scheme.eq_ignore_ascii_case("bearer") {
        if rest == placeholder {
            return (Auth::Placeholder, Some(format!("{scheme} {real}")));
        }
        if !real.is_empty() && rest == real {
            return (Auth::Job, None);
        }
        return (Auth::Foreign, None);
    }
    if scheme.eq_ignore_ascii_case("basic") {
        let plain = STANDARD
            .decode(rest)
            .ok()
            .and_then(|b| String::from_utf8(b).ok());
        if let Some((user, pass)) = plain.as_deref().and_then(|p| p.split_once(':'))
            && pass == placeholder
        {
            let swapped = STANDARD.encode(format!("{user}:{real}"));
            return (Auth::Placeholder, Some(format!("{scheme} {swapped}")));
        }
        if let Some((_, pass)) = plain.as_deref().and_then(|p| p.split_once(':'))
            && !real.is_empty()
            && pass == real
        {
            return (Auth::Job, None);
        }
    }
    (Auth::Foreign, None)
}

/// One ref a push updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefUpdate {
    /// The old object id (all zeros: the ref is created).
    pub old: String,
    /// The new object id (all zeros: the ref is deleted).
    pub new: String,
    /// `refs/heads/…`, `refs/tags/…`.
    pub name: String,
}

impl RefUpdate {
    /// Whether the update deletes the ref.
    #[must_use]
    pub fn deletes(&self) -> bool {
        self.new.bytes().all(|b| b == b'0')
    }
}

/// What reading the start of a `git-receive-pack` body gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Push {
    /// More bytes are needed.
    Incomplete,
    /// The commands, and where the pack starts in the bytes read.
    Commands(Vec<RefUpdate>, usize),
    /// Not a push this reader understands: refused.
    Bad,
}

/// The most bytes of commands read before the pack (a push updating
/// thousands of refs is not an agent's).
pub const MAX_COMMANDS: usize = 1 << 20;

/// Read the commands of a `git-receive-pack` request body (git's
/// pack-protocol: from a shallow clone first `shallow <oid>` lines, then
/// pkt-lines `<old> <new> <ref>`, the first with capabilities after a NUL,
/// then a flush `0000`; push options, if any, follow the flush and end in
/// another flush; then the pack).
#[must_use]
pub fn push_commands(body: &[u8]) -> Push {
    let mut at = 0;
    let mut cmds = Vec::new();
    let mut options = false;
    loop {
        if at > MAX_COMMANDS {
            return Push::Bad;
        }
        let Some(head) = body.get(at..at + 4) else {
            return Push::Incomplete;
        };
        let Some(len) = std::str::from_utf8(head)
            .ok()
            .and_then(|h| usize::from_str_radix(h, 16).ok())
        else {
            return Push::Bad;
        };
        if len == 0 {
            at += 4;
            let caps_options = options;
            if caps_options || !wants_options(&cmds) {
                return if cmds.is_empty() {
                    Push::Bad
                } else {
                    Push::Commands(cmds.into_iter().map(|(c, _)| c).collect(), at)
                };
            }
            options = true;
            continue;
        }
        if len < 4 {
            return Push::Bad;
        }
        let Some(line) = body.get(at + 4..at + len) else {
            return Push::Incomplete;
        };
        at += len;
        if options {
            continue;
        }
        let (cmd, caps) = match line.iter().position(|&b| b == 0) {
            Some(i) => (&line[..i], Some(&line[i + 1..])),
            None => (line, None),
        };
        let Ok(cmd) = std::str::from_utf8(cmd) else {
            return Push::Bad;
        };
        let oid = |s: &str| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit());
        // `shallow <oid>`, only before the first command and without
        // capabilities: actions/checkout's clone is shallow, so every push
        // from a job starts so (ci-demo run 52265822654).
        if cmds.is_empty()
            && caps.is_none()
            && let Some(o) = cmd.trim_end_matches('\n').strip_prefix("shallow ")
        {
            if !oid(o) {
                return Push::Bad;
            }
            continue;
        }
        let mut parts = cmd.trim_end_matches('\n').splitn(3, ' ');
        let (Some(old), Some(new), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
            return Push::Bad;
        };
        if !oid(old) || !oid(new) || !name.starts_with("refs/") {
            return Push::Bad;
        }
        let push_options =
            caps.is_some_and(|c| c.split(|&b| b == b' ').any(|w| w == b"push-options"));
        cmds.push((
            RefUpdate {
                old: old.to_owned(),
                new: new.to_owned(),
                name: name.to_owned(),
            },
            push_options,
        ));
    }
}

fn wants_options(cmds: &[(RefUpdate, bool)]) -> bool {
    cmds.first().is_some_and(|(_, o)| *o)
}

/// The shortest secret value matched: shorter ones would match by chance.
pub const MIN_SECRET: usize = 8;

/// The job's secret values, searched for in what is sent to GitHub: plain,
/// base64 and base64 twice (tj-actions/changed-files, 2025), at any
/// alignment. Never logged, never in a fact: a match says only that one
/// was found.
pub struct Secrets {
    ac: Option<AhoCorasick>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secrets(..)")
    }
}

/// The base64 of `bytes` at each of the three alignments it can have inside
/// a longer encoded text, cut to the characters that depend on `bytes` only.
fn aligned(bytes: &[u8]) -> Vec<Vec<u8>> {
    (0..3)
        .filter_map(|skip| {
            let rest = bytes.get(skip..)?;
            let whole = rest.len() / 3 * 3;
            (whole >= 6).then(|| STANDARD.encode(&rest[..whole]).into_bytes())
        })
        .collect()
}

impl Secrets {
    /// The patterns for these values; values shorter than [`MIN_SECRET`]
    /// are left out.
    #[must_use]
    pub fn new<'a>(values: impl IntoIterator<Item = &'a str>) -> Self {
        let mut pats: Vec<Vec<u8>> = Vec::new();
        for v in values {
            let v = v.trim();
            if v.len() < MIN_SECRET {
                continue;
            }
            pats.push(v.as_bytes().to_vec());
            for once in aligned(v.as_bytes()) {
                pats.extend(aligned(&once));
                pats.push(once);
            }
        }
        pats.sort();
        pats.dedup();
        let ac = (!pats.is_empty())
            .then(|| AhoCorasick::new(&pats).ok())
            .flatten();
        Self { ac }
    }

    /// Whether there is nothing to look for.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ac.is_none()
    }

    /// Whether any value is in `bytes`. Also looks at `bytes` with JSON's
    /// escapes undone (`\/`, `\"`, `\uXXXX`), so a value with a slash or a
    /// quote in a JSON body is found.
    #[must_use]
    pub fn found(&self, bytes: &[u8]) -> bool {
        let Some(ac) = &self.ac else {
            return false;
        };
        if ac.is_match(bytes) {
            return true;
        }
        bytes.contains(&b'\\') && ac.is_match(&unescape_json(bytes))
    }
}

/// `bytes` with JSON string escapes undone, everything else kept.
fn unescape_json(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let c = bytes[i + 1];
            let simple = match c {
                b'"' | b'\\' | b'/' => Some(c),
                b'n' => Some(b'\n'),
                b't' => Some(b'\t'),
                b'r' => Some(b'\r'),
                b'b' => Some(8),
                b'f' => Some(12),
                _ => None,
            };
            if let Some(s) = simple {
                out.push(s);
                i += 2;
                continue;
            }
            if c == b'u'
                && let Some(ch) = bytes
                    .get(i + 2..i + 6)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .and_then(char::from_u32)
            {
                let mut buf = [0; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                i += 6;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// The most bytes a push's objects may inflate to; a larger push is refused
/// (doc 16 §11.3a: an agent's push is small, and every byte is searched).
pub const MAX_INFLATED: usize = 64 << 20;

/// What searching a pushed pack gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackScan {
    /// No secret value in any object.
    Clean,
    /// A secret value in an object (a blob, a commit message, a delta's
    /// inserted bytes).
    Secret,
    /// The objects inflate to more than [`MAX_INFLATED`].
    TooLarge,
    /// Not a pack this reader understands.
    Bad,
}

/// Search every object of a pack (git's pack format, version 2 or 3) for
/// the secret values. Delta objects are searched as they are: the bytes a
/// delta inserts are in it literally, so a value added by a commit is
/// found. `hash_len` is 20 (SHA-1) or 32 (SHA-256: `object-format=sha256`).
#[must_use]
pub fn scan_pack(pack: &[u8], secrets: &Secrets, hash_len: usize, limit: usize) -> PackScan {
    use miniz_oxide::inflate::stream::{InflateState, inflate};
    use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};

    let Some(head) = pack.get(..12) else {
        return PackScan::Bad;
    };
    if &head[..4] != b"PACK" || !matches!(head[4..8], [0, 0, 0, 2 | 3]) {
        return PackScan::Bad;
    }
    let count = u32::from_be_bytes([head[8], head[9], head[10], head[11]]);
    let mut at = 12;
    let mut total = 0usize;
    let mut out = Vec::new();
    for _ in 0..count {
        // Type and size: a varint, the type in bits 4..6 of the first byte.
        let Some(&first) = pack.get(at) else {
            return PackScan::Bad;
        };
        let kind = (first >> 4) & 7;
        let mut size = usize::from(first & 0x0F);
        let mut shift = 4;
        let mut byte = first;
        at += 1;
        while byte & 0x80 != 0 {
            let Some(&b) = pack.get(at) else {
                return PackScan::Bad;
            };
            if shift > 56 {
                return PackScan::Bad;
            }
            size |= usize::from(b & 0x7F) << shift;
            shift += 7;
            byte = b;
            at += 1;
        }
        match kind {
            1..=4 => {}
            // OFS_DELTA: a varint offset to its base.
            6 => loop {
                let Some(&b) = pack.get(at) else {
                    return PackScan::Bad;
                };
                at += 1;
                if b & 0x80 == 0 {
                    break;
                }
            },
            // REF_DELTA: its base's object id.
            7 => at += hash_len,
            _ => return PackScan::Bad,
        }
        total = total.saturating_add(size);
        if total > limit {
            return PackScan::TooLarge;
        }
        out.clear();
        out.resize(size, 0);
        let Some(input) = pack.get(at..) else {
            return PackScan::Bad;
        };
        let mut state = InflateState::new_boxed(DataFormat::Zlib);
        let r = inflate(&mut state, input, &mut out, MZFlush::Finish);
        match r.status {
            Ok(MZStatus::StreamEnd) if r.bytes_written == size => {}
            Ok(_) | Err(MZError::Buf) => return PackScan::Bad,
            Err(_) => return PackScan::Bad,
        }
        at += r.bytes_consumed;
        if secrets.found(&out) {
            return PackScan::Secret;
        }
    }
    PackScan::Clean
}

/// What the proxy knows about the job for [`classify`].
#[derive(Debug, Clone, Default)]
pub struct Job {
    /// The run's repository.
    pub repo: Option<Repo>,
    /// Its default branch (`main`), from the event.
    pub default_branch: String,
    /// The branches GitHub protects (OI-123 best), read at `ci init`.
    pub protected: Vec<String>,
}

impl Job {
    fn branch_token(&self, refname: &str) -> &'static str {
        if refname.starts_with("refs/tags/") {
            return "push_tag";
        }
        let branch = refname.strip_prefix("refs/heads/").unwrap_or(refname);
        if branch.eq_ignore_ascii_case(&self.default_branch) {
            "push_default"
        } else if self
            .protected
            .iter()
            .any(|p| p.eq_ignore_ascii_case(branch))
        {
            "push_protected"
        } else {
            "push_branch"
        }
    }
}

/// A request's method, host, path and (for writes the rules read) its JSON
/// body, as the proxy saw them.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// `GET`, `POST`, …
    pub method: &'a str,
    /// The host (SNI = `Host`).
    pub host: &'a str,
    /// The request target, query included.
    pub path: &'a str,
    /// The body when it was read (writes), else `None`.
    pub body: Option<&'a [u8]>,
}

fn is_write(method: &str) -> bool {
    !["GET", "HEAD", "OPTIONS"]
        .iter()
        .any(|m| m.eq_ignore_ascii_case(method))
}

/// Paths under `/repos/{owner}/{repo}/` that administer the repository.
const ADMIN: [&str; 11] = [
    "actions/secrets",
    "actions/variables",
    "actions/permissions",
    "actions/runners",
    "environments",
    "keys",
    "hooks",
    "collaborators",
    "invitations",
    "rulesets",
    "dependabot/secrets",
];

/// GraphQL mutations refused by name: they create where the rules cannot
/// see (a mutation's target is an opaque node id, OI-127).
const GRAPHQL_REFUSED: [(&str, &str); 6] = [
    ("createRepository", "create_repo"),
    ("cloneTemplateRepository", "create_repo"),
    ("forkRepository", "fork"),
    ("enablePullRequestAutoMerge", "merge"),
    ("mergePullRequest", "merge"),
    ("mergeBranch", "merge"),
];

fn json_str<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(serde_json::Value::as_str)
}

/// What a request to GitHub's hosts is, for the rules (`github.request`).
/// Pushes are classified from their commands ([`push_commands`]); a write
/// whose body the proxy needs and cannot parse is `unscanned`.
#[must_use]
pub fn classify(req: &Request<'_>, job: &Job, pushes: Option<&[RefUpdate]>) -> Vec<&'static str> {
    let mut out = Vec::new();
    let path = req.path.split(['?', '#']).next().unwrap_or_default();
    let repo = repo_of(req.host, req.path);
    let this = repo.is_some() && repo == job.repo;
    let host = req
        .host
        .split(':')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();

    if path.ends_with("/git-receive-pack") {
        if !this {
            out.push("write_other_repo");
            return out;
        }
        match pushes {
            Some(cmds) => out.extend(cmds.iter().map(|c| job.branch_token(&c.name))),
            None => out.push("unscanned"),
        }
        out.sort_unstable();
        out.dedup();
        return out;
    }
    if !is_write(req.method) || path.ends_with("/git-upload-pack") {
        return out;
    }
    // A write. Elsewhere than this repository:
    if host == "api.github.com" && path == "/graphql" {
        let Some(body) = req
            .body
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
        else {
            out.push("unscanned");
            return out;
        };
        let query = json_str(&body, "query").unwrap_or_default();
        for (name, token) in GRAPHQL_REFUSED {
            if query.contains(name) {
                out.push(token);
            }
        }
        if out.is_empty() {
            out.push("write");
        }
        out.sort_unstable();
        out.dedup();
        return out;
    }
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if repo.is_none() {
        out.push(match segs.first().copied() {
            Some("gists") => "create_gist",
            Some("user") if segs.get(1) == Some(&"repos") => "create_repo",
            Some("orgs") if segs.get(2) == Some(&"repos") => "create_repo",
            _ => "write_other_repo",
        });
        return out;
    }
    if !this {
        out.push("write_other_repo");
        return out;
    }
    // This repository: /repos/{o}/{r}/<rest> on the API.
    let rest = if host == "api.github.com" || host == "uploads.github.com" {
        segs.get(3..).unwrap_or_default().join("/")
    } else {
        segs.get(2..).unwrap_or_default().join("/")
    };
    let body = req
        .body
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok());
    let token = if rest.is_empty() {
        // PATCH (settings) or DELETE of the repository itself.
        "repo_admin"
    } else if ADMIN
        .iter()
        .any(|a| rest == *a || rest.starts_with(&format!("{a}/")))
        || (rest.starts_with("branches/") && rest.contains("/protection"))
    {
        "repo_admin"
    } else if rest == "forks" {
        "fork"
    } else if rest == "merges"
        || (rest.starts_with("pulls/")
            && (rest.ends_with("/merge") || rest.ends_with("/auto-merge")))
    {
        "merge"
    } else if let Some(r) = rest.strip_prefix("git/refs/") {
        // Updating or deleting a ref through the API: as a push.
        job.branch_token(&format!("refs/{r}"))
    } else if rest == "git/refs" {
        match body.as_ref().and_then(|b| json_str(b, "ref")) {
            Some(r) => job.branch_token(r),
            None => "unscanned",
        }
    } else if rest.starts_with("contents/") {
        // No `branch`: the default branch.
        let b = body.as_ref().and_then(|b| json_str(b, "branch"));
        match (b, &body) {
            (_, None) => "unscanned",
            (Some(b), _) => job.branch_token(&format!("refs/heads/{b}")),
            (None, _) => "push_default",
        }
    } else if rest == "releases" || rest.starts_with("tags") {
        "push_tag"
    } else {
        "write"
    };
    out.push(token);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO: &str = "0000000000000000000000000000000000000000";
    const A: &str = "1111111111111111111111111111111111111111";
    const B: &str = "2222222222222222222222222222222222222222";

    fn pkt(s: &str) -> String {
        format!("{:04x}{s}", s.len() + 4)
    }

    #[test]
    fn hosts_are_exact_names() {
        for h in [
            "github.com",
            "API.GitHub.com",
            "uploads.github.com:443",
            "codeload.github.com",
        ] {
            assert!(is_github(h), "{h}");
        }
        for h in [
            "gist.github.com",
            "evilgithub.com",
            "github.com.evil.example",
            "raw.githubusercontent.com",
            "",
        ] {
            assert!(!is_github(h), "{h}");
        }
    }

    #[test]
    fn the_repository_a_path_names() {
        let r = |o: &str, n: &str| {
            Some(Repo {
                owner: o.into(),
                name: n.into(),
            })
        };
        assert_eq!(
            repo_of(
                "api.github.com",
                "/repos/Clampd/Clampd/issues/1/comments?x=1"
            ),
            r("clampd", "clampd")
        );
        assert_eq!(
            repo_of("uploads.github.com", "/repos/o/r/releases/1/assets"),
            r("o", "r")
        );
        assert_eq!(
            repo_of("github.com", "/o/r.git/git-receive-pack"),
            r("o", "r")
        );
        assert_eq!(
            repo_of("github.com", "/o/r/info/refs?service=git-upload-pack"),
            r("o", "r")
        );
        assert_eq!(
            repo_of("codeload.github.com", "/o/r/tar.gz/main"),
            r("o", "r")
        );
        for (h, p) in [
            ("api.github.com", "/user/repos"),
            ("api.github.com", "/gists"),
            ("api.github.com", "/repos/o"),
            ("api.github.com", "/repos/o/.."),
            ("github.com", "/login/oauth/access_token"),
            ("github.com", "/settings/tokens"),
            ("github.com", "/o"),
            ("example.com", "/repos/o/r"),
        ] {
            assert_eq!(repo_of(h, p), None, "{h}{p}");
        }
        assert_eq!(Repo::parse("Clampd/clampd.git"), r("clampd", "clampd"));
        assert_eq!(Repo::parse("nope"), None);
    }

    #[test]
    fn the_placeholder_is_swapped_and_nothing_else() {
        const P: &str = "clampd_placeholder_0123456789abcdef0123456789abcdef";
        const R: &str = "ghs_EXAMPLEEXAMPLEEXAMPLE";
        assert_eq!(swap(None, P, R), (Auth::None, None));
        assert_eq!(
            swap(Some(&format!("token {P}")), P, R),
            (Auth::Placeholder, Some(format!("token {R}")))
        );
        assert_eq!(
            swap(Some(&format!("Bearer {P}")), P, R),
            (Auth::Placeholder, Some(format!("Bearer {R}")))
        );
        let basic = STANDARD.encode(format!("x-access-token:{P}"));
        let (a, v) = swap(Some(&format!("Basic {basic}")), P, R);
        assert_eq!(a, Auth::Placeholder);
        assert_eq!(
            v.unwrap(),
            format!("Basic {}", STANDARD.encode(format!("x-access-token:{R}")))
        );
        // The job's own token passes as it came (D1).
        assert_eq!(swap(Some(&format!("token {R}")), P, R), (Auth::Job, None));
        assert_eq!(swap(Some(&format!("Bearer {R}")), P, R), (Auth::Job, None));
        let job = STANDARD.encode(format!("x-access-token:{R}"));
        assert_eq!(swap(Some(&format!("Basic {job}")), P, R), (Auth::Job, None));
        assert_eq!(swap(Some("token "), P, ""), (Auth::Foreign, None));
        for other in [
            format!("token {R}x"),
            "token ghp_EXAMPLEEXAMPLE".to_owned(),
            format!("token {P}x"),
            format!("Basic {}", STANDARD.encode("x-access-token:ghp_EXAMPLE")),
            format!("Basic {}", STANDARD.encode(P)),
            "Basic !!!".to_owned(),
            "Digest abc".to_owned(),
            String::new(),
        ] {
            assert_eq!(swap(Some(&other), P, R), (Auth::Foreign, None), "{other}");
        }
    }

    #[test]
    fn push_commands_are_read_before_the_pack() {
        let body = format!(
            "{}{}0000PACK....",
            pkt(&format!(
                "{A} {B} refs/heads/main\0 report-status side-band-64k\n"
            )),
            pkt(&format!("{ZERO} {B} refs/tags/v1\n"))
        );
        let Push::Commands(cmds, at) = push_commands(body.as_bytes()) else {
            panic!("{body}")
        };
        assert_eq!(&body.as_bytes()[at..], b"PACK....");
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0].name, "refs/heads/main");
        assert_eq!(cmds[1].name, "refs/tags/v1");
        let del = format!(
            "{}0000",
            pkt(&format!("{A} {ZERO} refs/heads/x\0report-status\n"))
        );
        let Push::Commands(cmds, _) = push_commands(del.as_bytes()) else {
            panic!()
        };
        assert!(cmds[0].deletes());
        // Push options after the first flush.
        let opts = format!(
            "{}0000{}0000PACK",
            pkt(&format!(
                "{A} {B} refs/heads/f\0push-options report-status\n"
            )),
            pkt("ci.skip")
        );
        let Push::Commands(cmds, at) = push_commands(opts.as_bytes()) else {
            panic!()
        };
        assert_eq!((cmds.len(), &opts.as_bytes()[at..]), (1, &b"PACK"[..]));
        // From a shallow clone (git 2.50, captured): `shallow` lines first.
        let shallow = format!(
            "{}{}0000PACK",
            pkt(&format!("shallow {A}\n")),
            pkt(&format!(
                "{ZERO} {B} refs/heads/demo\0 report-status-v2 side-band-64k\n"
            ))
        );
        let Push::Commands(cmds, at) = push_commands(shallow.as_bytes()) else {
            panic!("{shallow}")
        };
        assert_eq!((cmds.len(), &shallow.as_bytes()[at..]), (1, &b"PACK"[..]));
        assert_eq!(cmds[0].name, "refs/heads/demo");
        // Partial input waits; garbage is refused.
        assert_eq!(push_commands(&body.as_bytes()[..30]), Push::Incomplete);
        assert_eq!(push_commands(b"00"), Push::Incomplete);
        for bad in [
            "zzzz".to_owned(),
            "0000".to_owned(),
            "0002".to_owned(),
            pkt("hello world\n") + "0000",
            pkt(&format!("{A} {B} heads/main\n")) + "0000",
            pkt(&format!("{A} xyz refs/heads/main\n")) + "0000",
            // Only shallow lines, a bad one, or one after a command.
            pkt(&format!("shallow {A}\n")) + "0000",
            pkt("shallow xyz\n") + &pkt(&format!("{A} {B} refs/heads/m\n")) + "0000",
            pkt(&format!("{A} {B} refs/heads/m\0report-status\n"))
                + &pkt(&format!("shallow {A}\n"))
                + "0000",
        ] {
            assert_eq!(push_commands(bad.as_bytes()), Push::Bad, "{bad}");
        }
    }

    #[test]
    fn a_secret_is_found_plain_in_base64_and_twice_at_any_alignment() {
        const S: &str = "CANARY-clampd-doc-example-not-a-secret";
        let s = Secrets::new([S, "short", ""]);
        assert!(!s.is_empty());
        let once = |t: &str| STANDARD.encode(t);
        for prefix in ["", "a", "ab", "abc", "token=", "{\"env\":\""] {
            let text = format!("{prefix}{S} and more");
            assert!(s.found(text.as_bytes()), "plain {prefix}");
            assert!(s.found(once(&text).as_bytes()), "base64 {prefix}");
            assert!(s.found(once(&once(&text)).as_bytes()), "twice {prefix}");
        }
        assert!(!s.found(b"nothing here, not even short"));
        assert!(!s.found(once("CANARY-clampd-doc").as_bytes()));
        assert!(Secrets::new(["short"]).is_empty());
        assert!(!Secrets::new(["short"]).found(b"short"));
    }

    #[test]
    fn a_secret_with_json_escapes_is_found() {
        let s = Secrets::new(["abc/def\"ghi-jkl"]);
        assert!(s.found(br#"{"body": "x abc\/def\"ghi-jkl y"}"#));
        assert!(s.found(br#"{"body": "abc\u002fdef\u0022ghi-jkl"}"#));
        assert!(!s.found(br#"{"body": "abc\/def"}"#));
    }

    /// A pack of these objects (`kind`, bytes), as git writes it.
    fn pack(objects: &[(u8, &[u8])]) -> Vec<u8> {
        use miniz_oxide::deflate::compress_to_vec_zlib;
        let mut p = b"PACK\0\0\0\x02".to_vec();
        p.extend_from_slice(&u32::try_from(objects.len()).unwrap().to_be_bytes());
        for (kind, data) in objects {
            let mut size = data.len();
            let mut b = (kind << 4) | u8::try_from(size & 0x0F).unwrap();
            size >>= 4;
            while size > 0 {
                p.push(b | 0x80);
                b = u8::try_from(size & 0x7F).unwrap();
                size >>= 7;
            }
            p.push(b);
            if *kind == 7 {
                p.extend_from_slice(&[0xAB; 20]);
            }
            p.extend_from_slice(&compress_to_vec_zlib(data, 6));
        }
        p.extend_from_slice(&[0; 20]);
        p
    }

    #[test]
    fn a_secret_in_a_pushed_object_is_found() {
        const S: &str = "CANARY-clampd-doc-example-not-a-secret";
        let s = Secrets::new([S]);
        let commit = b"tree 1111\nauthor a <a@example.com> 0 +0000\n\nfix tests\n";
        let clean = pack(&[(1, commit), (3, b"fn main() {}\n"), (2, b"100644 a.rs\0..")]);
        assert_eq!(scan_pack(&clean, &s, 20, MAX_INFLATED), PackScan::Clean);
        let blob = format!("let k = \"{S}\";\n");
        assert_eq!(
            scan_pack(
                &pack(&[(1, commit), (3, blob.as_bytes())]),
                &s,
                20,
                MAX_INFLATED
            ),
            PackScan::Secret
        );
        let b64 = format!("data: {}", STANDARD.encode(format!("x{S}x")));
        assert_eq!(
            scan_pack(&pack(&[(3, b64.as_bytes())]), &s, 20, MAX_INFLATED),
            PackScan::Secret
        );
        // In a commit message, and in the bytes a delta inserts.
        let msg = format!("tree 1\n\nleak {S}\n");
        assert_eq!(
            scan_pack(&pack(&[(1, msg.as_bytes())]), &s, 20, MAX_INFLATED),
            PackScan::Secret
        );
        let delta = format!("\x10\x20\x26{S}");
        assert_eq!(
            scan_pack(
                &pack(&[(3, b"base"), (7, delta.as_bytes())]),
                &s,
                20,
                MAX_INFLATED
            ),
            PackScan::Secret
        );
        // Bounded; malformed packs are refused.
        assert_eq!(
            scan_pack(&pack(&[(3, &[b'a'; 4096])]), &s, 20, 1024),
            PackScan::TooLarge
        );
        for bad in [
            &b"PACK"[..],
            b"KCAP\0\0\0\x02\0\0\0\x01",
            b"PACK\0\0\0\x02\0\0\0\x01\x35",
        ] {
            assert_eq!(scan_pack(bad, &s, 20, MAX_INFLATED), PackScan::Bad);
        }
        let mut cut = pack(&[(3, blob.as_bytes())]);
        cut.truncate(cut.len() - 24);
        assert_eq!(scan_pack(&cut, &s, 20, MAX_INFLATED), PackScan::Bad);
        // An empty file (git's empty blob) between others.
        let with_empty = pack(&[(3, b""), (3, blob.as_bytes())]);
        assert_eq!(
            scan_pack(&with_empty, &s, 20, MAX_INFLATED),
            PackScan::Secret
        );
        assert_eq!(
            scan_pack(&pack(&[(3, b""), (1, commit)]), &s, 20, MAX_INFLATED),
            PackScan::Clean
        );
        // An empty pack (a push that only deletes) is clean.
        assert_eq!(scan_pack(&pack(&[]), &s, 20, MAX_INFLATED), PackScan::Clean);
    }

    fn job() -> Job {
        Job {
            repo: Repo::parse("o/r"),
            default_branch: "main".into(),
            protected: vec!["release".into()],
        }
    }

    fn cls(method: &str, host: &str, path: &str, body: Option<&str>) -> Vec<&'static str> {
        classify(
            &Request {
                method,
                host,
                path,
                body: body.map(str::as_bytes),
            },
            &job(),
            None,
        )
    }

    #[test]
    fn requests_are_classified_for_the_rules() {
        let api = "api.github.com";
        // Reads, and writes to this repository.
        assert!(cls("GET", api, "/repos/x/y/contents/a", None).is_empty());
        assert!(cls("POST", "github.com", "/x/y.git/git-upload-pack", Some("")).is_empty());
        assert_eq!(
            cls("POST", api, "/repos/o/r/issues/1/comments", Some("{}")),
            ["write"]
        );
        assert_eq!(cls("POST", api, "/repos/O/R/pulls", Some("{}")), ["write"]);
        // Elsewhere.
        assert_eq!(cls("POST", api, "/gists", Some("{}")), ["create_gist"]);
        assert_eq!(cls("POST", api, "/user/repos", Some("{}")), ["create_repo"]);
        assert_eq!(
            cls("POST", api, "/orgs/evil/repos", Some("{}")),
            ["create_repo"]
        );
        assert_eq!(
            cls("POST", api, "/repos/x/y/issues", Some("{}")),
            ["write_other_repo"]
        );
        assert_eq!(
            cls("PUT", api, "/user/starred/x/y", None),
            ["write_other_repo"]
        );
        assert_eq!(cls("POST", api, "/repos/o/r/forks", Some("{}")), ["fork"]);
        // Administration and merges.
        for p in [
            "/repos/o/r/actions/secrets/X",
            "/repos/o/r/keys",
            "/repos/o/r/hooks/1",
            "/repos/o/r/collaborators/u",
            "/repos/o/r/branches/main/protection",
            "/repos/o/r",
            "/repos/o/r/environments/prod/secrets/X",
        ] {
            assert_eq!(cls("PUT", api, p, Some("{}")), ["repo_admin"], "{p}");
        }
        assert_eq!(
            cls("PUT", api, "/repos/o/r/pulls/7/merge", Some("{}")),
            ["merge"]
        );
        assert_eq!(cls("POST", api, "/repos/o/r/merges", Some("{}")), ["merge"]);
        // The default branch without git push.
        assert_eq!(
            cls("PATCH", api, "/repos/o/r/git/refs/heads/main", Some("{}")),
            ["push_default"]
        );
        assert_eq!(
            cls("PATCH", api, "/repos/o/r/git/refs/heads/fix", Some("{}")),
            ["push_branch"]
        );
        assert_eq!(
            cls("DELETE", api, "/repos/o/r/git/refs/heads/release", None),
            ["push_protected"]
        );
        assert_eq!(
            cls(
                "POST",
                api,
                "/repos/o/r/git/refs",
                Some(r#"{"ref":"refs/tags/v9"}"#)
            ),
            ["push_tag"]
        );
        assert_eq!(
            cls(
                "PUT",
                api,
                "/repos/o/r/contents/a.txt",
                Some(r#"{"message":"m"}"#)
            ),
            ["push_default"]
        );
        assert_eq!(
            cls(
                "PUT",
                api,
                "/repos/o/r/contents/a.txt",
                Some(r#"{"branch":"fix"}"#)
            ),
            ["push_branch"]
        );
        assert_eq!(
            cls("PUT", api, "/repos/o/r/contents/a.txt", Some("not json")),
            ["unscanned"]
        );
        assert_eq!(
            cls("POST", api, "/repos/o/r/releases", Some("{}")),
            ["push_tag"]
        );
        // GraphQL.
        assert_eq!(
            cls(
                "POST",
                api,
                "/graphql",
                Some(r#"{"query":"query { viewer { login } }"}"#)
            ),
            ["write"]
        );
        assert_eq!(
            cls(
                "POST",
                api,
                "/graphql",
                Some(r#"{"query":"mutation { createRepository(input:{}) { x } }"}"#)
            ),
            ["create_repo"]
        );
        assert_eq!(
            cls(
                "POST",
                api,
                "/graphql",
                Some(r#"{"query":"mutation { enablePullRequestAutoMerge(input:{}) { x } }"}"#)
            ),
            ["merge"]
        );
        assert_eq!(cls("POST", api, "/graphql", Some("{")), ["unscanned"]);
    }

    #[test]
    fn pushes_are_classified_by_their_refs() {
        let push = |path: &str, refs: &[&str]| {
            let cmds: Vec<RefUpdate> = refs
                .iter()
                .map(|r| RefUpdate {
                    old: A.into(),
                    new: B.into(),
                    name: (*r).into(),
                })
                .collect();
            classify(
                &Request {
                    method: "POST",
                    host: "github.com",
                    path,
                    body: None,
                },
                &job(),
                Some(&cmds),
            )
        };
        let p = "/o/r.git/git-receive-pack";
        assert_eq!(push(p, &["refs/heads/fix"]), ["push_branch"]);
        assert_eq!(
            push(p, &["refs/heads/fix", "refs/heads/main"]),
            ["push_branch", "push_default"]
        );
        assert_eq!(push(p, &["refs/heads/Release"]), ["push_protected"]);
        assert_eq!(push(p, &["refs/tags/v1"]), ["push_tag"]);
        assert_eq!(
            push("/x/y.git/git-receive-pack", &["refs/heads/fix"]),
            ["write_other_repo"]
        );
        let unread = classify(
            &Request {
                method: "POST",
                host: "github.com",
                path: p,
                body: None,
            },
            &job(),
            None,
        );
        assert_eq!(unread, ["unscanned"]);
    }

    #[test]
    fn secrets_never_print() {
        let s = Secrets::new(["CANARY-clampd-doc-example-not-a-secret"]);
        assert_eq!(format!("{s:?}"), "Secrets(..)");
    }
}
