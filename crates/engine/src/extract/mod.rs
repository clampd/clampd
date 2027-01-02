//! Extractors: turn tool arguments into typed facts (design doc 01 §5a).
//!
//! Detectors and guardrails target facts such as `shell.command[*]`,
//! `fs.path[*]` or `url.ip[*]` instead of one flattened string, which removes
//! most of the old engine's false positives. A parse failure is recorded and
//! never treated as clean.

mod own;
pub(crate) mod packages;
mod patch;
mod path;
mod shell;
mod sql;
mod urls;

use crate::contracts::decision::SkipReason;
use serde_json::Value;
use std::collections::BTreeMap;

/// A typed fact. [`Fact::name`] is the name detectors use in `fields`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fact {
    /// The whole shell command.
    ShellCmd,
    /// Each simple command, unquoted and unwrapped: `prog arg…`.
    ShellCommand,
    /// Each `git` command as `git <subcommand> <args>`: git's own options
    /// before the subcommand removed and message values dropped, so words
    /// in an option value or a commit message cannot read as a subcommand
    /// or a flag. Each `-c key=value` is also its own `git -c key=value`.
    ShellGit,
    /// Each cloud or cluster CLI command (`aws`, `gcloud`, `az`, `kubectl`,
    /// `oc`, `helm`, `terraform`, `tofu`, `pulumi`) as
    /// `<cli>:<operation words> <the rest>`, with the CLI's own global
    /// options removed, so option order cannot hide the operation (doc 23
    /// D4): `aws --profile x iam attach-role-policy …` is
    /// `aws:iam:attach-role-policy …`, `kubectl -n prod delete ns prod` is
    /// `kubectl:delete:namespace prod`, `terraform destroy` is `iac:destroy`.
    ShellCloud,
    /// Each package an install command names (`npm install`, `pip install`,
    /// `cargo add`, `gem install`, `npx`, `uvx`, …), or a dependency file
    /// the call writes lists (`package.json`, `requirements*.txt`,
    /// `pyproject.toml`, `Cargo.toml`), as
    /// `<ecosystem>:<name>`, or `<ecosystem>:<name>@<version>` when it names
    /// one exact version; names normalised as the registry compares them
    /// (doc 23 §15).
    PkgInstall,
    /// Each program basename, including wrappers.
    ShellProgram,
    /// Every word.
    ShellArgv,
    /// Programs of each pipeline: `curl | sh`.
    ShellPipeline,
    /// A pipeline stage or process substitution feeds an interpreter.
    ShellPipesToInterpreter,
    /// Redirect targets.
    ShellRedirect,
    /// Here-document bodies.
    ShellHeredoc,
    /// Per recursive delete (`rm -r`, `find … -delete`, `rmdir /s`,
    /// `Remove-Item -Recurse`): every target resolves inside the workspace or
    /// an extra root. A target the engine cannot resolve (a variable, a
    /// substitution, a Windows path) is not inside.
    ShellDeleteInWorkspace,
    /// Each target of a recursive delete, canonical (a variable the engine
    /// cannot resolve stays as written, `$X`). Rules on the delete's own
    /// target, so `ls /lib; rm -rf build` is not a delete of `/lib`.
    ShellDeleteTarget,
    /// In a script only (doc 22 §10.4): a recursive delete whose every
    /// target outside the workspace is a variable the script does not set.
    /// It takes the place of `shell.delete_in_workspace` for that delete, so
    /// it is recorded instead of held. Script arguments (`$1`, `$@`) are set
    /// by the caller and never count.
    ShellDeleteUnresolved,
    /// Per recursive delete that is not inside (doc 24), the worst over its
    /// targets: `unresolved` (a variable, or relative after a `cd` to an
    /// unknown folder), `outside_if_cd_fails` (inside from the folder a
    /// `cd` went to, outside only if that `cd` failed), or `outside`.
    ShellDeleteScope,
    /// Files a simple command writes, moves, removes or changes the mode or
    /// owner of, from the program's own argument rules (OI-106): every
    /// operand of `rm`, `tee`, `chmod` and the like; the destination of `cp`,
    /// `install` and `ln` (and the destination joined with each source's
    /// name); every operand of `mv`; the files of `sed -i` and `perl -i` but
    /// not their scripts; `dd of=`. A word the program only reads (a `cp`
    /// source, a `sed` script) is not a target. Redirects are
    /// `shell.redirect`.
    ShellWriteTarget,
    /// Code a non-shell interpreter runs: the value of `python -c`,
    /// `node -e`, `perl -e` and the like, and a here-document fed to one.
    /// Shell scripts are parsed as commands instead; data here-documents are
    /// not code.
    ShellCode,
    /// The script file a command runs (doc 22 §4): `./x.sh` (a path as the
    /// program), the first operand of a shell without `-c` or `-s`, of
    /// `source` and `.`, and of `python`, `node`, `perl`, `ruby`, `php`,
    /// `deno` and `bun` without inline code or a module. `?` when the path
    /// comes from a variable or a substitution the extractor cannot resolve.
    /// After a `cd` the path is absolute, in the folder the `cd` went to.
    ShellScript,
    /// A script file the command runs if an earlier `cd` did not happen
    /// (`cd sub; ./x.sh` runs `./x.sh` here if `sub` is missing, OI-158).
    /// The hook reads it when it exists and skips it when it does not:
    /// where `cd` goes is `shell.script`.
    ShellScriptMaybe,
    /// A file whose content the command sends (doc 23 §18): `curl -d @f`,
    /// `--data-binary @f`, `--data-urlencode name@f`, `--json @f`,
    /// `-F name=@f` or `name=<f`, `-T f`; `wget --post-file f` and
    /// `--body-file f`; `gh … --body-file f` (`-F f` for issues and pull
    /// requests), `gh api --input f` and `-F name=@f`, and the files of
    /// `gh gist create`. The hook reads it and sends its text as
    /// `upload.file:<path>`, which the `text` detectors search.
    ShellUploadFile,
    /// What the hook found about a script a call runs (doc 22 §4), from the
    /// text field `script.state`: `known`, `modified_after_check`,
    /// `unknown_origin`, `written_then_run`, or `unread:<why>`.
    ScriptState,
    /// From the hook's text field `ci.network`: `on` when the CI run uses
    /// network mode (doc 16), where an unread script is recorded instead of
    /// denied (doc 22 Q1).
    CiNetwork,
    /// Lexically canonical paths.
    FsPath,
    /// Every absolute path is inside the workspace.
    FsInWorkspace,
    /// Per path under a control folder the hook names (doc 27 A1): Clampd's
    /// config and state folders and a client's hooks, where the user's
    /// environment (`XDG_CONFIG_HOME`, `COPILOT_HOME`) puts them.
    FsControl,
    /// Serialized URL.
    UrlFull,
    /// URL scheme.
    UrlScheme,
    /// URL host, lowercased and IDNA-encoded.
    UrlHost,
    /// URL host when it is an IP literal.
    UrlIp,
    /// Effective port.
    UrlPort,
    /// URL path.
    UrlPath,
    /// The SQL text.
    SqlText,
    /// Statement kinds: select, insert, update, delete, drop, …
    SqlKind,
    /// Tables referenced.
    SqlTable,
    /// False if any UPDATE or DELETE has no WHERE.
    SqlHasWhere,
    /// Every string leaf of the arguments.
    Text,
    /// The description of the MCP tool being called, from the server's
    /// tool list (doc 15 §4). Supplied by the MCP wrapper, never extracted
    /// from arguments.
    McpToolDescription,
    /// How the MCP tool's descriptor differs from the pinned one: `new` (a
    /// tool the server did not list before) or `changed` (doc 15 §3).
    /// Supplied by the MCP wrapper; absent when it is as pinned.
    McpToolChange,
    /// The CI proxy's name check (doc 16 §10.2): `unresolved` when a
    /// connection's TLS server name was never resolved to its IP.
    NetSniMismatch,
    /// What the CI proxy found in a request to GitHub's own hosts (doc 16
    /// §11.3): `write_other_repo`, `create_repo`, `create_gist`, `fork`,
    /// `push_default`, `push_tag`, `push_protected`, `repo_admin`,
    /// `merge`, `auth_foreign`, `secret_job`, `secret_pattern`,
    /// `unscanned`, and on a connection `not_intercepted`.
    GithubRequest,
    /// The name a CI proxy connection was made for (its TLS server name or
    /// HTTP `Host`, checked against the job's resolver), `-` when it has
    /// none (doc 16 §12.3). Unlike `url.host`, never the bare address.
    NetName,
    /// What the CI proxy found in a request to the job's OIDC token host
    /// (doc 16 N5): `token_request`, `not_token_request`,
    /// `audience_missing`, `audience_unclear`, `action_audience`,
    /// `action_audience_again`, `action_audience_after_start`,
    /// `dashboard_audience`.
    OidcRequest,
    /// The audience of an identity-token request the CI proxy decrypted,
    /// exactly as GitHub reads it (doc 16 N5).
    OidcAudience,
    /// The CI proxy's connection is to this job's Clampd dashboard host
    /// (doc 16 N5): the host.
    NetDashboard,
}

impl Fact {
    /// Every fact, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::ShellCmd,
        Self::ShellCommand,
        Self::ShellGit,
        Self::ShellCloud,
        Self::PkgInstall,
        Self::ShellProgram,
        Self::ShellArgv,
        Self::ShellPipeline,
        Self::ShellPipesToInterpreter,
        Self::ShellRedirect,
        Self::ShellHeredoc,
        Self::ShellDeleteInWorkspace,
        Self::ShellDeleteTarget,
        Self::ShellDeleteUnresolved,
        Self::ShellDeleteScope,
        Self::ShellWriteTarget,
        Self::ShellCode,
        Self::ShellScript,
        Self::ShellScriptMaybe,
        Self::ShellUploadFile,
        Self::ScriptState,
        Self::CiNetwork,
        Self::FsPath,
        Self::FsInWorkspace,
        Self::FsControl,
        Self::UrlFull,
        Self::UrlScheme,
        Self::UrlHost,
        Self::UrlIp,
        Self::UrlPort,
        Self::UrlPath,
        Self::SqlText,
        Self::SqlKind,
        Self::SqlTable,
        Self::SqlHasWhere,
        Self::Text,
        Self::McpToolDescription,
        Self::McpToolChange,
        Self::NetSniMismatch,
        Self::GithubRequest,
        Self::NetName,
        Self::OidcRequest,
        Self::OidcAudience,
        Self::NetDashboard,
    ];

    /// The name used in detector `fields`. Multi-valued facts end in `[*]`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ShellCmd => "shell.cmd",
            Self::ShellCommand => "shell.command[*]",
            Self::ShellGit => "shell.git[*]",
            Self::ShellCloud => "shell.cloud[*]",
            Self::PkgInstall => "pkg.install[*]",
            Self::ShellProgram => "shell.program[*]",
            Self::ShellArgv => "shell.argv[*]",
            Self::ShellPipeline => "shell.pipeline[*]",
            Self::ShellPipesToInterpreter => "shell.pipes_to_interpreter",
            Self::ShellRedirect => "shell.redirect[*]",
            Self::ShellHeredoc => "shell.heredoc[*]",
            Self::ShellDeleteInWorkspace => "shell.delete_in_workspace[*]",
            Self::ShellDeleteTarget => "shell.delete_target[*]",
            Self::ShellDeleteUnresolved => "shell.delete_unresolved[*]",
            Self::ShellDeleteScope => "shell.delete_scope[*]",
            Self::ShellWriteTarget => "shell.write_target[*]",
            Self::ShellCode => "shell.code[*]",
            Self::ShellScript => "shell.script[*]",
            Self::ShellScriptMaybe => "shell.script_maybe[*]",
            Self::ShellUploadFile => "shell.upload_file[*]",
            Self::ScriptState => "script.state[*]",
            Self::CiNetwork => "ci.network",
            Self::FsPath => "fs.path[*]",
            Self::FsInWorkspace => "fs.in_workspace",
            Self::FsControl => "fs.control[*]",
            Self::UrlFull => "url.full[*]",
            Self::UrlScheme => "url.scheme[*]",
            Self::UrlHost => "url.host[*]",
            Self::UrlIp => "url.ip[*]",
            Self::UrlPort => "url.port[*]",
            Self::UrlPath => "url.path[*]",
            Self::SqlText => "sql.text",
            Self::SqlKind => "sql.kind[*]",
            Self::SqlTable => "sql.table[*]",
            Self::SqlHasWhere => "sql.has_where",
            Self::Text => "text[*]",
            Self::McpToolDescription => "mcp.tool_description",
            Self::McpToolChange => "mcp.tool_change",
            Self::NetSniMismatch => "net.sni_mismatch",
            Self::GithubRequest => "github.request[*]",
            Self::NetName => "net.name",
            Self::OidcRequest => "oidc.request[*]",
            Self::OidcAudience => "oidc.audience",
            Self::NetDashboard => "net.dashboard",
        }
    }

    /// The fact an adapter's text field (`TextField.path`) supplies, for the
    /// paths that name one; other text fields are [`Fact::Text`].
    #[must_use]
    pub fn of_text_field(path: &str) -> Self {
        match path {
            "mcp.tool_description" => Self::McpToolDescription,
            "mcp.tool_change" => Self::McpToolChange,
            "net.sni_mismatch" => Self::NetSniMismatch,
            "github.request" => Self::GithubRequest,
            "net.name" => Self::NetName,
            "oidc.request" => Self::OidcRequest,
            "oidc.audience" => Self::OidcAudience,
            "net.dashboard" => Self::NetDashboard,
            "script.state" => Self::ScriptState,
            "ci.network" => Self::CiNetwork,
            _ => Self::Text,
        }
    }

    /// Parse a field name; the `[*]` suffix is optional.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|f| f.name() == name || f.name().strip_suffix("[*]") == Some(name))
    }
}

/// A fact value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactValue {
    /// Text.
    Str(String),
    /// Boolean.
    Bool(bool),
    /// Integer.
    Int(i64),
}

impl FactValue {
    /// The text, if this is a string.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
    /// The boolean, if this is one.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }
    /// The integer, if this is one.
    #[must_use]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            _ => None,
        }
    }
}

/// One extracted fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactEntry {
    /// Which fact.
    pub fact: Fact,
    /// Its value.
    pub value: FactValue,
    /// JSON pointer of the argument it came from.
    pub source: String,
}

/// A value that could not be parsed. Never treated as clean.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseFailure {
    /// The parser that failed.
    pub parser: Parser,
    /// JSON pointer of the argument.
    pub source: String,
    /// Why.
    pub reason: String,
}

/// Everything extracted from one call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Facts {
    /// Facts in extraction order.
    pub entries: Vec<FactEntry>,
    /// Parse failures.
    pub failures: Vec<ParseFailure>,
    /// Limits hit.
    pub skipped: Vec<SkipReason>,
    /// The variables with a known value at each script the command runs,
    /// by the script's absolute path (OI-156): its prefix assignments and
    /// the command's earlier literal assignments, sorted by name. Not a
    /// fact: it seeds the script's own parse (`ScriptEnvs`).
    pub script_env: Vec<(String, Vec<(String, String)>)>,
}

impl Facts {
    /// The programs the call runs (`shell.program`), for detectors with
    /// `applies_to.programs`.
    #[must_use]
    pub fn programs(&self) -> Vec<String> {
        self.values(Fact::ShellProgram)
            .filter_map(FactValue::as_str)
            .map(str::to_owned)
            .collect()
    }

    /// All values of one fact.
    pub fn values(&self, fact: Fact) -> impl Iterator<Item = &FactValue> {
        self.entries
            .iter()
            .filter(move |e| e.fact == fact)
            .map(|e| &e.value)
    }

    /// True when nothing failed or was cut short.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.failures.is_empty() && self.skipped.is_empty()
    }
}

/// SQL dialect for [`Parser::Sql`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SqlDialect {
    /// Generic ANSI.
    Generic,
    /// PostgreSQL.
    Postgres,
    /// MySQL.
    MySql,
    /// SQLite.
    Sqlite,
    /// SQL Server.
    MsSql,
}

/// How to read one argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Parser {
    /// A shell command line.
    Shell,
    /// A file path.
    Path,
    /// A folder a tool reads every file under (Grep, doc 27 A9): the path,
    /// and `<path>/*` unless it is already a glob, so the credential rules
    /// see a search of `~/.ssh` as the read of what is in it.
    Tree,
    /// A URL.
    Url,
    /// SQL.
    Sql(SqlDialect),
    /// A patch in the `*** Begin Patch` format: each file is a path, and
    /// the added lines replace the patch's own text leaf.
    Patch,
    /// Plain text (every string leaf is a text fact anyway).
    Text,
}

impl Parser {
    /// The facts this parser can produce. Every string leaf of the
    /// arguments is also a `text` fact, whatever the bindings.
    #[must_use]
    pub fn facts(self) -> &'static [Fact] {
        use Fact as F;
        match self {
            // Shell words can be paths, URLs and embedded SQL.
            Self::Shell => &[
                F::ShellCmd,
                F::ShellCommand,
                F::ShellGit,
                F::ShellCloud,
                F::PkgInstall,
                F::ShellProgram,
                F::ShellArgv,
                F::ShellPipeline,
                F::ShellPipesToInterpreter,
                F::ShellRedirect,
                F::ShellHeredoc,
                F::ShellDeleteInWorkspace,
                F::ShellDeleteTarget,
                F::ShellDeleteUnresolved,
                F::ShellDeleteScope,
                F::ShellWriteTarget,
                F::ShellCode,
                F::ShellScript,
                F::ShellScriptMaybe,
                F::ShellUploadFile,
                F::FsPath,
                F::FsInWorkspace,
                F::FsControl,
                F::UrlFull,
                F::UrlScheme,
                F::UrlHost,
                F::UrlIp,
                F::UrlPort,
                F::UrlPath,
                F::SqlText,
                F::SqlKind,
                F::SqlTable,
                F::SqlHasWhere,
            ],
            Self::Path => &[F::FsPath, F::FsInWorkspace, F::FsControl],
            Self::Url => &[
                F::UrlFull,
                F::UrlScheme,
                F::UrlHost,
                F::UrlIp,
                F::UrlPort,
                F::UrlPath,
            ],
            Self::Sql(_) => &[F::SqlText, F::SqlKind, F::SqlTable, F::SqlHasWhere],
            Self::Patch | Self::Tree => &[F::FsPath, F::FsInWorkspace, F::FsControl],
            Self::Text => &[],
        }
    }
}

/// Where to find an argument and how to read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    /// RFC 6901 JSON pointer; a `*` segment matches every array item.
    pub pointer: String,
    /// The parser.
    pub parser: Parser,
}

/// Bindings for one tool (from the bundle).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExtractSpec {
    /// The bindings.
    pub bindings: Vec<Binding>,
}

/// Request context for resolving paths. Comes from the request, never from
/// the process environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Context<'a> {
    /// The agent's working directory.
    pub cwd: Option<&'a str>,
    /// The user's home directory (for `~`).
    pub home: Option<&'a str>,
    /// The workspace root.
    pub workspace: Option<&'a str>,
    /// Other roots that count as inside the workspace (doc 08 §11).
    pub extra_roots: &'a [&'a str],
    /// Symlinks on the paths of delete targets and roots, with their real
    /// paths, as the hook found them (doc 26 V9): the engine does no IO.
    pub links: &'a [(String, String)],
    /// Control folders and files, as the hook knows them (doc 27 A1).
    pub control: &'a [String],
}

/// Work limits for one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractLimits {
    /// Facts in total.
    pub max_facts: usize,
    /// Shell words in total, across nesting.
    pub max_shell_words: usize,
    /// Shell nesting (`bash -c`, `$(…)`, `eval`).
    pub max_depth: u8,
    /// JSON nesting for text leaves.
    pub max_json_depth: usize,
    /// Text leaves.
    pub max_text_leaves: usize,
    /// SQL parser recursion.
    pub sql_recursion: usize,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_facts: 4096,
            max_shell_words: 1024,
            max_depth: 4,
            max_json_depth: 32,
            max_text_leaves: 1024,
            sql_recursion: 32,
        }
    }
}

/// The text-field prefixes that carry a script a call runs (doc 22 §5.1):
/// the hook reads the file and sends its text under one of these, followed
/// by the path.
pub const SCRIPT_SHELL: &str = "script.shell:";
/// A non-shell script (Python, Node, Perl, …): checked as `shell.code`.
pub const SCRIPT_CODE: &str = "script.code:";

/// The text-field prefix for a file a command sends (`shell.upload_file`,
/// doc 23 §18): the hook reads it and sends its text under this prefix and
/// the path. It is a `text` fact, so every `text` detector searches it.
pub const UPLOAD_FILE: &str = "upload.file:";

/// The text-field prefix for a symlink (doc 26 V9): `fs.link:<path>`, with
/// the link's real path as the text. The hook sends one for each link on
/// the path of a delete target or a root.
pub const FS_LINK: &str = "fs.link:";

/// The text-field prefix for a control folder or file (doc 27 A1):
/// `fs.control:<path>`, with no text. A path at or under it gets
/// `fs.control`.
pub const FS_CONTROL: &str = "fs.control:";

/// The work limits for one script, separate from the call's own (doc 22 §6).
pub const SCRIPT_LIMITS: ExtractLimits = ExtractLimits {
    max_facts: 8192,
    max_shell_words: 16_384,
    max_depth: 4,
    max_json_depth: 32,
    max_text_leaves: 1024,
    sql_recursion: 32,
};

/// Facts from a script the call runs: a shell script parsed as commands, a
/// non-shell one as `shell.code`. Every fact's source is `script:<path>`.
/// The script has its own budget; a budget it exhausts is reported in the
/// returned facts' `skipped`, so the call is not fully covered.
#[must_use]
pub fn script(shell: bool, path: &str, text: &str, ctx: &Context<'_>) -> Facts {
    script_with_env(shell, path, text, ctx, &[])
}

/// [`script`], with the variables the command that runs it gives it
/// (OI-156, from [`ScriptEnvs::of`]): a delete of `"$DIR"` in the script
/// is then decided on `DIR`'s value, as if typed.
#[must_use]
pub fn script_with_env(
    shell: bool,
    path: &str,
    text: &str,
    ctx: &Context<'_>,
    env: &[(String, String)],
) -> Facts {
    let source = format!("script:{path}");
    let run = |own: own::Own| {
        let mut out = Out {
            facts: Facts::default(),
            limits: &SCRIPT_LIMITS,
            ctx,
            workspace: None,
            own: Some(own),
            inherited: env,
            here: Vec::new(),
            script: true,
        };
        shell::record(text, &source, &mut out);
        if let Some((inside, src)) = out.workspace.take() {
            out.push(Fact::FsInWorkspace, FactValue::Bool(inside), &src);
        }
        out
    };
    if !shell {
        let mut out = Out {
            facts: Facts::default(),
            limits: &SCRIPT_LIMITS,
            ctx,
            workspace: None,
            own: None,
            inherited: &[],
            here: Vec::new(),
            script: true,
        };
        shell::record_code(text, &source, &mut out);
        return out.facts;
    }
    // Pass 1 collects every assignment; pass 2 decides (doc 22 §10.2).
    let pass1 = run(own::Own::collecting());
    let Some(collected) = pass1.own.as_ref() else {
        return pass1.facts;
    };
    let mut out = run(own::Own::checking(collected));
    let mut reruns = 0;
    while let Some(next) = out.own.as_ref().and_then(|o| o.rerun(reruns)) {
        reruns += 1;
        out = run(next);
    }
    out.facts
}

/// Extract facts from a call's arguments.
#[must_use]
pub fn extract(
    spec: &ExtractSpec,
    args: &Value,
    ctx: &Context<'_>,
    limits: &ExtractLimits,
) -> Facts {
    let mut out = Out {
        facts: Facts::default(),
        limits,
        ctx,
        workspace: None,
        own: None,
        inherited: &[],
        here: Vec::new(),
        script: false,
    };
    // Arguments that are not an object cannot hold the fields the tool's
    // bindings name: a failure, which holds, not a call with no facts
    // (doc 27 A2).
    if !args.is_object()
        && let Some(b) = spec.bindings.iter().find(|b| !b.pointer.is_empty())
    {
        out.fail(b.parser, "", "the arguments are not an object");
    }
    // A patch that parses has its text leaf replaced by the lines it adds.
    let mut patches: Vec<String> = Vec::new();
    // A dependency file the call writes: its text is read for packages.
    let mut manifests: Vec<(packages::Manifest, String)> = Vec::new();
    for binding in &spec.bindings {
        for (source, value) in resolve(args, &binding.pointer) {
            let Some(text) = value.as_str() else {
                out.fail(binding.parser, &source, "argument is not a string");
                continue;
            };
            match binding.parser {
                Parser::Shell => shell_command(text, &source, &mut out),
                Parser::Path => {
                    path::record(text, &source, &mut out);
                    manifests.extend(packages::Manifest::of(text).map(|m| (m, source.clone())));
                }
                Parser::Tree => {
                    path::record(text, &source, &mut out);
                    if !text.contains(['*', '?']) {
                        let all = format!("{}/*", text.trim_end_matches('/'));
                        path::record(&all, &source, &mut out);
                    }
                }
                Parser::Url => urls::record(text, &source, &mut out, true),
                Parser::Sql(dialect) => sql::record(text, dialect, &source, &mut out),
                Parser::Patch => {
                    if patch::record(text, &source, &mut out) {
                        patches.push(source);
                    }
                }
                Parser::Text => {}
            }
        }
    }
    if let Some((inside, source)) = out.workspace.take() {
        out.push(Fact::FsInWorkspace, FactValue::Bool(inside), &source);
    }
    text_leaves(args, &patches, &manifests, &mut out);
    out.facts
}

/// Every string of a tool's output as a `text[*]` fact, by JSON pointer:
/// what response detectors read (doc 23 §16).
#[must_use]
pub fn output_text(output: &Value, limits: &ExtractLimits) -> Facts {
    let ctx = Context {
        cwd: None,
        home: None,
        workspace: None,
        extra_roots: &[],
        links: &[],
        control: &[],
    };
    let mut out = Out {
        facts: Facts::default(),
        limits,
        ctx: &ctx,
        workspace: None,
        own: None,
        inherited: &[],
        here: Vec::new(),
        script: false,
    };
    text_leaves(output, &[], &[], &mut out);
    out.facts
}

/// A command line typed as a call's argument, with its own `mktemp`
/// folders known as in a script (doc 22 §10.2, doc 26 V15): pass 1 on a
/// scratch copy, then the real pass. Without reruns, which only make more
/// variables own.
fn shell_command(text: &str, source: &str, out: &mut Out<'_>) {
    let mut scratch = Out {
        facts: Facts::default(),
        limits: out.limits,
        ctx: out.ctx,
        workspace: None,
        own: Some(own::Own::collecting()),
        inherited: &[],
        here: Vec::new(),
        script: false,
    };
    shell::record(text, source, &mut scratch);
    out.own = scratch.own.as_ref().map(own::Own::checking);
    shell::record(text, source, out);
    out.own = None;
}

pub(crate) struct Out<'a> {
    facts: Facts,
    limits: &'a ExtractLimits,
    ctx: &'a Context<'a>,
    /// (all absolute paths inside so far, source of the first path)
    workspace: Option<(bool, String)>,
    /// Its own temporary folders (doc 22 §10.2): in a script, and in a
    /// command line while it is walked (doc 26 V15).
    own: Option<own::Own>,
    /// In a script: the variables the command that runs it gives it.
    inherited: &'a [(String, String)],
    /// The folders relative paths resolve against after a `cd` (OI-158),
    /// the most likely first; empty until one, for the context's `cwd`.
    here: Vec<path::Base>,
    /// These facts come from a script the call runs (doc 22).
    script: bool,
}

/// Distinct variable sets one script is run with, at most this many; more
/// and the call is not fully covered.
pub const MAX_SCRIPT_ENVS: usize = 8;

/// The variables each script is run with (OI-156), gathered from the call's
/// facts and then from each script's, parents before children. A script run
/// twice with different values is parsed once per set.
#[derive(Debug, Default)]
pub struct ScriptEnvs {
    by_path: BTreeMap<String, Vec<Vec<(String, String)>>>,
    /// More than [`MAX_SCRIPT_ENVS`] sets for one script.
    pub overflow: bool,
}

impl ScriptEnvs {
    /// Record the sets these facts give the scripts they run.
    pub fn add(&mut self, facts: &Facts) {
        for (path, env) in &facts.script_env {
            let sets = self.by_path.entry(path.clone()).or_default();
            if sets.contains(env) {
                continue;
            }
            if sets.len() >= MAX_SCRIPT_ENVS {
                self.overflow = true;
            } else {
                sets.push(env.clone());
            }
        }
    }

    /// The sets to parse the script at `path` with: one empty set when
    /// nothing named it (a path the hook resolved differently).
    #[must_use]
    pub fn of(&self, path: &str) -> Vec<Vec<(String, String)>> {
        match self.by_path.get(path) {
            Some(sets) if !sets.is_empty() => sets.clone(),
            _ => vec![Vec::new()],
        }
    }
}

impl Out<'_> {
    /// Whether a shell word names one of the script's own temporary
    /// folders (doc 22 §10.2). Always false outside a script.
    pub(super) fn is_own(&self, word: &str) -> bool {
        self.own.as_ref().is_some_and(|o| o.is_own(word))
    }

    /// Whether these facts come from a script the call runs (doc 22).
    pub(super) fn in_script(&self) -> bool {
        self.script
    }

    fn push(&mut self, fact: Fact, value: FactValue, source: &str) {
        if self.facts.entries.len() >= self.limits.max_facts {
            self.skip(SkipReason::BudgetExhausted);
            return;
        }
        self.facts.entries.push(FactEntry {
            fact,
            value,
            source: source.to_owned(),
        });
    }

    fn push_str(&mut self, fact: Fact, value: &str, source: &str) {
        self.push(fact, FactValue::Str(value.to_owned()), source);
    }

    fn skip(&mut self, reason: SkipReason) {
        if !self.facts.skipped.contains(&reason) {
            self.facts.skipped.push(reason);
        }
    }

    fn fail(&mut self, parser: Parser, source: &str, reason: &str) {
        self.facts.failures.push(ParseFailure {
            parser,
            source: source.to_owned(),
            reason: reason.to_owned(),
        });
    }
}

fn escape_segment(seg: &str) -> String {
    seg.replace('~', "~0").replace('/', "~1")
}

/// Resolve a JSON pointer with `*` wildcards over arrays.
fn resolve<'v>(root: &'v Value, pointer: &str) -> Vec<(String, &'v Value)> {
    let mut current = vec![(String::new(), root)];
    if pointer.is_empty() {
        return current;
    }
    let Some(rest) = pointer.strip_prefix('/') else {
        return Vec::new();
    };
    for raw in rest.split('/') {
        let seg = raw.replace("~1", "/").replace("~0", "~");
        let mut next = Vec::new();
        for (path, value) in current {
            match value {
                Value::Array(items) if seg == "*" => {
                    next.extend(
                        items
                            .iter()
                            .enumerate()
                            .map(|(i, v)| (format!("{path}/{i}"), v)),
                    );
                }
                Value::Array(items) => {
                    if let Some(v) = seg.parse::<usize>().ok().and_then(|i| items.get(i)) {
                        next.push((format!("{path}/{seg}"), v));
                    }
                }
                Value::Object(map) => {
                    if let Some(v) = map.get(&seg) {
                        next.push((format!("{path}/{}", escape_segment(&seg)), v));
                    }
                }
                _ => {}
            }
        }
        current = next;
    }
    current
}

/// Every string leaf, depth-first in document order.
/// Every string leaf as `text`. Where the call writes a dependency file,
/// every other string leaf is also read as that file (`pkg.install`).
fn text_leaves(
    args: &Value,
    patches: &[String],
    manifests: &[(packages::Manifest, String)],
    out: &mut Out<'_>,
) {
    let mut stack: Vec<(String, &Value, usize)> = vec![(String::new(), args, 0)];
    let mut leaves = 0;
    while let Some((path, value, depth)) = stack.pop() {
        if depth > out.limits.max_json_depth {
            out.skip(SkipReason::BudgetExhausted);
            continue;
        }
        match value {
            Value::String(_) if patches.contains(&path) => {}
            Value::String(s) => {
                if leaves >= out.limits.max_text_leaves {
                    out.skip(SkipReason::BudgetExhausted);
                    return;
                }
                leaves += 1;
                out.push_str(Fact::Text, s, &path);
                for (m, at) in manifests {
                    if *at != path {
                        for form in m.forms(s) {
                            out.push_str(Fact::PkgInstall, &form, &path);
                        }
                    }
                }
            }
            Value::Array(items) => {
                for (i, v) in items.iter().enumerate().rev() {
                    stack.push((format!("{path}/{i}"), v, depth + 1));
                }
            }
            Value::Object(map) => {
                for (k, v) in map.iter().rev() {
                    stack.push((format!("{path}/{}", escape_segment(k)), v, depth + 1));
                }
            }
            _ => {}
        }
    }
}
