//! `pkg.install`: the packages an install command names (doc 23 §5.4,
//! §15), as `<ecosystem>:<name>` or `<ecosystem>:<name>@<version>`. Names
//! are normalised the way each registry compares them, so `Reqeusts` and
//! `reqeusts` are one name; a version is kept only when the command names
//! one exact version.

/// The ecosystems with package lists: npm, PyPI, crates.io, RubyGems.
pub(crate) const ECOSYSTEMS: [&str; 4] = ["npm", "pypi", "crates", "gem"];

/// A name as its registry compares it, or `None` when the word is no
/// package name of that ecosystem (a path, a URL, a git spec).
#[must_use]
pub(crate) fn normalize(ecosystem: &str, name: &str) -> Option<String> {
    let word = |s: &str, extra: &[u8]| {
        !s.is_empty()
            && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    match ecosystem {
        "npm" => {
            let n = name.to_ascii_lowercase();
            let ok = match n.strip_prefix('@').and_then(|r| r.split_once('/')) {
                Some((scope, bare)) => word(scope, b"-._~") && word(bare, b"-._~"),
                None => !n.starts_with('@') && word(&n, b"-._~"),
            };
            (ok && n.len() <= 214).then_some(n)
        }
        // PEP 503: lower case, runs of `-`, `_` and `.` are one `-`.
        "pypi" => word(name, b"-._").then(|| {
            let mut out = String::with_capacity(name.len());
            for c in name.chars() {
                if matches!(c, '-' | '_' | '.') {
                    if !out.ends_with('-') {
                        out.push('-');
                    }
                } else {
                    out.push(c.to_ascii_lowercase());
                }
            }
            out
        }),
        // crates.io treats `-` and `_` as the same, and ignores case.
        "crates" => word(name, b"-_").then(|| name.to_ascii_lowercase().replace('_', "-")),
        "gem" => word(name, b"-_.").then(|| name.to_ascii_lowercase()),
        _ => None,
    }
}

/// A form for one package, or `None` when `name` is no package name.
fn form(ecosystem: &str, name: &str, version: Option<&str>) -> Option<String> {
    let n = normalize(ecosystem, name)?;
    Some(match version.and_then(exact_version) {
        Some(v) => format!("{ecosystem}:{n}@{v}"),
        None => format!("{ecosystem}:{n}"),
    })
}

/// One exact version, as the registry writes it: `1.2.3`, `1.2.3-beta.1`,
/// and `=1.2.3` or `v1.2.3` without the mark; a range (`^1`, `>=2`, `1.x`,
/// `latest`) is none.
fn exact_version(v: &str) -> Option<&str> {
    let v = v.trim();
    let v = v.strip_prefix('=').unwrap_or(v).trim_start();
    let v = v.strip_prefix('v').unwrap_or(v);
    let core = v.split(['-', '+']).next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    let ok = (2..=4).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-+.".contains(&b));
    ok.then_some(v)
}

/// An npm spec: `name`, `name@1.2.3`, `@scope/name@^1`, and an alias
/// `alias@npm:real@1.2.3`, which installs `real`.
fn npm_spec(spec: &str) -> Option<String> {
    let at = spec.get(1..).and_then(|r| r.find('@')).map(|i| i + 1);
    let (name, version) = match at {
        Some(i) => (spec.get(..i)?, spec.get(i + 1..)),
        None => (spec, None),
    };
    if let Some(real) = version.and_then(|v| v.strip_prefix("npm:")) {
        return npm_spec(real);
    }
    form("npm", name, version)
}

/// A PEP 508 requirement as a command names it: `name`, `name==1.2.3`,
/// `name[extra]>=2`, `name===1.0`; only `==`/`===` keep the version.
fn pypi_spec(spec: &str) -> Option<String> {
    // Environment markers do not change what is installed where they hold.
    let spec = spec.split(';').next().unwrap_or_default();
    let end = spec
        .find(|c: char| !(c.is_ascii_alphanumeric() || "-._".contains(c)))
        .unwrap_or(spec.len());
    let (name, rest) = spec.split_at(end);
    let rest = rest
        .strip_prefix('[')
        .and_then(|r| r.split_once(']'))
        .map_or(rest, |(_, after)| after);
    let version = rest
        .strip_prefix("===")
        .or_else(|| rest.strip_prefix("=="))
        .filter(|v| !v.contains([',', '*']));
    if !rest.is_empty() && !rest.starts_with(['=', '<', '>', '~', '!', ',', ' ']) {
        return None;
    }
    form("pypi", name, version)
}

/// What one program does with packages: which words start an install, and
/// which options take a value (so it is not read as a package).
struct Installer {
    ecosystem: &'static str,
    /// Subcommand paths that install every package word after them.
    install: &'static [&'static [&'static str]],
    /// Subcommand paths that run one package, named by the first word
    /// after them (`npx`, `pnpm dlx`, `uvx`). An empty path: the program
    /// itself runs one.
    run: &'static [&'static [&'static str]],
    values: &'static [&'static str],
    /// The option whose value is the version (`--version` for cargo).
    version_option: &'static [&'static str],
}

const JS_VALUES: &[&str] = &[
    "--registry",
    "--prefix",
    "-w",
    "--workspace",
    "--filter",
    "-F",
    "--tag",
    "--cache",
    "--userconfig",
    "-C",
    "--dir",
    "--cwd",
    "--scope",
    "--omit",
    "--include",
    "--loglevel",
    "-p",
    "--package",
    "--call",
    "-c",
];
const PY_VALUES: &[&str] = &[
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-e",
    "--editable",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "-t",
    "--target",
    "--prefix",
    "--root",
    "--python-version",
    "--platform",
    "--implementation",
    "--abi",
    "--src",
    "--upgrade-strategy",
    "--log",
    "--cache-dir",
    "--trusted-host",
    "--report",
    "--python",
    "-p",
    "--index",
    "--default-index",
    "--group",
    "-G",
    "--extra",
    "--optional",
    "--source",
    "--with",
    "--from",
    "--directory",
    "--project",
];

fn installer(prog: &str) -> Option<Installer> {
    let js = |install: &'static [&'static [&'static str]], run| Installer {
        ecosystem: "npm",
        install,
        run,
        values: JS_VALUES,
        version_option: &[],
    };
    let py = |install: &'static [&'static [&'static str]], run| Installer {
        ecosystem: "pypi",
        install,
        run,
        values: PY_VALUES,
        version_option: &[],
    };
    let pip = prog
        .strip_prefix("pip")
        .is_some_and(|r| r.is_empty() || r.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    Some(match prog {
        "npm" => js(
            &[&["install"], &["i"], &["add"], &["isntall"], &["in"]],
            &[&["exec"], &["x"]],
        ),
        "npx" | "bunx" => js(&[], &[&[]]),
        "pnpm" => js(&[&["add"], &["install"], &["i"]], &[&["dlx"]]),
        "yarn" => js(&[&["add"], &["global", "add"]], &[&["dlx"]]),
        "bun" => js(&[&["add"], &["install"], &["i"]], &[&["x"]]),
        _ if pip => py(&[&["install"]], &[]),
        "uv" => py(
            &[&["pip", "install"], &["add"], &["tool", "install"]],
            &[&["tool", "run"]],
        ),
        "uvx" => py(&[], &[&[]]),
        "pipx" => py(&[&["install"]], &[&["run"]]),
        "poetry" => py(&[&["add"]], &[]),
        "cargo" => Installer {
            ecosystem: "crates",
            install: &[&["add"], &["install"]],
            run: &[],
            values: &[
                "--git",
                "--path",
                "--registry",
                "--index",
                "--features",
                "-F",
                "--rev",
                "--branch",
                "--tag",
                "-p",
                "--package",
                "--rename",
                "--target",
                "--root",
                "--bin",
                "--example",
                "--manifest-path",
                "-j",
                "--jobs",
                "--profile",
            ],
            version_option: &["--version", "--vers"],
        },
        "gem" => Installer {
            ecosystem: "gem",
            install: &[&["install"]],
            run: &[],
            values: &[
                "-i",
                "--install-dir",
                "--source",
                "-s",
                "-n",
                "--bindir",
                "--platform",
            ],
            version_option: &["-v", "--version"],
        },
        _ => return None,
    })
}

/// `pkg.install` for one simple command: its program basename and the words
/// after it. `python -m pip install x` is read as `pip install x`.
#[must_use]
pub(crate) fn install_forms(prog: &str, args: &[String]) -> Vec<String> {
    let is_python = prog
        .strip_prefix("python")
        .is_some_and(|r| r.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    if is_python {
        return match args {
            [m, module, rest @ ..] if m == "-m" && (module == "pip" || module == "pip3") => {
                install_forms("pip", rest)
            }
            _ => Vec::new(),
        };
    }
    let Some(inst) = installer(prog) else {
        return Vec::new();
    };
    // Words that are not options, with the version option's value.
    let mut words: Vec<&str> = Vec::new();
    let mut version: Option<&str> = None;
    let mut it = args.iter().map(String::as_str);
    while let Some(w) = it.next() {
        if w == "--" {
            break;
        }
        if let Some((opt, v)) = w.split_once('=').filter(|(o, _)| o.starts_with('-')) {
            if inst.version_option.contains(&opt) {
                version = Some(v);
            }
            continue;
        }
        if inst.version_option.contains(&w) {
            version = it.next();
        } else if inst.values.contains(&w) {
            it.next();
        } else if !w.starts_with('-') {
            words.push(w);
        }
    }
    let starts =
        |path: &[&str]| words.len() >= path.len() && words.iter().zip(path).all(|(a, b)| a == b);
    let (packages, one) = if let Some(p) = inst.install.iter().find(|p| starts(p)) {
        (words.get(p.len()..).unwrap_or_default(), false)
    } else if let Some(p) = inst.run.iter().find(|p| starts(p)) {
        (words.get(p.len()..).unwrap_or_default(), true)
    } else {
        return Vec::new();
    };
    let take = if one {
        packages.len().min(1)
    } else {
        packages.len()
    };
    packages
        .iter()
        .take(take)
        // Archives, URLs and paths are installs of no registry name; URL
        // installs are `clampd.pkg.url_install`'s.
        .filter(|spec| {
            !spec.contains("://")
                && ![".tgz", ".tar.gz", ".whl", ".zip", ".gem", ".crate"]
                    .iter()
                    .any(|x| spec.ends_with(x))
        })
        .filter_map(|spec| match inst.ecosystem {
            "npm" => npm_spec(spec),
            "pypi" => pypi_spec(spec),
            eco => {
                // `serde@1.0.100` (cargo), `rails:7.1.0` (gem).
                let (name, v) = spec
                    .split_once(['@', ':'])
                    .map_or((*spec, version), |(n, v)| (n, Some(v)));
                form(eco, name, v)
            }
        })
        .collect()
}

/// A dependency file an agent may write (doc 23 §15), by file name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Manifest {
    PackageJson,
    Requirements,
    Pyproject,
    CargoToml,
}

impl Manifest {
    /// The kind of dependency file `path` names, if any.
    pub(crate) fn of(path: &str) -> Option<Self> {
        let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
        match base {
            "package.json" => Some(Self::PackageJson),
            "pyproject.toml" => Some(Self::Pyproject),
            "Cargo.toml" => Some(Self::CargoToml),
            _ if base.starts_with("requirements") && base.ends_with(".txt") => {
                Some(Self::Requirements)
            }
            _ => None,
        }
    }

    /// `pkg.install` for the text written to such a file. JSON and TOML
    /// are read only when the text is the whole file; a requirements file
    /// line by line, so an edit's fragment counts too.
    pub(crate) fn forms(self, text: &str) -> Vec<String> {
        match self {
            Self::PackageJson => package_json(text),
            Self::Requirements => text
                .lines()
                .map(|l| l.split(" #").next().unwrap_or_default().trim())
                .filter(|l| {
                    !l.is_empty()
                        && !l.starts_with(['#', '-'])
                        && !l.contains("://")
                        && !l.contains(" @ ")
                })
                .filter_map(|l| pypi_spec(&l.replace([' ', '\t'], "")))
                .collect(),
            Self::Pyproject => pyproject(text),
            Self::CargoToml => cargo_toml(text),
        }
    }
}

/// A dependency's value that is a path, a URL or a git spec installs no
/// registry name.
fn local_or_remote(v: &str) -> bool {
    v.contains("://")
        || v.contains('/') && !v.starts_with("npm:")
        || ["file:", "link:", "git", "github:", "workspace:", "portal:"]
            .iter()
            .any(|p| v.starts_with(p))
}

fn package_json(text: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ]
    .iter()
    .filter_map(|k| v.get(k).and_then(serde_json::Value::as_object))
    .flatten()
    .filter_map(|(name, spec)| {
        let spec = spec.as_str()?;
        if local_or_remote(spec) {
            return None;
        }
        npm_spec(&format!("{name}@{spec}"))
    })
    .collect()
}

fn pyproject(text: &str) -> Vec<String> {
    let Ok(t) = toml::from_str::<toml::Table>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let pep508 = |v: Option<&toml::Value>, out: &mut Vec<String>| {
        for s in v.and_then(toml::Value::as_array).into_iter().flatten() {
            if let Some(s) = s
                .as_str()
                .filter(|s| !s.contains("://") && !s.contains(" @ "))
            {
                out.extend(pypi_spec(&s.replace([' ', '\t'], "")));
            }
        }
    };
    let project = t.get("project");
    pep508(project.and_then(|p| p.get("dependencies")), &mut out);
    let groups = [
        project.and_then(|p| p.get("optional-dependencies")),
        t.get("dependency-groups"),
    ];
    for g in groups
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_table)
    {
        for v in g.values() {
            pep508(Some(v), &mut out);
        }
    }
    // Poetry: `name = "1.2.3"` or `name = { version = … }`, by group.
    let poetry = t.get("tool").and_then(|x| x.get("poetry"));
    let mut tables: Vec<&toml::Table> = poetry
        .and_then(|p| p.get("dependencies"))
        .and_then(toml::Value::as_table)
        .into_iter()
        .collect();
    for g in poetry
        .and_then(|p| p.get("group"))
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|g| g.values())
    {
        tables.extend(g.get("dependencies").and_then(toml::Value::as_table));
    }
    for (name, spec) in tables.into_iter().flatten() {
        if name == "python" {
            continue;
        }
        let version = match spec {
            toml::Value::String(s) => Some(s.as_str()),
            toml::Value::Table(t) if !["path", "git", "url"].iter().any(|k| t.contains_key(*k)) => {
                t.get("version").and_then(toml::Value::as_str)
            }
            _ => continue,
        };
        out.extend(form("pypi", name, version));
    }
    out
}

/// A Cargo requirement is a range unless it starts with `=`.
fn cargo_exact(v: &str) -> Option<&str> {
    v.trim_start().starts_with('=').then_some(v)
}

fn cargo_toml(text: &str) -> Vec<String> {
    let Ok(t) = toml::from_str::<toml::Table>(text) else {
        return Vec::new();
    };
    const KINDS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    let mut tables: Vec<&toml::Table> = Vec::new();
    let mut owners: Vec<&toml::Table> = vec![&t];
    owners.extend(t.get("workspace").and_then(toml::Value::as_table));
    owners.extend(
        t.get("target")
            .and_then(toml::Value::as_table)
            .into_iter()
            .flat_map(|x| x.values())
            .filter_map(toml::Value::as_table),
    );
    for owner in owners {
        tables.extend(
            KINDS
                .iter()
                .filter_map(|k| owner.get(*k))
                .filter_map(toml::Value::as_table),
        );
    }
    let mut out = Vec::new();
    for (key, spec) in tables.into_iter().flatten() {
        let (name, version) = match spec {
            toml::Value::String(s) => (key.as_str(), cargo_exact(s)),
            toml::Value::Table(d) => {
                if ["path", "git", "workspace"]
                    .iter()
                    .any(|k| d.contains_key(*k))
                {
                    continue;
                }
                let name = d
                    .get("package")
                    .and_then(toml::Value::as_str)
                    .unwrap_or(key);
                (
                    name,
                    d.get("version")
                        .and_then(toml::Value::as_str)
                        .and_then(cargo_exact),
                )
            }
            _ => continue,
        };
        out.extend(form("crates", name, version));
    }
    out
}
