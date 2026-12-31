//! Where the policy comes from (doc 09 §3): a profile, the embedded
//! baseline pack, and pack directories.

use std::path::{Path, PathBuf};

use clampd_engine::bundle::{Bundle, BundleSources};
use clampd_engine::pack::{CompileError, Source};

/// Largest pack file read, and largest pack, in bytes.
const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_PACK: u64 = 64 * 1024 * 1024;
/// Most files in one pack directory.
const MAX_FILES: usize = 10_000;

/// The built-in profile when none is given.
pub const DEFAULT_PROFILE: &str = "[profile]\nmode = \"laptop_dev\"\n";
/// Profile modes.
pub const MODES: [&str; 4] = ["laptop_dev", "managed", "ci", "server"];
/// The built-in pack a CI run adds (doc 11 §10).
pub const CI_PACK: &str = "ci-pr-agent";

/// A pack's files, as `(path relative to the pack, text)`, sorted by path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pack {
    /// The pack id from `pack.toml`, or the directory name if it has none.
    pub id: String,
    /// Where it came from: a directory, or `built-in`.
    pub origin: String,
    /// Its files.
    pub files: Vec<(String, String)>,
}

impl Pack {
    /// The embedded baseline pack.
    #[must_use]
    pub fn baseline() -> Self {
        Self::from_files(
            "built-in".into(),
            clampd_packs::baseline()
                .iter()
                .map(|(p, t)| ((*p).to_owned(), (*t).to_owned()))
                .collect(),
            "baseline",
        )
    }

    /// An embedded pack by name (`ci-pr-agent`), if there is one.
    #[must_use]
    pub fn builtin(name: &str) -> Option<Self> {
        clampd_packs::files(name).map(|f| {
            Self::from_files(
                "built-in".into(),
                f.iter()
                    .map(|(p, t)| ((*p).to_owned(), (*t).to_owned()))
                    .collect(),
                name,
            )
        })
    }

    /// Whether its `pack.toml` says `default = true` (doc 23 D1).
    fn is_default(&self) -> bool {
        self.files
            .iter()
            .find(|(p, _)| p == "pack.toml")
            .and_then(|(_, t)| t.parse::<toml::Table>().ok())
            .and_then(|t| t.get("default").and_then(toml::Value::as_bool))
            .unwrap_or(false)
    }

    fn from_files(origin: String, mut files: Vec<(String, String)>, fallback: &str) -> Self {
        files.sort();
        let id = files
            .iter()
            .find(|(p, _)| p == "pack.toml")
            .and_then(|(_, t)| t.parse::<toml::Table>().ok())
            .and_then(|t| t.get("id").and_then(toml::Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| fallback.to_owned());
        Self { id, origin, files }
    }

    /// Files under `prefix` (for example `fixtures/attack/`).
    pub fn files_under<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.files
            .iter()
            .filter(move |(p, _)| p.starts_with(prefix))
            .map(|(p, t)| (p.as_str(), t.as_str()))
    }
}

/// Read a pack directory. Hidden files and directories are skipped;
/// everything else must be UTF-8 text.
pub fn read_pack_dir(dir: &Path) -> Result<Pack, String> {
    let mut files = Vec::new();
    let mut total = 0;
    walk(dir, dir, &mut files, &mut total)?;
    let fallback = dir
        .file_name()
        .map_or_else(|| "pack".into(), |n| n.to_string_lossy().into_owned());
    Ok(Pack::from_files(
        dir.display().to_string(),
        files,
        &fallback,
    ))
}

fn walk(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, String)>,
    total: &mut u64,
) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = entry.path();
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let kind = entry
            .file_type()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if kind.is_dir() {
            walk(root, &path, out, total)?;
        } else if kind.is_file() {
            let len = entry
                .metadata()
                .map_err(|e| format!("{}: {e}", path.display()))?
                .len();
            *total += len;
            if len > MAX_FILE || *total > MAX_PACK || out.len() >= MAX_FILES {
                return Err(format!("{}: pack too large", root.display()));
            }
            let text =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let rel = path
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            out.push((rel, text));
        } else {
            // Symbolic links are not followed: a pack is a plain directory.
            return Err(format!(
                "{}: not a regular file or directory",
                path.display()
            ));
        }
    }
    Ok(())
}

/// What the user asked for on the command line.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    /// `--profile`.
    pub profile: Option<PathBuf>,
    /// `--pack`, repeatable.
    pub packs: Vec<PathBuf>,
    /// `--no-baseline`.
    pub no_baseline: bool,
    /// The project directory searched for `.clampd/` (normally the current
    /// directory).
    pub project: PathBuf,
}

/// A profile and packs, read from disk.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Profile text and where it came from.
    pub profile: Source,
    /// Packs in load order: the baseline first.
    pub packs: Vec<Pack>,
    /// `exceptions.toml` files (doc 10 §7.2), in load order.
    pub exceptions: Vec<Source>,
}

impl Policy {
    /// Read what `sel` names (doc 09 §3).
    pub fn load(sel: &Selection) -> Result<Self, String> {
        let dot = sel.project.join(".clampd");
        let profile_path = sel
            .profile
            .clone()
            .or_else(|| Some(dot.join("profile.toml")).filter(|p| p.is_file()));
        let profile = match profile_path {
            Some(p) => Source {
                name: p.display().to_string(),
                toml: std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?,
            },
            None => Source {
                name: "built-in profile".into(),
                toml: DEFAULT_PROFILE.into(),
            },
        };
        let mut packs = Vec::new();
        let builtins = !sel.no_baseline;
        if builtins {
            packs.push(Pack::baseline());
        }
        let dirs = if sel.packs.is_empty() {
            discover(&dot.join("packs"))?
        } else {
            sel.packs.clone()
        };
        for d in dirs {
            packs.push(read_pack_dir(&d)?);
        }
        let mut exceptions = Vec::new();
        let ex = dot.join("exceptions.toml");
        if ex.is_file() {
            exceptions.push(Source {
                name: ex.display().to_string(),
                toml: std::fs::read_to_string(&ex).map_err(|e| format!("{}: {e}", ex.display()))?,
            });
        }
        let mut policy = Self {
            profile,
            packs,
            exceptions,
        };
        if builtins {
            policy.add_builtins(false);
        }
        Ok(policy)
    }

    /// Add the built-in packs after the baseline (doc 23 D1): in a CI run
    /// the CI pack, then every built-in pack with `default = true`, then
    /// those the profile's `[profile] packs` names, each once. A name that
    /// is no built-in pack is not added, so the compile reports it.
    pub fn add_builtins(&mut self, ci: bool) {
        let named: Vec<String> = self
            .profile
            .toml
            .parse::<toml::Table>()
            .ok()
            .and_then(|t| {
                t.get("profile")
                    .and_then(|p| p.get("packs"))
                    .and_then(toml::Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(toml::Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
            })
            .unwrap_or_default();
        let embedded: Vec<Pack> = clampd_packs::PACKS
            .iter()
            .filter(|(name, _)| *name != "baseline")
            .filter_map(|(name, _)| Pack::builtin(name))
            .collect();
        let ci_pack = embedded
            .iter()
            .filter(|_| ci)
            .filter(|p| p.id == format!("clampd/{CI_PACK}"));
        let defaults = embedded.iter().filter(|p| p.is_default());
        let by_name = named
            .iter()
            .filter_map(|id| embedded.iter().find(|p| &p.id == id));
        let mut at = self
            .packs
            .iter()
            .take_while(|p| p.origin == "built-in")
            .count();
        for p in ci_pack.chain(defaults).chain(by_name) {
            if !self.packs.iter().any(|x| x.id == p.id) {
                self.packs.insert(at, p.clone());
                at += 1;
            }
        }
    }

    /// Bundle sources, with the profile's mode replaced when `mode` is given.
    pub fn sources(&self, mode: Option<&str>) -> Result<BundleSources, Vec<CompileError>> {
        let err = |source: &str, message: String| {
            vec![CompileError {
                source: source.to_owned(),
                rule: None,
                message,
            }]
        };
        let mut profile = self.profile.clone();
        if let Some(m) = mode {
            if !MODES.contains(&m) {
                return Err(err("--mode", format!("{m:?} is not one of {MODES:?}")));
            }
            let mut t: toml::Table = profile
                .toml
                .parse()
                .map_err(|e| err(&profile.name, format!("{e}")))?;
            let section = t
                .entry("profile")
                .or_insert_with(|| toml::Value::Table(toml::Table::new()));
            let Some(section) = section.as_table_mut() else {
                return Err(err(&profile.name, "[profile] is not a table".into()));
            };
            section.insert("mode".into(), toml::Value::String(m.into()));
            profile.toml = toml::to_string(&t).map_err(|e| err(&profile.name, e.to_string()))?;
        }
        let mut s = BundleSources::with_profile(profile);
        for p in &self.packs {
            let files: Vec<(&str, &str)> = p
                .files
                .iter()
                .map(|(a, b)| (a.as_str(), b.as_str()))
                .collect();
            s.add_pack(&files)?;
        }
        s.exceptions.clone_from(&self.exceptions);
        Ok(s)
    }

    /// Compile strictly.
    pub fn compile(&self, mode: Option<&str>) -> Result<Bundle, Vec<CompileError>> {
        Bundle::compile(&self.sources(mode)?)
    }

    /// The profile's own mode, or `laptop_dev` when it cannot be read.
    #[must_use]
    pub fn mode(&self) -> String {
        self.profile
            .toml
            .parse::<toml::Table>()
            .ok()
            .and_then(|t| {
                t.get("profile")
                    .and_then(|p| p.get("mode"))
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "laptop_dev".into())
    }

    /// Whether the profile says `enforce = "observe"`: record what would
    /// have happened and change nothing.
    #[must_use]
    pub fn observes(&self) -> bool {
        self.profile
            .toml
            .parse::<toml::Table>()
            .ok()
            .and_then(|t| {
                t.get("profile")
                    .and_then(|p| p.get("enforce"))
                    .and_then(toml::Value::as_str)
                    .map(|e| e == "observe")
            })
            .unwrap_or(false)
    }

    /// The opt-in masking groups the profile's `[masking]` turns on
    /// (doc 23 §5.5).
    #[must_use]
    pub fn masking(&self) -> Vec<String> {
        clampd_engine::bundle::masking(&self.profile.toml)
    }
}

/// Pack directories under `.clampd/packs/`: those holding a `pack.toml`,
/// sorted by name. A missing directory means none.
fn discover(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.join("pack.toml").is_file() {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}
