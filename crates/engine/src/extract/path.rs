//! Lexical path canonicalization (doc 01 §5a.2). Symlinks cannot be resolved
//! without IO: for delete targets the hook sends the links it found
//! (`Context::links`, doc 26 V9).

use super::{Context, Fact, FactValue, Out};

/// A folder relative paths may resolve against after a `cd` (OI-158).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Base {
    /// A known folder, absolute and canonical.
    At(String),
    /// A folder the extractor cannot know (`cd "$X"`, `cd -`, `popd`).
    Unknown,
}

/// What a path names relative to `base`: unresolved (`$PWD/<p>`, like a
/// path through a variable) when `base` is unknown and `p` is relative.
pub(super) fn canonical_in(p: &str, base: &Base, ctx: &Context<'_>) -> String {
    match base {
        Base::At(dir) => canonical(
            p,
            &Context {
                cwd: Some(dir),
                ..*ctx
            },
        ),
        Base::Unknown if !p.starts_with('/') && !p.starts_with('~') => format!("$PWD/{p}"),
        Base::Unknown => canonical(p, ctx),
    }
}

/// What `p` may name where the command is: one path before any `cd`, one
/// per folder it may be in after one, the most likely first.
pub(super) fn here(p: &str, out: &Out<'_>) -> Vec<String> {
    if out.here.is_empty() {
        return vec![canonical(p, out.ctx)];
    }
    let mut all: Vec<String> = Vec::new();
    for b in &out.here {
        let c = canonical_in(p, b, out.ctx);
        if !all.contains(&c) {
            all.push(c);
        }
    }
    all
}

/// Whether `p` is inside the workspace from every folder the command may
/// be in.
pub(super) fn is_inside_here(p: &str, out: &Out<'_>) -> bool {
    if out.here.is_empty() {
        return is_inside(p, out.ctx);
    }
    !(p.contains('$') || p.contains('`') || p.contains('\\'))
        && here(p, out).iter().all(|c| in_roots(c, out.ctx))
}

/// `~` expanded, relative paths joined to `cwd`, `.` and `..` resolved,
/// repeated slashes collapsed. `..` never climbs above `/`.
pub(super) fn canonical(p: &str, ctx: &Context<'_>) -> String {
    let expanded = match (ctx.home, p) {
        (Some(home), "~") => home.to_owned(),
        (Some(home), _) if p.starts_with("~/") => {
            format!("{home}/{}", p.get(2..).unwrap_or_default())
        }
        _ => p.to_owned(),
    };
    let joined = match ctx.cwd {
        Some(cwd) if !expanded.starts_with('/') && !expanded.starts_with('~') => {
            format!("{cwd}/{expanded}")
        }
        _ => expanded,
    };
    let absolute = joined.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for part in joined.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|l| *l != "..") {
                    parts.pop();
                } else if !absolute {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    let body = parts.join("/");
    if absolute {
        format!("/{body}")
    } else if body.is_empty() {
        ".".to_owned()
    } else {
        body
    }
}

fn inside(path: &str, root: &str) -> bool {
    root == "/"
        || path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// The real path of canonical, absolute `p` through the hook's links (doc
/// 26 V9): the longest link above `p`, or `p` itself when `follow_last`,
/// replaced by where it points. `None` when no link is on the way.
pub(super) fn real(p: &str, follow_last: bool, ctx: &Context<'_>) -> Option<String> {
    ctx.links
        .iter()
        .filter_map(|(link, to)| {
            if follow_last && p == link {
                return Some((link.len(), to.clone()));
            }
            let rest = p.strip_prefix(link.as_str())?.strip_prefix('/')?;
            Some((link.len(), format!("{}/{rest}", to.trim_end_matches('/'))))
        })
        .max_by_key(|(n, _)| *n)
        .map(|(_, r)| r)
}

/// Whether canonical `canon` is the home folder or a folder above it:
/// never inside, even when a root (a temp folder, doc 27 A5) holds it.
fn holds_home(canon: &str, ctx: &Context<'_>) -> bool {
    ctx.home
        .is_some_and(|h| inside(&canonical(h, &Context::default()), canon))
}

/// Whether extra root `root` (a temp folder) holds the home folder and
/// `canon` is in it: the root then does not count for `canon` (doc 27 A5).
/// The workspace root is not limited, so an agent started in `~` works.
fn home_in_root(root: &str, canon: &str, ctx: &Context<'_>) -> bool {
    ctx.home.is_some_and(|h| {
        let h = canonical(h, &Context::default());
        inside(&h, root) && inside(canon, &h)
    })
}

/// Whether real path `r` is inside the workspace or an extra root, each
/// resolved through the links as well.
pub(super) fn in_real_roots(r: &str, ctx: &Context<'_>) -> bool {
    let Some(ws) = ctx.workspace else {
        return false;
    };
    if holds_home(r, ctx) {
        return false;
    }
    let real_root = |root: &str| {
        let c = canonical(root, &Context::default());
        real(&c, true, ctx).unwrap_or(c)
    };
    inside(r, &real_root(ws))
        || ctx.extra_roots.iter().any(|root| {
            let c = real_root(root);
            inside(r, &c) && !home_in_root(&c, r, ctx)
        })
}

/// Record one path and update the workspace check.
/// Whether `p` resolves inside the workspace or an extra root. Unresolvable
/// paths (variables, substitutions, relative without a cwd, no workspace)
/// are not inside.
pub(super) fn is_inside(p: &str, ctx: &Context<'_>) -> bool {
    if p.contains('$') || p.contains('`') || p.contains('\\') {
        return false;
    }
    in_roots(&canonical(p, ctx), ctx)
}

/// Whether a canonical path is inside the workspace or an extra root.
pub(super) fn in_roots(canon: &str, ctx: &Context<'_>) -> bool {
    let Some(ws) = ctx.workspace else {
        return false;
    };
    canon.starts_with('/')
        && !holds_home(canon, ctx)
        && (inside(canon, &canonical(ws, &Context::default()))
            || ctx.extra_roots.iter().any(|r| {
                let r = canonical(r, &Context::default());
                inside(canon, &r) && !home_in_root(&r, canon, ctx)
            }))
}

pub(super) fn record(p: &str, source: &str, out: &mut Out<'_>) {
    for canon in here(p, out) {
        record_canonical(p, &canon, source, out);
    }
}

fn record_canonical(p: &str, canon: &str, source: &str, out: &mut Out<'_>) {
    if canon.starts_with('/')
        && let Some(ws) = out.ctx.workspace
    {
        let root = canonical(ws, &Context::default());
        let this = out.is_own(p)
            || inside(canon, &root)
            || out
                .ctx
                .extra_roots
                .iter()
                .any(|r| inside(canon, &canonical(r, &Context::default())));
        out.workspace = Some(match out.workspace.take() {
            Some((all, first)) => (all && this, first),
            None => (this, source.to_owned()),
        });
    }
    out.push_str(Fact::FsPath, canon, source);
    if out.ctx.control.iter().any(|c| inside(canon, c)) {
        out.push(Fact::FsControl, FactValue::Bool(true), source);
    }
}

/// A shell word that names a file.
pub(super) fn looks_like_path(w: &str) -> bool {
    !w.is_empty()
        && !w.starts_with('-')
        && !w.contains("://")
        && (w.starts_with('/') || w.starts_with('~') || w.starts_with('.') || w.contains('/'))
}
