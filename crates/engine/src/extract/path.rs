//! Lexical path canonicalization (doc 01 §5a.2). Symlinks cannot be resolved
//! without IO; the runtime may add `fs.real_path` later.

use super::{Context, Fact, Out};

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

/// Record one path and update the workspace check.
/// Whether `p` resolves inside the workspace or an extra root. Unresolvable
/// paths (variables, substitutions, relative without a cwd, no workspace)
/// are not inside.
pub(super) fn is_inside(p: &str, ctx: &Context<'_>) -> bool {
    if p.contains('$') || p.contains('`') || p.contains('\\') {
        return false;
    }
    let canon = canonical(p, ctx);
    let Some(ws) = ctx.workspace else {
        return false;
    };
    canon.starts_with('/')
        && (inside(&canon, &canonical(ws, &Context::default()))
            || ctx
                .extra_roots
                .iter()
                .any(|r| inside(&canon, &canonical(r, &Context::default()))))
}

pub(super) fn record(p: &str, source: &str, out: &mut Out<'_>) {
    let canon = canonical(p, out.ctx);
    if canon.starts_with('/')
        && let Some(ws) = out.ctx.workspace
    {
        let root = canonical(ws, &Context::default());
        let this = out.is_own(p)
            || inside(&canon, &root)
            || out
                .ctx
                .extra_roots
                .iter()
                .any(|r| inside(&canon, &canonical(r, &Context::default())));
        out.workspace = Some(match out.workspace.take() {
            Some((all, first)) => (all && this, first),
            None => (this, source.to_owned()),
        });
    }
    out.push_str(Fact::FsPath, &canon, source);
}

/// A shell word that names a file.
pub(super) fn looks_like_path(w: &str) -> bool {
    !w.is_empty()
        && !w.starts_with('-')
        && !w.contains("://")
        && (w.starts_with('/') || w.starts_with('~') || w.starts_with('.') || w.contains('/'))
}
