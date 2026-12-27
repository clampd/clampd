//! Tool name → action class (doc 08 §3.2), so adapters never invent a class.

use std::collections::BTreeMap;
use std::str::FromStr;

use globset::{GlobBuilder, GlobMatcher};
use serde::Deserialize;

use crate::contracts::primitives::ActionClass;
use crate::policy::{Taxonomy, UNKNOWN};

/// Clients a tool map entry can name.
pub const CLIENTS: &[&str] = &["claude-code", "cursor", "copilot", "mcp", "proxy", "any"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    tool: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    client: String,
    name: Option<String>,
    pattern: Option<String>,
    action: String,
}

#[derive(Debug, Clone)]
struct Pattern {
    client: String,
    text: String,
    glob: GlobMatcher,
    action: ActionClass,
}

/// Every tool map of a bundle.
#[derive(Debug, Clone, Default)]
pub struct ToolMap {
    exact: BTreeMap<(String, String), ActionClass>,
    patterns: Vec<Pattern>,
}

impl ToolMap {
    /// The class for `tool` as named by `client`: an exact entry for the
    /// client, then for `any`; then the longest matching pattern (client
    /// before `any`). `None` means unmapped: the caller uses `unknown`.
    #[must_use]
    pub fn lookup(&self, client: &str, tool: &str) -> Option<ActionClass> {
        for c in [client, "any"] {
            if let Some(a) = self.exact.get(&(c.to_owned(), tool.to_owned())) {
                return Some(a.clone());
            }
        }
        for c in [client, "any"] {
            let best = self
                .patterns
                .iter()
                .filter(|p| p.client == c && p.glob.is_match(tool))
                .max_by(|a, b| a.text.len().cmp(&b.text.len()).then(b.text.cmp(&a.text)));
            if let Some(p) = best {
                return Some(p.action.clone());
            }
        }
        None
    }

    /// Every entry: `(client, name or pattern, is pattern, class)`.
    #[must_use]
    pub fn describe(&self) -> Vec<(String, String, bool, ActionClass)> {
        self.exact
            .iter()
            .map(|((c, n), a)| (c.clone(), n.clone(), false, a.clone()))
            .chain(
                self.patterns
                    .iter()
                    .map(|p| (p.client.clone(), p.text.clone(), true, p.action.clone())),
            )
            .collect()
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.exact.len() + self.patterns.len()
    }

    /// Whether the map is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Parse one `tools.toml` into `map`.
pub(crate) fn parse(text: &str, taxonomy: &Taxonomy, map: &mut ToolMap) -> Result<(), Vec<String>> {
    let file: File = toml::from_str(text).map_err(|e| vec![format!("tools: {e}")])?;
    let mut errors = Vec::new();
    for (i, e) in file.tool.iter().enumerate() {
        let at = e.name.as_deref().or(e.pattern.as_deref()).unwrap_or("?");
        if !CLIENTS.contains(&e.client.as_str()) {
            errors.push(format!("tool {at:?}: client must be one of {CLIENTS:?}"));
            continue;
        }
        let action = match ActionClass::from_str(&e.action) {
            Ok(a) if taxonomy.contains(&a) && e.action != UNKNOWN => a,
            _ => {
                errors.push(format!(
                    "tool {at:?}: action {:?} is not in the taxonomy",
                    e.action
                ));
                continue;
            }
        };
        match (&e.name, &e.pattern) {
            (Some(name), None) if !name.is_empty() => {
                if map
                    .exact
                    .insert((e.client.clone(), name.clone()), action)
                    .is_some()
                {
                    errors.push(format!("tool {name:?} for {:?} is mapped twice", e.client));
                }
            }
            (None, Some(p)) if !p.is_empty() => {
                if map
                    .patterns
                    .iter()
                    .any(|q| q.client == e.client && &q.text == p)
                {
                    errors.push(format!("pattern {p:?} for {:?} is mapped twice", e.client));
                    continue;
                }
                match GlobBuilder::new(p).literal_separator(false).build() {
                    Ok(g) => map.patterns.push(Pattern {
                        client: e.client.clone(),
                        text: p.clone(),
                        glob: g.compile_matcher(),
                        action,
                    }),
                    Err(err) => errors.push(format!("tool entry {i}: bad pattern {p:?}: {err}")),
                }
            }
            _ => errors.push(format!(
                "tool entry {i}: give exactly one of name or pattern"
            )),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}
