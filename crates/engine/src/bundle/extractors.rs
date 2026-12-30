//! `[[extractor]]`: which arguments of a tool (or of every tool of an action
//! class) are parsed as shell, path, URL or SQL (03b §4.6, doc 01 §5a).

use std::collections::BTreeMap;
use std::str::FromStr;

use serde::Deserialize;

use super::profile::covers;
use crate::contracts::primitives::ActionClass;
use crate::extract::{Binding, ExtractSpec, Parser, SqlDialect};
use crate::policy::Taxonomy;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    extractor: Vec<Spec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    tool: Option<String>,
    action: Option<String>,
    bind: Vec<BindSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BindSpec {
    pointer: String,
    parser: String,
}

/// Compiled extractor bindings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extractors {
    by_tool: BTreeMap<String, ExtractSpec>,
    by_action: Vec<(ActionClass, ExtractSpec)>,
}

impl Extractors {
    /// Bindings for a call: by tool name, else the nearest action class, else none.
    #[must_use]
    pub fn for_call(&self, tool: &str, action: &ActionClass) -> Option<&ExtractSpec> {
        self.by_tool.get(tool).or_else(|| {
            self.by_action
                .iter()
                .filter(|(c, _)| covers(c, action))
                .max_by_key(|(c, _)| c.as_str().len())
                .map(|(_, s)| s)
        })
    }

    /// Every binding set: `(tool name, None)` or `(None, action class)`, with
    /// the parsers it uses.
    #[must_use]
    pub fn describe(&self) -> Vec<(Option<String>, Option<ActionClass>, Vec<Parser>)> {
        let parsers = |s: &ExtractSpec| s.bindings.iter().map(|b| b.parser).collect::<Vec<_>>();
        self.by_tool
            .iter()
            .map(|(t, s)| (Some(t.clone()), None, parsers(s)))
            .chain(
                self.by_action
                    .iter()
                    .map(|(c, s)| (None, Some(c.clone()), parsers(s))),
            )
            .collect()
    }

    /// Number of tool and action entries.
    #[must_use]
    pub fn len(&self) -> (usize, usize) {
        (self.by_tool.len(), self.by_action.len())
    }
}

fn parser(s: &str) -> Result<Parser, String> {
    Ok(match s {
        "shell" => Parser::Shell,
        "path" => Parser::Path,
        "tree" => Parser::Tree,
        "url" => Parser::Url,
        "text" => Parser::Text,
        "patch" => Parser::Patch,
        "sql" => Parser::Sql(SqlDialect::Generic),
        "sql.postgres" => Parser::Sql(SqlDialect::Postgres),
        "sql.mysql" => Parser::Sql(SqlDialect::MySql),
        "sql.sqlite" => Parser::Sql(SqlDialect::Sqlite),
        "sql.mssql" => Parser::Sql(SqlDialect::MsSql),
        other => {
            return Err(format!(
                "parser {other:?} must be shell, path, tree, url, text, patch, sql or sql.<postgres|mysql|sqlite|mssql>"
            ));
        }
    })
}

/// Add one file's extractors; errors are per entry.
pub(crate) fn parse(
    text: &str,
    taxonomy: &Taxonomy,
    into: &mut Extractors,
) -> Result<(), Vec<(Option<String>, String)>> {
    let file: File = toml::from_str(text).map_err(|e| vec![(None, format!("extractors: {e}"))])?;
    let mut errors = Vec::new();
    for s in file.extractor {
        let name = s.tool.clone().or_else(|| s.action.clone());
        match entry(&s, taxonomy) {
            Ok(spec) => match (&s.tool, &s.action) {
                (Some(t), None) => {
                    if into.by_tool.insert(t.clone(), spec).is_some() {
                        errors.push((name, format!("tool {t:?} has two extractors")));
                    }
                }
                (None, Some(a)) => match ActionClass::from_str(a) {
                    Ok(c) if taxonomy.contains(&c) => {
                        if into.by_action.iter().any(|(x, _)| x == &c) {
                            errors.push((name, format!("action {a:?} has two extractors")));
                        } else {
                            into.by_action.push((c, spec));
                        }
                    }
                    _ => errors.push((name, format!("action class {a:?} is not in the taxonomy"))),
                },
                _ => errors.push((name, "set exactly one of tool or action".into())),
            },
            Err(m) => errors.push((name, m)),
        }
    }
    into.by_action.sort_by(|a, b| a.0.cmp(&b.0));
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn entry(s: &Spec, _taxonomy: &Taxonomy) -> Result<ExtractSpec, String> {
    if s.bind.is_empty() {
        return Err("bind must not be empty".into());
    }
    let bindings = s
        .bind
        .iter()
        .map(|b| {
            if !(b.pointer.is_empty() || b.pointer.starts_with('/')) {
                return Err(format!(
                    "pointer {:?} must be a JSON pointer (\"\" or starting with /)",
                    b.pointer
                ));
            }
            Ok(Binding {
                pointer: b.pointer.clone(),
                parser: parser(&b.parser)?,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ExtractSpec { bindings })
}
