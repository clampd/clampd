//! SQL facts from `sqlparser` (doc 01 §5a.2). Recursion is limited by the
//! parser's own counter; the stack-growing `recursive` feature is off.

use super::{Fact, FactValue, Out, Parser, SqlDialect};
use sqlparser::ast::{Statement, visit_relations};
use sqlparser::dialect::{
    Dialect, GenericDialect, MsSqlDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect,
};
use sqlparser::parser::Parser as SqlParser;
use std::ops::ControlFlow;

pub(super) fn record(sql: &str, dialect: SqlDialect, source: &str, out: &mut Out<'_>) {
    out.push_str(Fact::SqlText, sql, source);
    let d: &dyn Dialect = match dialect {
        SqlDialect::Generic => &GenericDialect {},
        SqlDialect::Postgres => &PostgreSqlDialect {},
        SqlDialect::MySql => &MySqlDialect {},
        SqlDialect::Sqlite => &SQLiteDialect {},
        SqlDialect::MsSql => &MsSqlDialect {},
    };
    let parsed = SqlParser::new(d)
        .with_recursion_limit(out.limits.sql_recursion)
        .try_with_sql(sql)
        .and_then(|mut p| p.parse_statements());
    let statements = match parsed {
        Ok(s) => s,
        Err(e) => {
            out.fail(Parser::Sql(dialect), source, &e.to_string());
            return;
        }
    };
    let mut has_where: Option<bool> = None;
    for st in &statements {
        out.push_str(Fact::SqlKind, kind(st), source);
        let selection = match st {
            Statement::Update(u) => Some(u.selection.is_some()),
            Statement::Delete(d) => Some(d.selection.is_some()),
            _ => None,
        };
        if let Some(w) = selection {
            has_where = Some(has_where.unwrap_or(true) && w);
        }
    }
    let mut tables: Vec<String> = Vec::new();
    let mut add = |name: String| {
        if !tables.contains(&name) {
            tables.push(name);
        }
    };
    // DDL targets are not "relations" to the visitor; take them directly.
    for st in &statements {
        match st {
            Statement::Drop { names, .. } => {
                names.iter().for_each(|n| add(n.to_string().to_lowercase()))
            }
            Statement::Truncate(t) => t
                .table_names
                .iter()
                .for_each(|t| add(t.name.to_string().to_lowercase())),
            Statement::AlterTable(a) => add(a.name.to_string().to_lowercase()),
            _ => {}
        }
    }
    let _ = visit_relations(&statements, |rel| {
        add(rel.to_string().to_lowercase());
        ControlFlow::<()>::Continue(())
    });
    for t in tables {
        out.push_str(Fact::SqlTable, &t, source);
    }
    if let Some(w) = has_where {
        out.push(Fact::SqlHasWhere, FactValue::Bool(w), source);
    }
}

fn kind(st: &Statement) -> &'static str {
    match st {
        Statement::Query(_) => "select",
        Statement::Insert(_) => "insert",
        Statement::Update(_) => "update",
        Statement::Delete(_) => "delete",
        Statement::Merge(_) => "merge",
        Statement::Drop { .. } => "drop",
        Statement::Truncate(_) => "truncate",
        Statement::AlterTable(_) => "alter",
        Statement::CreateTable(_) => "create",
        Statement::Grant(_) | Statement::GrantRole(_) => "grant",
        Statement::Revoke(_) | Statement::RevokeRole(_) => "revoke",
        Statement::Copy { .. } => "copy",
        _ => "other",
    }
}
