#![no_main]
//! The SQL, URL and path extractors never panic on any string.
use clampd_engine::extract::{
    Binding, Context, ExtractLimits, ExtractSpec, Parser, SqlDialect, extract,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|s: &str| {
    let bind = |pointer: &str, parser| Binding {
        pointer: pointer.into(),
        parser,
    };
    let spec = ExtractSpec {
        bindings: vec![
            bind("/v", Parser::Sql(SqlDialect::Generic)),
            bind("/v", Parser::Sql(SqlDialect::Postgres)),
            bind("/v", Parser::Sql(SqlDialect::MySql)),
            bind("/v", Parser::Url),
            bind("/v", Parser::Path),
        ],
    };
    let ctx = Context {
        cwd: Some("/w"),
        home: Some("/h"),
        workspace: Some("/w"),
        extra_roots: &[],
        links: &[],
        control: &[],
    };
    let _ = extract(
        &spec,
        &serde_json::json!({ "v": s }),
        &ctx,
        &ExtractLimits::default(),
    );
});
