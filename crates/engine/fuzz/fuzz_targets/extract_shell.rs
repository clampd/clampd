#![no_main]
//! The shell extractor never panics, respects its limits and is deterministic.
use clampd_engine::extract::{Binding, Context, ExtractLimits, ExtractSpec, Parser, extract};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|cmd: &str| {
    let spec = ExtractSpec {
        bindings: vec![Binding {
            pointer: "/c".into(),
            parser: Parser::Shell,
        }],
    };
    let ctx = Context {
        cwd: Some("/w"),
        home: Some("/h"),
        workspace: Some("/w"),
        extra_roots: &[],
        links: &[],
        control: &[],
    };
    let limits = ExtractLimits::default();
    let args = serde_json::json!({ "c": cmd });
    let a = extract(&spec, &args, &ctx, &limits);
    assert!(a.entries.len() <= limits.max_facts);
    assert_eq!(a, extract(&spec, &args, &ctx, &limits));
});
