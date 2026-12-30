#![no_main]
//! The patch extractor never panics and is deterministic. A patch that
//! parses has no text left but its added lines; one that does not keeps its
//! whole text, so nothing it says goes unscanned.
use clampd_engine::extract::{Binding, Context, ExtractLimits, ExtractSpec, Fact, Parser, extract};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|patch: &str| {
    let spec = ExtractSpec {
        bindings: vec![Binding {
            pointer: String::new(),
            parser: Parser::Patch,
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
    let args = serde_json::Value::String(patch.to_owned());
    let a = extract(&spec, &args, &ctx, &limits);
    assert!(a.entries.len() <= limits.max_facts);
    assert_eq!(a, extract(&spec, &args, &ctx, &limits));
    let raw_kept = a.values(Fact::Text).any(|v| v.as_str() == Some(patch));
    if a.failures.is_empty() {
        assert!(a.values(Fact::FsPath).next().is_some());
    } else {
        assert!(raw_kept);
    }
});
