#![no_main]
//! Arbitrary JSON arguments with wildcard bindings never panic.
use clampd_engine::extract::{Binding, Context, ExtractLimits, ExtractSpec, Parser, extract};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(args) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let spec = ExtractSpec {
        bindings: vec![
            Binding {
                pointer: "/*/command".into(),
                parser: Parser::Shell,
            },
            Binding {
                pointer: "/a/*/b".into(),
                parser: Parser::Path,
            },
            Binding {
                pointer: "".into(),
                parser: Parser::Url,
            },
        ],
    };
    let _ = extract(&spec, &args, &Context::default(), &ExtractLimits::default());
});
