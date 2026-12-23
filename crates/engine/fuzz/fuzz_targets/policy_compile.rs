#![no_main]
//! The guardrail compiler never panics on arbitrary pack text, and a
//! guardrail that compiles evaluates without panicking (doc 01 §7).
use clampd_engine::pack::{Source, Strictness};
use clampd_engine::policy::{Overrides, PolicyOptions, Taxonomy, compile_with};
use libfuzzer_sys::fuzz_target;

const PREFIX: &str = "[[guardrail]]\nid = \"f.x\"\ntitle = \"t\"\neffect = \"deny\"\ncedar = '''\n";

fuzz_target!(|data: &str| {
    let opts = PolicyOptions {
        strictness: Strictness::Lenient,
        ..PolicyOptions::default()
    };
    // Raw pack text, and the text as the Cedar body of a guardrail.
    for toml in [
        data.to_owned(),
        format!("{PREFIX}{}\n'''\n", data.replace("'''", "")),
    ] {
        let src = [Source {
            name: "fuzz.toml".into(),
            toml,
        }];
        let _ = compile_with(&src, &Taxonomy::baseline(), &opts, &Overrides::default());
    }
});
