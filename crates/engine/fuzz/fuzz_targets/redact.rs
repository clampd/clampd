//! Masking (doc 12 §6, OI-83): any text masks without a panic, and the
//! masked text has nothing left for the same patterns to find.
#![no_main]

use std::sync::OnceLock;

use clampd_engine::detect::redact::Redactor;
use clampd_engine::pack::Source;
use libfuzzer_sys::fuzz_target;

fn redactor() -> &'static Redactor {
    static R: OnceLock<Redactor> = OnceLock::new();
    R.get_or_init(|| {
        let sources: Vec<Source> = clampd_packs::baseline()
            .iter()
            .filter(|(p, _)| p.starts_with("detectors/"))
            .map(|(p, t)| Source {
                name: (*p).to_owned(),
                toml: (*t).to_owned(),
            })
            .collect();
        Redactor::compile(&sources, &[]).expect("the baseline compiles")
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let r = redactor();
    if let Some((out, masked)) = r.redact(text) {
        assert!(!masked.is_empty());
        assert!(out.contains("«masked: "));
        assert!(
            r.redact(&out).is_none(),
            "something left to mask in {out:?}"
        );
    }
});
