#![no_main]
//! The normalizer never panics, respects its budgets and is deterministic.
use clampd_engine::normalize::{Limits, View, normalize};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let limits = Limits {
        max_input_bytes: 4096,
        max_variant_bytes: 8192,
        max_total_bytes: 32 * 1024,
        ..Limits::default()
    };
    let a = normalize(text, &limits);
    assert!(a.variants.len() <= limits.max_variants);
    assert_eq!(a.variants.first().map(|v| v.view), Some(View::Raw));
    for v in a.variants.iter().skip(1) {
        assert!(v.text.len() <= limits.max_variant_bytes);
    }
    assert_eq!(a, normalize(text, &limits));
});
