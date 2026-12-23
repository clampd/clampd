//! `clampd policy simulate` log readers (doc 09 §7) on arbitrary text: no
//! panic, every line either yields calls or is counted as skipped, and a
//! parsed time formats back to itself.
#![no_main]

use clampd_policy::logs;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut r = logs::Read::default();
    logs::read_text(text, None, &mut r);
    let lines = text.lines().filter(|l| !l.trim().is_empty()).count() as u64;
    let skipped: u64 = r.skipped.values().sum();
    assert!(skipped <= lines);
    if let Some(ms) = logs::parse_time(text.trim()) {
        if (0..=253_402_300_799_999).contains(&ms) {
            assert_eq!(
                logs::parse_time(&logs::format_time(ms)),
                Some(ms),
                "{text:?}"
            );
        }
    }
});
