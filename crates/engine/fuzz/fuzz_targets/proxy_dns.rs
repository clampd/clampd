//! The job resolver's DNS reader (doc 16 §10.2) on any bytes: it never
//! panics, a query's name is a lowercase DNS name, a refusal of it reads
//! back as a refusal of the same question, and a response is read without
//! panicking or looping whatever its pointers say.

#![no_main]

use clampd_proxy::dns::{answers, query, refused, servfail};
use libfuzzer_sys::fuzz_target;

/// A query for `a.example` (type A) with this id.
fn fixed(id: [u8; 2]) -> Vec<u8> {
    let mut p = id.to_vec();
    p.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    p.extend([1, b'a', 7]);
    p.extend(b"example");
    p.extend([0, 0, 1, 0, 1]);
    p
}

fuzz_target!(|data: &[u8]| {
    if let Ok(q) = query(data) {
        assert!(!q.name.is_empty() && q.name.len() <= 253);
        assert!(q.name.bytes().all(|b| b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || b == b'-'
            || b == b'_'
            || b == b'.'));
        for (reply, rcode) in [(refused(data, &q), 5), (servfail(data, &q), 2)] {
            let a = answers(&reply, &q).expect("our own reply reads back");
            assert_eq!(a.rcode, rcode);
            assert!(a.ips.is_empty());
        }
    }
    // As a response to a fixed query with the same id.
    if data.len() >= 2 {
        let asked = fixed([data[0], data[1]]);
        let q = query(&asked).expect("the fixed query reads");
        let _ = answers(data, &q);
    }
});
