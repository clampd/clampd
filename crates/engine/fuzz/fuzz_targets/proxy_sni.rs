//! The proxy's ClientHello reader (doc 16 §9) on any bytes: it never
//! panics, a name it returns is a lowercase DNS name, and a name read from a
//! prefix is the name read from the whole (more bytes never change it).

#![no_main]

use clampd_proxy::sni::{server_name, Sni};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let whole = server_name(data);
    if let Sni::Name(n) = &whole {
        assert!(!n.is_empty() && n.len() <= 253);
        assert!(n.bytes().all(|b| b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || b == b'-'
            || b == b'_'
            || b == b'.'));
    }
    for cut in [data.len() / 2, data.len().saturating_sub(1)] {
        match server_name(&data[..cut]) {
            Sni::Incomplete => {}
            prefix @ (Sni::Name(_) | Sni::Invalid | Sni::NotTls) => {
                assert_eq!(prefix, whole, "a prefix decided differently")
            }
            // No name yet in a complete record is final too.
            Sni::Absent => assert_eq!(whole, Sni::Absent),
        }
    }
});
