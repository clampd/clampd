//! The dashboard URL rule against its vectors (`tests/vectors/
//! dashboard-url.json`), which clampd-control reads too.

use clampd_hook::ci::{dashboard_host, dashboard_url};
use serde_json::Value;

#[test]
fn dashboard_urls_follow_the_vectors() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/dashboard-url.json"
    ))
    .unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() > 10);
    for c in cases {
        let given = c["given"].as_str().unwrap();
        let got = dashboard_url(given);
        if c["accepted"].as_bool().unwrap() {
            let want = c["want"].as_str().unwrap();
            assert_eq!(got.as_deref(), Ok(want), "{given:?}");
            // Normalised once is normalised.
            assert_eq!(dashboard_url(want).as_deref(), Ok(want), "{want:?}");
            assert!(dashboard_host(want).is_some(), "{want:?}");
        } else {
            assert!(got.is_err(), "{given:?} was accepted as {got:?}");
            assert!(c["want"].is_null(), "{given:?}");
            assert_eq!(dashboard_host(given), None, "{given:?}");
        }
    }
    assert_eq!(
        dashboard_host("https://d.example.com:8443/v1").as_deref(),
        Some("d.example.com")
    );
}
