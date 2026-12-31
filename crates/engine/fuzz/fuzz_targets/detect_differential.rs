#![no_main]
//! The prefilter never changes results: `detect` equals `detect_reference`
//! for the old engine's 298 patterns on any text (doc 01 §6.3, bug #7).
use clampd_engine::contracts::primitives::ActionClass;
use clampd_engine::detect::{
    CompileOptions, Compiled, DetectInput, Phase, Source, Strictness, compile_with,
};
use clampd_engine::extract::{Context, ExtractLimits, ExtractSpec, extract};
use clampd_engine::normalize::Limits;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn detectors() -> &'static Compiled {
    static SET: OnceLock<Compiled> = OnceLock::new();
    SET.get_or_init(|| {
        let data: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/data/old_patterns.json"))
                .expect("patterns");
        let mut dets = Vec::new();
        for (i, p) in data["patterns"]
            .as_array()
            .expect("array")
            .iter()
            .enumerate()
        {
            let p = p.as_str().expect("string");
            let mut det = toml::Table::new();
            det.insert("id".into(), format!("old.p{i:03}").into());
            det.insert("version".into(), 1.into());
            det.insert("title".into(), "old pattern".into());
            det.insert("labels".into(), toml::Value::Array(vec!["old".into()]));
            det.insert("severity".into(), "medium".into());
            det.insert("confidence".into(), "low".into());
            let unicode = regex::bytes::RegexBuilder::new(p)
                .unicode(false)
                .build()
                .is_err();
            det.insert("unicode".into(), unicode.into());
            det.insert(
                "views".into(),
                toml::Value::Array(vec!["raw".into(), "decoded".into(), "deobfuscated".into()]),
            );
            let mut block = toml::Table::new();
            block.insert("regex".into(), p.into());
            det.insert("match".into(), toml::Value::Array(vec![block.into()]));
            dets.push(toml::Value::Table(det));
        }
        let mut doc = toml::Table::new();
        doc.insert("detector".into(), toml::Value::Array(dets));
        let src = Source {
            name: "old.toml".into(),
            toml: toml::to_string(&doc).expect("toml"),
        };
        compile_with(
            &[src],
            CompileOptions {
                strictness: Strictness::Lenient,
                ..CompileOptions::default()
            },
        )
        .expect("compile")
    })
}

fuzz_target!(|text: &str| {
    let set = &detectors().set;
    let action: ActionClass = "shell.exec".parse().expect("action");
    let limits = Limits {
        max_input_bytes: 4096,
        max_variant_bytes: 8192,
        max_total_bytes: 32 * 1024,
        ..Limits::default()
    };
    let input = DetectInput {
        action: &action,
        phase: Phase::Request,
        limits,
        programs: &[],
    };
    let facts = extract(
        &ExtractSpec::default(),
        &serde_json::json!({ "t": text }),
        &Context::default(),
        &ExtractLimits::default(),
    );
    assert_eq!(
        set.detect(&input, &facts),
        set.detect_reference(&input, &facts)
    );
});
