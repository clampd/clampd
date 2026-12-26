//! Masking secret values in tool output and prompts (doc 12 §6, OI-83):
//! the baseline's `redact` patterns, overlaps, text around a mask, and the
//! compile rules for `mask_as`.

use clampd_engine::bundle::{Bundle, BundleSources};
use clampd_engine::detect::redact::Redactor;
use clampd_engine::pack::Source;

fn baseline() -> Redactor {
    let sources: Vec<Source> = clampd_packs::baseline()
        .iter()
        .filter(|(p, _)| p.starts_with("detectors/"))
        .map(|(p, t)| Source {
            name: (*p).to_owned(),
            toml: (*t).to_owned(),
        })
        .collect();
    let r = Redactor::compile(&sources).expect("compiles");
    assert!(!r.is_empty());
    r
}

fn masked(text: &str) -> String {
    baseline()
        .redact(text)
        .map_or_else(|| text.to_owned(), |(t, _)| t)
}

#[test]
fn the_baseline_masks_each_secret_and_names_it() {
    let r = baseline();
    let text = "aws_key = AKIAIOSFODNN7EXAMPLE\nname = demo\n";
    let (out, m) = r.redact(text).expect("masked");
    assert_eq!(out, "aws_key = «masked: aws key»\nname = demo\n");
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].detector, "clampd.secret.value");
    assert_eq!(m[0].kind, "aws key");

    let gh = "token ghp_0123456789abcdefghijABCDEFGHIJ012345 end"; // gitleaks:allow (synthetic test value)
    assert_eq!(masked(gh), "token «masked: github or gitlab token» end");
}

#[test]
fn a_private_key_is_masked_whole_not_only_its_header() {
    let key = "before\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----\nafter"; // gitleaks:allow (synthetic test value)
    assert_eq!(masked(key), "before\n«masked: private key»\nafter");
    // Cut off before its END line (a truncated log): masked to the end.
    let cut = "x\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow"; // gitleaks:allow (synthetic test value)
    assert_eq!(masked(cut), "x\n«masked: private key»");
}

#[test]
fn text_without_secrets_is_left_alone() {
    let r = baseline();
    for t in [
        "",
        "region = eu-north-1",
        "set GITHUB_TOKEN in the repository secrets",
        "-----BEGIN PUBLIC KEY-----",
        "AKIA is the prefix of an AWS access key id",
    ] {
        assert!(r.redact(t).is_none(), "{t:?}");
    }
}

#[test]
fn several_secrets_and_multibyte_text_around_them() {
    let t = "ü AKIAIOSFODNN7EXAMPLE ✓ ASIAIOSFODNN7EXAMPLE é";
    assert_eq!(masked(t), "ü «masked: aws key» ✓ «masked: aws key» é");
}

fn detector(body: &str) -> BundleSources {
    let manifest = "id = \"acme/m\"\nversion = \"1.0.0\"\nmin_engine = \"0.0.0\"\nstatus = \"experimental\"\ndescription = \"t\"\n";
    let mut s = BundleSources::with_profile(Source {
        name: "profile.toml".into(),
        toml: "[profile]\nmode = \"ci\"\n".into(),
    });
    let det = format!(
        "[[detector]]\nid = \"acme.d\"\nversion = 1\ntitle = \"T\"\nlabels = [\"x.y\"]\nseverity = \"low\"\nconfidence = \"high\"\n{body}"
    );
    s.add_pack(&[("pack.toml", manifest), ("detectors/d.toml", &det)])
        .expect("pack");
    s
}

fn compile_error(body: &str) -> String {
    match Bundle::compile(&detector(body)) {
        Ok(_) => panic!("expected an error"),
        Err(e) => e
            .iter()
            .map(|e| e.message.clone())
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

#[test]
fn mask_as_needs_the_redact_tag_and_plain_regex_blocks() {
    let e = compile_error("[[detector.match]]\nregex = 'zzzz'\nmask_as = \"thing\"\n");
    assert!(e.contains("mask_as needs tags"), "{e}");
    let e = compile_error(
        "tags = [\"redact\"]\n[[detector.match]]\nregex = 'zzzz'\nentropy_gt = 3.0\n",
    );
    assert!(e.contains("only use regex or regex_set"), "{e}");
    let e =
        compile_error("tags = [\"redact\"]\n[[detector.match]]\nregex = 'zzzz'\nmask_as = \" \"\n");
    assert!(e.contains("non-empty"), "{e}");

    let ok = detector(
        "tags = [\"redact\"]\n[[detector.match]]\nregex_set = ['zzzz', 'qqqq']\nmask_as = \"thing\"\n",
    );
    assert!(Bundle::compile(&ok).is_ok());
    let r = Redactor::compile(&ok.detectors).expect("compiles");
    // Overlapping and adjacent matches: one mask each, never a value left.
    assert_eq!(
        r.redact("a zzzz qqqq b").map(|(t, _)| t).as_deref(),
        Some("a «masked: thing» «masked: thing» b")
    );
}

/// 0.3.1: a BEGIN line without key data after it (code, a fixture, a
/// script that writes one) masks only that line, never the rest of the
/// text; a key with PEM headers or `\n` escapes is masked whole.
#[test]
fn a_key_header_in_code_masks_only_the_key_not_the_text_after_it() {
    let code = "if line == \"-----BEGIN RSA PRIVATE KEY-----\":\n    start = True\nelif line == \"-----END RSA PRIVATE KEY-----\":\n    done = True\n"; // gitleaks:allow (synthetic test value)
    let out = masked(code);
    assert!(out.contains("    start = True\nelif line == "), "{out}");
    assert!(out.contains("    done = True\n"), "{out}");

    let script = "echo \"-----BEGIN OPENSSH PRIVATE KEY-----\" > id\nchmod 600 id\nclampd install --observe\n"; // gitleaks:allow (synthetic test value)
    assert!(
        masked(script).ends_with("\" > id\nchmod 600 id\nclampd install --observe\n"),
        "{}",
        masked(script)
    );

    let pem = "a\n-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00FF\n\nMIIEow==\n-----END RSA PRIVATE KEY-----\nb"; // gitleaks:allow (synthetic test value)
    assert_eq!(masked(pem), "a\n«masked: private key»\nb");

    let json = r#"{"private_key": "-----BEGIN PRIVATE KEY-----\nMIIEvQ==\n-----END PRIVATE KEY-----\n", "client_email": "x"}"#; // gitleaks:allow (synthetic test value)
    assert_eq!(
        masked(json),
        r#"{"private_key": "«masked: private key»\n", "client_email": "x"}"#
    );
}

/// A Copilot prompt of 2026-12-26: a key pasted on one line, its line
/// breaks turned into spaces, kept its data after the masked header; an AWS
/// secret key with no prefix of its own was not masked at all.
#[test]
fn a_one_line_key_and_a_named_aws_secret_are_masked_whole() {
    let key = "-----BEGIN RSA PRIVATE KEY----- MIIEowIBAAKCAQEAexampleEXAMPLEexample0000 AbCd== -----END RSA PRIVATE KEY-----"; // gitleaks:allow (synthetic test value)
    assert_eq!(
        masked(&format!("{key} thanks")),
        "«masked: private key» thanks"
    );
    let aws = "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY region=eu"; // gitleaks:allow (AWS's documented example)
    let out = masked(aws);
    assert!(!out.contains("wJalrXUtnFEMI"), "{out}");
    assert!(out.ends_with(" region=eu"), "{out}");
    let token = "aws_session_token: FwoGZXIvYXdzEXAMPLEexampleEXAMPLEtoken";
    assert!(!masked(token).contains("FwoGZXIv"), "{}", masked(token));
}
