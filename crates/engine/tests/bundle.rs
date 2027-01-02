//! Bundle assembly (doc 08 §2, §3, §10): packs, manifests, tool maps,
//! taxonomy additions, `[limits]` and the stable-pack test rule.

use clampd_engine::bundle::{Bundle, BundleSources, ENGINE_VERSION, LIMIT_RANGES};
use clampd_engine::pack::{CompileError, Source};

fn src(name: &str, toml: &str) -> Source {
    Source {
        name: name.into(),
        toml: toml.into(),
    }
}

fn ci() -> Source {
    src("profile.toml", "[profile]\nmode = \"ci\"\n")
}

const MANIFEST: &str = r#"
id = "acme/tools"
version = "1.2.3"
min_engine = "0.0.0"
status = "experimental"
description = "Test pack"
"#;

fn compile(s: &BundleSources) -> Result<Bundle, Vec<CompileError>> {
    Bundle::compile(s)
}

/// The messages of a failed compile, joined for `contains` checks.
fn errors(r: Result<Bundle, Vec<CompileError>>) -> String {
    match r {
        Ok(_) => panic!("expected compile errors"),
        Err(e) => e
            .iter()
            .map(|e| format!("{} [{:?}] {}", e.source, e.rule, e.message))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

fn pack(files: &[(&str, &str)]) -> BundleSources {
    let mut s = BundleSources::with_profile(ci());
    if let Err(e) = s.add_pack(files) {
        panic!("{e:#?}");
    }
    s
}

// ---------------------------------------------------------------- tool map

const TOOLS: &str = r#"
[[tool]]
client = "claude-code"
name = "Bash"
action = "shell.exec"

[[tool]]
client = "any"
name = "Bash"
action = "fs.read"

[[tool]]
client = "any"
name = "read_file"
action = "fs.read"

[[tool]]
client = "mcp"
pattern = "github__*"
action = "scm.read"

[[tool]]
client = "mcp"
pattern = "github__merge_*"
action = "scm.merge"

[[tool]]
client = "any"
pattern = "*_query"
action = "db.query"
"#;

#[test]
fn tool_map_prefers_the_client_then_any_then_the_longest_pattern() {
    let b = compile(&pack(&[("pack.toml", MANIFEST), ("tools.toml", TOOLS)])).expect("compiles");
    let class = |client: &str, tool: &str| b.classify(client, tool).as_str().to_owned();
    assert_eq!(class("claude-code", "Bash"), "shell.exec");
    assert_eq!(class("cursor", "Bash"), "fs.read", "falls back to any");
    assert_eq!(class("cursor", "read_file"), "fs.read");
    assert_eq!(class("mcp", "github__get_issue"), "scm.read");
    assert_eq!(
        class("mcp", "github__merge_pull_request"),
        "scm.merge",
        "the longest pattern wins"
    );
    assert_eq!(class("mcp", "postgres_query"), "db.query", "any pattern");
    assert_eq!(class("claude-code", "NoSuchTool"), "unknown");
    assert_eq!(class("claude-code", "bash"), "unknown", "names are exact");
}

#[test]
fn tool_map_errors() {
    for (toml, want) in [
        (
            "[[tool]]\nclient = \"vim\"\nname = \"x\"\naction = \"fs.read\"\n",
            "client must be one of",
        ),
        (
            "[[tool]]\nclient = \"any\"\nname = \"x\"\naction = \"fs.nope\"\n",
            "not in the taxonomy",
        ),
        (
            "[[tool]]\nclient = \"any\"\nname = \"x\"\naction = \"unknown\"\n",
            "not in the taxonomy",
        ),
        (
            "[[tool]]\nclient = \"any\"\nname = \"x\"\naction = \"fs.read\"\n[[tool]]\nclient = \"any\"\nname = \"x\"\naction = \"fs.write\"\n",
            "mapped twice",
        ),
        (
            "[[tool]]\nclient = \"any\"\npattern = \"a[\"\naction = \"fs.read\"\n",
            "bad pattern",
        ),
        (
            "[[tool]]\nclient = \"any\"\nname = \"x\"\npattern = \"x*\"\naction = \"fs.read\"\n",
            "",
        ),
        (
            "[[tool]]\nclient = \"any\"\nname = \"x\"\naction = \"fs.read\"\nextra = 1\n",
            "unknown field",
        ),
    ] {
        let e = errors(compile(&pack(&[
            ("pack.toml", MANIFEST),
            ("tools.toml", toml),
        ])));
        assert!(e.contains(want), "{toml}\n=> {e}");
        assert!(e.contains("acme/tools/tools.toml"), "{e}");
    }
}

// ---------------------------------------------------------------- manifests and packs

#[test]
fn manifest_errors() {
    let bad = |m: &str| match BundleSources::with_profile(ci()).add_pack(&[("pack.toml", m)]) {
        Ok(()) => String::new(),
        Err(e) => e[0].message.clone(),
    };
    let with = |k: &str, v: &str| {
        MANIFEST
            .lines()
            .map(|l| {
                if l.starts_with(&format!("{k} =")) {
                    format!("{k} = \"{v}\"")
                } else {
                    l.to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(bad(&with("id", "acme")).contains("owner/name"));
    assert!(bad(&with("id", "Acme/tools")).contains("lowercase"));
    assert!(bad(&with("version", "1.2")).contains("MAJOR.MINOR.PATCH"));
    assert!(bad(&with("min_engine", "999.0.0")).contains("needs engine 999.0.0"));
    assert!(bad(&with("status", "beta")).contains("unknown variant"));
    assert!(bad(&with("description", " ")).contains("description is empty"));
    assert!(bad(&format!("{MANIFEST}\nhomepage = \"x\"\n")).contains("unknown field"));
    assert!(bad(&with("min_engine", ENGINE_VERSION)).is_empty());
    match BundleSources::with_profile(ci()).add_pack(&[("tools.toml", "")]) {
        Err(e) => assert!(e[0].message.contains("needs a pack.toml"), "{e:?}"),
        Ok(()) => panic!("a pack without pack.toml"),
    }
}

#[test]
fn a_pack_loaded_twice_is_an_error() {
    let mut s = pack(&[("pack.toml", MANIFEST)]);
    s.add_pack(&[("pack.toml", MANIFEST)]).expect("adds");
    assert!(errors(compile(&s)).contains("pack acme/tools is loaded twice"));
}

#[test]
fn add_pack_sorts_files_and_rejects_unknown_ones() {
    let mut s = BundleSources::with_profile(ci());
    let e = s
        .add_pack(&[
            ("pack.toml", MANIFEST),
            ("README.md", "# docs"),
            ("fixtures/attack/a.toml", "not toml ["),
            ("detectors/b.toml", ""),
            ("detectors/a.toml", ""),
            ("detectors/nested/c.toml", ""),
            ("build.sh", "echo"),
        ])
        .expect_err("unknown files");
    let names: Vec<&str> = e.iter().map(|e| e.source.as_str()).collect();
    assert_eq!(
        names,
        ["acme/tools/build.sh", "acme/tools/detectors/nested/c.toml"]
    );
    let detectors: Vec<&str> = s.detectors.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(
        detectors,
        ["acme/tools/detectors/a.toml", "acme/tools/detectors/b.toml"]
    );
    assert_eq!(s.manifests.len(), 1);
}

#[test]
fn packs_are_listed_in_the_bundle() {
    let b = compile(&pack(&[("pack.toml", MANIFEST)])).expect("compiles");
    let ids: Vec<(&str, &str)> = b
        .packs()
        .iter()
        .map(|m| (m.id.as_str(), m.version.as_str()))
        .collect();
    assert_eq!(ids, [("acme/tools", "1.2.3")]);
}

// ---------------------------------------------------------------- taxonomy

#[test]
fn a_pack_adds_classes_but_may_not_redeclare_them() {
    let add =
        "version = 1\n[[class]]\nid = \"crm.update\"\ndescription = \"Change a CRM record\"\n";
    let tools = "[[tool]]\nclient = \"any\"\nname = \"crm_update\"\naction = \"crm.update\"\n";
    let b = compile(&pack(&[
        ("pack.toml", MANIFEST),
        ("taxonomy.toml", add),
        ("tools.toml", tools),
    ]))
    .expect("compiles");
    assert_eq!(b.classify("mcp", "crm_update").as_str(), "crm.update");
    let dup = "version = 1\n[[class]]\nid = \"fs.read\"\ndescription = \"again\"\n";
    let e = errors(compile(&pack(&[
        ("pack.toml", MANIFEST),
        ("taxonomy.toml", dup),
    ])));
    assert!(e.contains("\"fs.read\" is already defined"), "{e}");
}

// ---------------------------------------------------------------- detector scopes

const DETECTOR: &str = r#"
[[detector]]
id = "acme.rm"
version = 1
title = "rm"
applies_to.actions = ["SCOPE"]
fields = ["shell.command"]
labels = ["test.rm"]
severity = "low"
confidence = "low"
  [[detector.match]]
  regex = '^rm\s'
  [[detector.test]]
  expect = "match"
  facts = { "shell.command" = "rm -r x" }
  [[detector.test]]
  expect = "no_match"
  facts = { "shell.command" = "ls" }
"#;

#[test]
fn a_detector_scope_must_name_a_known_class_and_glob_a_group() {
    let with = |scope: &str| {
        compile(&pack(&[
            ("pack.toml", MANIFEST),
            ("detectors/d.toml", &DETECTOR.replace("SCOPE", scope)),
        ]))
    };
    assert!(with("shell.*").is_ok());
    assert!(with("shell.exec").is_ok());
    assert!(errors(with("shell")).contains("\"shell\" is a group; write \"shell.*\""));
    assert!(errors(with("crm.update")).contains("\"crm.update\" is not in the taxonomy"));
}

// ---------------------------------------------------------------- stable packs

#[test]
fn a_stable_pack_needs_positive_and_negative_tests() {
    let stable = MANIFEST.replace("experimental", "stable");
    let untested: String = DETECTOR
        .replace("SCOPE", "shell.*")
        .lines()
        .take_while(|l| !l.contains("[[detector.test]]"))
        .collect::<Vec<_>>()
        .join("\n");
    let one_test = format!(
        "{untested}\n  [[detector.test]]\n  expect = \"match\"\n  facts = {{ \"shell.command\" = \"rm x\" }}\n"
    );
    // Experimental: tests are optional.
    assert!(
        compile(&pack(&[
            ("pack.toml", MANIFEST),
            ("detectors/d.toml", &untested)
        ]))
        .is_ok()
    );
    let e = errors(compile(&pack(&[
        ("pack.toml", &stable),
        ("detectors/d.toml", &one_test),
    ])));
    assert!(
        e.contains("needs a test with expect = \"no_match\"") && !e.contains("\"match\""),
        "{e}"
    );
    let guardrail = r#"
[[guardrail]]
id = "acme.no_rm"
title = "No rm"
effect = "deny"
cedar = 'forbid (principal, action, resource) when { context.labels.contains("test.rm") };'
  [[guardrail.test]]
  action = "shell.exec"
  context = { labels = ["test.rm"] }
  expect = "deny"
"#;
    let e = errors(compile(&pack(&[
        ("pack.toml", &stable),
        ("guardrails/g.toml", guardrail),
    ])));
    assert!(
        e.contains("guardrail needs a test with expect = \"no_match\""),
        "{e}"
    );
}

// ---------------------------------------------------------------- limits

#[test]
fn limits_are_range_checked() {
    let profile = |limits: &str| {
        BundleSources::with_profile(src(
            "profile.toml",
            &format!("[profile]\nmode = \"ci\"\n\n{limits}"),
        ))
    };
    let b = compile(&profile(
        "[limits.normalize]\nmax_depth = 2\n\n[limits.extract]\nmax_shell_words = 300\nmax_facts = 512\n",
    ))
    .expect("in range");
    assert_eq!(b.profile().normalize.max_depth, 2);
    assert_eq!(b.profile().extract.max_shell_words, 300);
    assert_eq!(b.profile().extract.max_facts, 512);
    // Unset limits keep their defaults.
    assert_eq!(
        b.profile().normalize.max_variants,
        clampd_engine::normalize::Limits::default().max_variants
    );
    for (name, lo, hi) in LIMIT_RANGES {
        let (table, key) = name.split_once('.').expect("table.key");
        for v in [lo - 1, hi + 1] {
            let e = errors(compile(&profile(&format!(
                "[limits.{table}]\n{key} = {v}\n"
            ))));
            assert!(
                e.contains(&format!("limits.{name} = {v} is outside {lo}..={hi}")),
                "{e}"
            );
        }
        assert!(compile(&profile(&format!("[limits.{table}]\n{key} = {lo}\n"))).is_ok());
        assert!(compile(&profile(&format!("[limits.{table}]\n{key} = {hi}\n"))).is_ok());
    }
    assert!(errors(compile(&profile("[limits.extract]\nmax_sql = 9\n"))).contains("unknown field"));
    assert!(errors(compile(&profile("[limits.parser]\nx = 1\n"))).contains("unknown field"));
}

// ---------------------------------------------------------------- host lists (doc 09 §8)

const EXFIL_DETECTOR: &str = r#"
[[detector]]
id = "acme.drop"
version = 1
title = "drop host"
applies_to.actions = ["net.*"]
fields = ["url.host"]
labels = ["egress.drop"]
severity = "high"
confidence = "high"
accept_always_run = true
  [[detector.match]]
  host_in_list = "acme.drops"
"#;

fn with_lists(lists: &[(&str, &str)]) -> Result<Bundle, Vec<CompileError>> {
    let mut files = vec![
        ("pack.toml", MANIFEST),
        ("detectors/d.toml", EXFIL_DETECTOR),
    ];
    files.extend_from_slice(lists);
    compile(&pack(&files))
}

#[test]
fn host_lists_merge_declarations_and_additions() {
    let base = "[[host_list]]\nid = \"acme.drops\"\nmatch = \"domain_suffix\"\nhosts = [\"Drop.Example.\", \"paste.example\"]\n";
    let more =
        "[[host_list]]\nextends = \"acme.drops\"\nhosts = [\"files.example\", \"paste.example\"]\n";
    // Additions may come before the declaration in load order.
    let b =
        with_lists(&[("lists/a_more.toml", more), ("lists/b_base.toml", base)]).expect("compiles");
    let desc = b.describe();
    assert_eq!(desc.detectors.len(), 1);
    let digest = b.digest();
    let b2 = with_lists(&[("lists/b_base.toml", base)]).expect("compiles");
    assert_ne!(b2.digest(), digest, "an extension changes the digest");
}

#[test]
fn host_list_errors() {
    let decl = "[[host_list]]\nid = \"acme.drops\"\nhosts = [\"drop.example\"]\n";
    for (lists, want) in [
        (vec![], "no host list \"acme.drops\""),
        (
            vec![("lists/a.toml", decl), ("lists/b.toml", decl)],
            "declared twice",
        ),
        (
            vec![
                ("lists/a.toml", decl),
                (
                    "lists/b.toml",
                    "[[host_list]]\nextends = \"acme.nope\"\nhosts = [\"x.example\"]\n",
                ),
            ],
            "which no pack declares",
        ),
        (
            vec![
                ("lists/a.toml", decl),
                (
                    "lists/b.toml",
                    "[[host_list]]\nextends = \"acme.drops\"\nmatch = \"exact\"\nhosts = [\"x.example\"]\n",
                ),
            ],
            "extends cannot change match",
        ),
        (
            vec![(
                "lists/a.toml",
                "[[host_list]]\nid = \"acme.drops\"\nhosts = [\"not a host\"]\n",
            )],
            "is not a host name",
        ),
        (
            vec![(
                "lists/a.toml",
                "[[host_list]]\nid = \"acme.drops\"\nhosts = []\n",
            )],
            "hosts is empty",
        ),
        (
            vec![(
                "lists/a.toml",
                "[[host_list]]\nid = \"acme.drops\"\nmatch = \"regex\"\nhosts = [\"a.example\"]\n",
            )],
            "is not domain_suffix or exact",
        ),
        (
            vec![("lists/a.toml", "[[host_list]]\nhosts = [\"a.example\"]\n")],
            "exactly one of id or extends",
        ),
        (
            vec![(
                "lists/a.toml",
                "[[host_list]]\nid = \"acme.drops\"\nremove = [\"a.example\"]\nhosts = [\"b.example\"]\n",
            )],
            "unknown field",
        ),
    ] {
        let e = errors(with_lists(&lists));
        assert!(e.contains(want), "{lists:?}\n=> {e}");
    }
}

/// Suffix lists match the name and names below it; exact lists only the name.
#[test]
fn host_lists_match_by_suffix_or_exactly() {
    let run = |kind: &str, host: &str| {
        let decl = format!(
            "[[host_list]]\nid = \"acme.drops\"\nmatch = \"{kind}\"\nhosts = [\"drop.example\"]\n"
        );
        let test = |expect: &str| {
            format!(
                "{EXFIL_DETECTOR}\n  [[detector.test]]\n  expect = \"{expect}\"\n  facts = {{ \"url.host\" = \"{host}\" }}\n"
            )
        };
        // An inline test that fails rejects the bundle, so compile tells.
        let mut files = vec![("pack.toml", MANIFEST), ("lists/l.toml", decl.as_str())];
        let m = test("match");
        files.push(("detectors/d.toml", m.as_str()));
        compile(&pack(&files)).is_ok()
    };
    assert!(run("domain_suffix", "drop.example"));
    assert!(run("domain_suffix", "a.b.drop.example"));
    assert!(!run("domain_suffix", "notdrop.example"));
    assert!(run("exact", "DROP.example"));
    assert!(!run("exact", "a.drop.example"));
}

// ---------------------------------------------------------------- value lists (doc 16 N5)

/// Whether `value` of `text[*]` equals a listed value, over these lists: an
/// inline test that fails rejects the bundle, so compile tells.
fn value_listed(lists: &[(&str, &str)], value: &str) -> Result<bool, String> {
    let det = |expect: &str| {
        format!(
            "[[detector]]\nid = \"acme.aud\"\nversion = 1\ntitle = \"a\"\nfields = [\"text\"]\nlabels = [\"acme.aud\"]\nseverity = \"high\"\nconfidence = \"high\"\naccept_always_run = true\n  [[detector.match]]\n  value_in_list = \"acme.audiences\"\n  [[detector.test]]\n  expect = \"{expect}\"\n  facts = {{ \"text\" = \"{value}\" }}\n"
        )
    };
    let run = |expect: &str| {
        let d = det(expect);
        let mut files = vec![("pack.toml", MANIFEST), ("detectors/d.toml", d.as_str())];
        files.extend_from_slice(lists);
        compile(&pack(&files))
    };
    match (run("match"), run("no_match")) {
        (Ok(_), Err(_)) => Ok(true),
        (Err(_), Ok(_)) => Ok(false),
        (Err(e), Err(_)) => Err(format!("{e:?}")),
        (Ok(_), Ok(_)) => Err("both".into()),
    }
}

#[test]
fn value_lists_match_exactly_and_merge_additions() {
    let decl = "[[value_list]]\nid = \"acme.audiences\"\nvalues = [\"sts.amazonaws.com\"]\n";
    let more = "[[value_list]]\nextends = \"acme.audiences\"\nvalues = [\"api://AzureADTokenExchange\", \"https://iam.example/p/1\"]\n";
    let lists = [("lists/a_more.toml", more), ("lists/b.toml", decl)];
    assert_eq!(value_listed(&lists, "sts.amazonaws.com"), Ok(true));
    assert_eq!(value_listed(&lists, "api://AzureADTokenExchange"), Ok(true));
    assert_eq!(value_listed(&lists, "https://iam.example/p/1"), Ok(true));
    // Exact and case-sensitive: no prefix, suffix or case variant.
    for v in [
        "STS.amazonaws.com",
        "sts.amazonaws.com.evil",
        "x.sts.amazonaws.com",
        "https://iam.example/p/1/",
        "",
    ] {
        assert_eq!(value_listed(&lists, v), Ok(false), "{v:?}");
    }
    // A declaration may be empty; extensions fill it.
    let empty = "[[value_list]]\nid = \"acme.audiences\"\nvalues = []\n";
    assert_eq!(
        value_listed(&[("lists/a.toml", empty)], "sts.amazonaws.com"),
        Ok(false)
    );
    assert_eq!(
        value_listed(
            &[("lists/a.toml", empty), ("lists/b.toml", more)],
            "api://AzureADTokenExchange"
        ),
        Ok(true)
    );
}

#[test]
fn value_list_errors() {
    let det = "[[detector]]\nid = \"acme.aud\"\nversion = 1\ntitle = \"a\"\nfields = [\"text\"]\nlabels = [\"acme.aud\"]\nseverity = \"high\"\nconfidence = \"high\"\naccept_always_run = true\n  [[detector.match]]\n  value_in_list = \"acme.audiences\"\n";
    let decl = "[[value_list]]\nid = \"acme.audiences\"\nvalues = [\"a\"]\n";
    for (lists, want) in [
        (vec![], "no value list \"acme.audiences\""),
        (
            vec![("lists/a.toml", decl), ("lists/b.toml", decl)],
            "declared twice",
        ),
        (
            vec![
                ("lists/a.toml", decl),
                (
                    "lists/b.toml",
                    "[[value_list]]\nextends = \"acme.nope\"\nvalues = [\"b\"]\n",
                ),
            ],
            "which no pack declares",
        ),
        (
            vec![
                ("lists/a.toml", decl),
                (
                    "lists/b.toml",
                    "[[value_list]]\nextends = \"acme.audiences\"\nvalues = []\n",
                ),
            ],
            "values is empty",
        ),
        (
            vec![(
                "lists/a.toml",
                "[[value_list]]\nid = \"acme.audiences\"\nvalues = [\" padded\"]\n",
            )],
            "is not a value",
        ),
        (
            vec![(
                "lists/a.toml",
                "[[value_list]]\nid = \"acme.audiences\"\nvalues = [\"a\\tb\"]\n",
            )],
            "is not a value",
        ),
        (
            vec![("lists/a.toml", "[[value_list]]\nvalues = [\"a\"]\n")],
            "exactly one of id or extends",
        ),
    ] {
        let mut files = vec![("pack.toml", MANIFEST), ("detectors/d.toml", det)];
        files.extend(lists.iter().copied());
        let e = errors(compile(&pack(&files)));
        assert!(e.contains(want), "{lists:?}\n=> {e}");
    }
}

// ---------------------------------------------------------------- name lists (doc 23 §15)

const NAMES: &str = "[[name_list]]\nid = \"acme.popular\"\nnames = '''\n# top\nnpm:lodash\nnpm:@types/node\npypi:requests\nnpm:axios@1.14.1\nnpm:ms\n'''\n";

/// Whether `value` matches a detector with `cond` over the lists given; an
/// inline test that fails rejects the bundle, so compile tells.
fn names_match(lists: &[(&str, &str)], cond: &str, value: &str) -> Result<bool, String> {
    let det = |expect: &str| {
        format!(
            "[[detector]]\nid = \"acme.pkg\"\nversion = 1\ntitle = \"p\"\nfields = [\"pkg.install\"]\nlabels = [\"acme.pkg\"]\nseverity = \"high\"\nconfidence = \"high\"\naccept_always_run = true\n  [[detector.match]]\n  {cond}\n  [[detector.test]]\n  expect = \"{expect}\"\n  facts = {{ \"pkg.install\" = \"{value}\" }}\n"
        )
    };
    let run = |expect: &str| {
        let d = det(expect);
        let mut files = vec![("pack.toml", MANIFEST), ("detectors/d.toml", d.as_str())];
        files.extend_from_slice(lists);
        compile(&pack(&files))
    };
    match (run("match"), run("no_match")) {
        (Ok(_), Err(_)) => Ok(true),
        (Err(_), Ok(_)) => Ok(false),
        (Err(e), Err(_)) => Err(format!("{e:?}")),
        (Ok(_), Ok(_)) => Err("both".into()),
    }
}

#[test]
fn name_in_list_matches_a_name_or_a_listed_release() {
    let m = |v: &str| {
        names_match(
            &[("lists/n.toml", NAMES)],
            "name_in_list = \"acme.popular\"",
            v,
        )
        .expect(v)
    };
    assert!(m("npm:lodash"));
    assert!(m("npm:lodash@4.17.21"), "a listed name lists every release");
    assert!(m("npm:@types/node@20.1.0"));
    assert!(m("npm:axios@1.14.1"));
    assert!(!m("npm:axios@1.14.0"), "a listed release is only that one");
    assert!(!m("npm:axios"));
    assert!(!m("pypi:lodash"), "ecosystems are apart");
}

#[test]
fn near_list_matches_one_edit_from_a_listed_name() {
    let m = |v: &str| {
        names_match(
            &[("lists/n.toml", NAMES)],
            "near_list = \"acme.popular\"",
            v,
        )
        .expect(v)
    };
    for near in [
        "npm:lodahs",
        "npm:lodasch",
        "npm:lodas",
        "npm:1odash",
        "npm:lodash-js",
        "npm:lodashjs@1.0.0",
        "npm:@types/nod",
        "npm:@typess/node",
        "pypi:reqeusts",
        "pypi:requests-py",
        "pypi:python-requests",
    ] {
        assert!(m(near), "{near}");
    }
    for far in [
        "npm:lodash",
        "npm:lodash@1.0.0",
        "npm:lodashes-x",
        "npm:mx",
        "npm:axios",
        "pypi:lodahs",
        "npm:loadsh-js",
    ] {
        assert!(!m(far), "{far}");
    }
}

/// A pack of the user's adds to a shipped list without a new release.
#[test]
fn name_lists_merge_and_check_entries() {
    let more = "[[name_list]]\nextends = \"acme.popular\"\nnames = '''\nnpm:left-pad\n'''\n";
    let lists = [("lists/a_more.toml", more), ("lists/b.toml", NAMES)];
    assert_eq!(
        names_match(&lists, "name_in_list = \"acme.popular\"", "npm:left-pad"),
        Ok(true)
    );
    // PII test numbers (doc 23 §18) load in their list form.
    let pii = "[[name_list]]\nid = \"acme.tests\"\nnames = '''\ncard:4242424242424242\niban:DE89370400440532013000\nssn:078051120\n'''\n";
    assert_eq!(
        names_match(
            &[("lists/t.toml", pii)],
            "name_in_list = \"acme.tests\"",
            "card:4242424242424242"
        ),
        Ok(true)
    );
    for (text, want) in [
        (
            "[[name_list]]\nid = \"acme.popular\"\nnames = \"card:4242 4242 4242 4242\"\n",
            "without spaces or dashes, in upper case",
        ),
        (
            "[[name_list]]\nid = \"acme.popular\"\nnames = \"iban:de89370400440532013000\"\n",
            "without spaces or dashes, in upper case",
        ),
        (
            "[[name_list]]\nid = \"acme.popular\"\nnames = \"npm:Lodash\"\n",
            "is not a normalised npm name",
        ),
        (
            "[[name_list]]\nid = \"acme.popular\"\nnames = \"pypi:zope.interface\"\n",
            "is not a normalised pypi name",
        ),
        (
            "[[name_list]]\nid = \"acme.popular\"\nnames = \"go:x\"\n",
            "is not one of",
        ),
        (
            "[[name_list]]\nid = \"acme.popular\"\nnames = \"lodash\"\n",
            "is not <ecosystem>:<name>",
        ),
        (
            "[[name_list]]\nid = \"acme.popular\"\nnames = \"# none\"\n",
            "names is empty",
        ),
        (
            "[[name_list]]\nextends = \"acme.nope\"\nnames = \"npm:x\"\n",
            "which no pack declares",
        ),
        (
            "[[name_list]]\nnames = \"npm:x\"\n",
            "exactly one of id or extends",
        ),
    ] {
        let e = names_match(
            &[("lists/n.toml", text)],
            "name_in_list = \"acme.popular\"",
            "npm:x",
        )
        .expect_err(text);
        assert!(e.contains(want), "{text}\n=> {e}");
    }
    let e = names_match(
        &[("lists/a.toml", NAMES), ("lists/b.toml", NAMES)],
        "name_in_list = \"acme.popular\"",
        "npm:x",
    )
    .expect_err("twice");
    assert!(e.contains("declared twice"), "{e}");
    let e = names_match(&[], "near_list = \"acme.popular\"", "npm:x").expect_err("missing");
    assert!(e.contains("no name list"), "{e}");
}

/// A large list lives in `lists/*.txt`, named by `file`, so a call parses
/// no TOML for it; a text file no list names is an error.
#[test]
fn name_lists_read_a_text_file() {
    let decl = "[[name_list]]\nid = \"acme.popular\"\nfile = \"popular.txt\"\n";
    let text = "# generated\nnpm:zod\nnpm:axios@1.14.1\nnpm:lodash\n";
    let lists = [("lists/p.toml", decl), ("lists/popular.txt", text)];
    let cond = "name_in_list = \"acme.popular\"";
    assert_eq!(
        names_match(&lists, cond, "npm:lodash@4.0.0"),
        Ok(true),
        "unsorted text"
    );
    assert_eq!(names_match(&lists, cond, "npm:axios@1.14.1"), Ok(true));
    assert_eq!(names_match(&lists, cond, "npm:axios"), Ok(false));
    for (lists, want) in [
        (
            vec![("lists/p.toml", decl)],
            "is no lists/*.txt of this pack",
        ),
        (
            vec![
                ("lists/p.toml", decl),
                ("lists/popular.txt", text),
                ("lists/stray.txt", text),
            ],
            "no [[name_list]] names this file",
        ),
        (
            vec![
                (
                    "lists/p.toml",
                    "[[name_list]]\nid = \"acme.popular\"\nfile = \"popular.txt\"\nnames = \"npm:x\"\n",
                ),
                ("lists/popular.txt", text),
            ],
            "exactly one of names or file",
        ),
        (
            vec![("lists/p.toml", decl), ("lists/popular.txt", "npm:Bad\n")],
            "is not a normalised npm name",
        ),
    ] {
        let e = names_match(&lists, cond, "npm:x").expect_err(want);
        assert!(e.contains(want), "{want}\n=> {e}");
    }
}

// ---------------------------------------------------------------- verified digests (OI-46)

const T_MANIFEST: &str = "id = \"acme/t\"\nversion = \"0.1.0\"\nmin_engine = \"0.0.0\"\nstatus = \"experimental\"\ndescription = \"t\"\n";

fn detector(expect: &str) -> String {
    format!(
        r#"[[detector]]
id = "acme.word"
version = 1
title = "word"
fields = ["shell.cmd"]
labels = ["acme.word"]
severity = "low"
confidence = "high"
  [[detector.match]]
  regex = "badword"
  [[detector.test]]
  expect = "{expect}"
  facts = {{ "shell.cmd" = "say badword" }}
"#
    )
}

#[test]
fn compile_verified_skips_the_checks_a_verified_digest_already_passed() {
    let good = pack(&[
        ("pack.toml", T_MANIFEST),
        ("detectors/d.toml", &detector("match")),
    ]);
    let a = compile(&good).expect("compiles");
    let b = Bundle::compile_verified(&good).expect("compiles");
    assert_eq!(a.digest(), b.digest(), "same sources, same bundle");
    // A failing inline test fails a normal compile, not a verified one: the
    // hook calls compile_verified only for a digest that compiled before.
    let failing = pack(&[
        ("pack.toml", T_MANIFEST),
        ("detectors/d.toml", &detector("no_match")),
    ]);
    assert!(errors(compile(&failing)).contains("inline test"));
    assert!(Bundle::compile_verified(&failing).is_ok());
    // A verified compile builds regexes on first use, so a bundle loaded
    // that way still matches (doc 10 §5.3, OI-89).
    let lazy = clampd_engine::decide::Engine::new(b);
    assert_eq!(lazy.bundle().digest(), a.digest());
    assert_ne!(
        clampd_engine::bundle::digest(&good),
        clampd_engine::bundle::digest(&failing),
        "the digest covers the tests"
    );
}
