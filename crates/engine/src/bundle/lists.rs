//! `[[vendor]]`, `[[host]]` and `[[repo]]` lists (03b §4.3), the entities
//! guardrails can read; `[[host_list]]`, `[[name_list]]` and
//! `[[value_list]]`, which detectors name.

use serde::Deserialize;
use std::collections::BTreeMap;

use crate::detect::validators;
use crate::detect::{HostList, HostLists, NameList, NameLists, ValueLists};
use crate::extract::packages;
use crate::policy::{Host, Repo, StoreInput, Vendor};
use std::sync::Arc;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    host_list: Vec<HostListSpec>,
    #[serde(default)]
    name_list: Vec<NameListSpec>,
    #[serde(default)]
    value_list: Vec<ValueListSpec>,
    #[serde(default)]
    vendor: Vec<VendorSpec>,
    #[serde(default)]
    host: Vec<HostSpec>,
    #[serde(default)]
    repo: Vec<RepoSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VendorSpec {
    id: String,
    approved: bool,
    country: String,
    bank_changed_days_ago: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostSpec {
    name: String,
    approved: bool,
    #[serde(default)]
    internal: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoSpec {
    name: String,
    #[serde(default)]
    protected_branches: Vec<String>,
}

/// `[[host_list]]`: declares a list (`id`, `match`) or adds to one
/// (`extends`). Additions only: removing a host is an exception (OI-27).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostListSpec {
    id: Option<String>,
    extends: Option<String>,
    #[serde(rename = "match")]
    kind: Option<String>,
    hosts: Vec<String>,
}

/// `[[name_list]]`: declares a list (`id`) or adds to one (`extends`).
/// Its entries, one `<ecosystem>:<name>[@<version>]` per line (blank lines
/// and `#` comments skipped), are in `names` or in `file`, a `.txt` file
/// next to the list file: plain text, so a call parses no TOML for them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameListSpec {
    id: Option<String>,
    extends: Option<String>,
    names: Option<String>,
    file: Option<String>,
}

/// `[[value_list]]`: declares a list (`id`, possibly empty) or adds to one
/// (`extends`) of exact, case-sensitive texts that are not host or package
/// names (an OIDC audience, doc 16 N5). Additions only, as the other lists.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValueListSpec {
    id: Option<String>,
    extends: Option<String>,
    values: Vec<String>,
}

/// The longest entry of a `[[value_list]]`.
const MAX_VALUE: usize = 1024;

/// One `[[value_list]]` entry, checked: not empty, not too long, and no
/// control characters or surrounding spaces, so what is listed is what a
/// fact must equal.
fn value_entry(v: &str) -> Result<String, String> {
    let ok =
        !v.is_empty() && v.len() <= MAX_VALUE && v.trim() == v && !v.chars().any(char::is_control);
    if ok {
        Ok(v.to_owned())
    } else {
        Err(format!(
            "{v:?} is not a value: 1 to {MAX_VALUE} bytes, no control characters or surrounding spaces"
        ))
    }
}

/// One entry, checked: a known ecosystem and a name already normalised, so
/// a lookup never needs to normalise the list.
fn name_entry(line: &str) -> Result<&str, String> {
    let (eco, rest) = line
        .split_once(':')
        .ok_or_else(|| format!("{line:?} is not <ecosystem>:<name>"))?;
    // A test number a PII validator's match is compared with (doc 23 §18),
    // kept in the form the matcher looks up.
    if validators::PII_KINDS.contains(&eco) {
        return if validators::list_form(eco, rest).as_deref() == Some(line) && !rest.is_empty() {
            Ok(line)
        } else {
            Err(format!(
                "{line:?}: write a {eco} entry without spaces or dashes, in upper case"
            ))
        };
    }
    if !packages::ECOSYSTEMS.contains(&eco) {
        return Err(format!(
            "{line:?}: ecosystem {eco:?} is not one of {:?} or {:?}",
            packages::ECOSYSTEMS,
            validators::PII_KINDS
        ));
    }
    let at = rest.get(1..).and_then(|r| r.rfind('@')).map(|i| i + 1);
    let (name, version) = match at {
        Some(i) => (rest.get(..i).unwrap_or_default(), rest.get(i + 1..)),
        None => (rest, None),
    };
    if packages::normalize(eco, name).as_deref() != Some(name) {
        return Err(format!("{line:?}: {name:?} is not a normalised {eco} name"));
    }
    if version.is_some_and(|v| v.is_empty() || v.contains(char::is_whitespace)) {
        return Err(format!("{line:?}: bad version"));
    }
    Ok(line)
}

fn host_name(h: &str) -> Result<String, String> {
    let n = h.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !n.is_empty()
        && n.len() <= 253
        && n.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if ok {
        Ok(n)
    } else {
        Err(format!("{h:?} is not a host name"))
    }
}

/// What the bundle's list files hold.
#[derive(Default)]
pub(crate) struct Parsed {
    /// Vendors, hosts and repositories, for guardrails.
    pub store: StoreInput,
    pub hosts: HostLists,
    pub names: NameLists,
    pub values: ValueLists,
}

/// Parse every list file once and merge every `[[host_list]]`,
/// `[[name_list]]` and `[[value_list]]`: declarations first, then additions, so file order does
/// not matter. `files` are the `lists/*.txt` a `[[name_list]]` may name;
/// their entries are checked only when `verified` is false (doc 10 §5.3).
/// Errors carry the source name.
pub(crate) fn parse_all(
    sources: &[(&str, &str)],
    files: &[(&str, &str)],
    verified: bool,
) -> (Parsed, Vec<(String, String)>) {
    let mut out = Parsed::default();
    let mut names: BTreeMap<String, Vec<Arc<str>>> = BTreeMap::new();
    let mut errors = Vec::new();
    let mut additions = Vec::new();
    let mut name_additions = Vec::new();
    let mut value_additions = Vec::new();
    let mut used = vec![false; files.len()];
    for (name, text) in sources {
        let f = match toml::from_str::<File>(text) {
            Ok(f) => f,
            Err(e) => {
                errors.push(((*name).to_owned(), format!("lists: {e}")));
                continue;
            }
        };
        let dir = name.rsplit_once('/').map_or("", |(d, _)| d);
        for spec in f.name_list {
            let text: Arc<str> = match (spec.names, spec.file) {
                (Some(n), None) => Arc::from(n),
                (None, Some(file)) => {
                    let path = format!("{dir}/{file}");
                    let found = (!file.contains('/') && file.ends_with(".txt"))
                        .then(|| files.iter().position(|(n, _)| *n == path))
                        .flatten();
                    let Some(i) = found else {
                        errors.push((
                            (*name).to_owned(),
                            format!("name_list: file {file:?} is no lists/*.txt of this pack"),
                        ));
                        continue;
                    };
                    if let Some(u) = used.get_mut(i) {
                        *u = true;
                    }
                    Arc::from(files.get(i).map_or("", |(_, t)| *t))
                }
                _ => {
                    errors.push((
                        (*name).to_owned(),
                        "name_list: set exactly one of names or file".into(),
                    ));
                    continue;
                }
            };
            let probe = NameList::new(vec![Arc::clone(&text)]);
            if probe.lines().next().is_none() {
                errors.push(((*name).to_owned(), "name_list: names is empty".into()));
                continue;
            }
            if !verified && let Some(e) = probe.lines().find_map(|l| name_entry(l).err()) {
                errors.push(((*name).to_owned(), format!("name_list: {e}")));
                continue;
            }
            match (spec.id, spec.extends) {
                (Some(id), None) if names.contains_key(&id) => errors.push((
                    (*name).to_owned(),
                    format!("name_list {id:?} is declared twice; use extends to add names"),
                )),
                (Some(id), None) => {
                    names.insert(id, vec![text]);
                }
                (None, Some(target)) => name_additions.push(((*name).to_owned(), target, text)),
                _ => errors.push((
                    (*name).to_owned(),
                    "name_list: set exactly one of id or extends".into(),
                )),
            }
        }
        for spec in f.host_list {
            let hosts: Result<Vec<String>, String> =
                spec.hosts.iter().map(|h| host_name(h)).collect();
            let hosts = match hosts {
                Ok(h) if !h.is_empty() => h,
                Ok(_) => {
                    errors.push(((*name).to_owned(), "host_list: hosts is empty".into()));
                    continue;
                }
                Err(e) => {
                    errors.push(((*name).to_owned(), format!("host_list: {e}")));
                    continue;
                }
            };
            match (spec.id, spec.extends, spec.kind.as_deref()) {
                (Some(id), None, kind @ (None | Some("domain_suffix" | "exact"))) => {
                    if out.hosts.contains_key(&id) {
                        errors.push((
                            (*name).to_owned(),
                            format!("host_list {id:?} is declared twice; use extends to add hosts"),
                        ));
                        continue;
                    }
                    out.hosts.insert(
                        id,
                        HostList {
                            suffix: kind != Some("exact"),
                            hosts,
                        },
                    );
                }
                (Some(_), None, Some(k)) => {
                    errors.push((
                        (*name).to_owned(),
                        format!("host_list: match {k:?} is not domain_suffix or exact"),
                    ));
                }
                (None, Some(target), None) => additions.push(((*name).to_owned(), target, hosts)),
                (None, Some(_), Some(_)) => {
                    errors.push((
                        (*name).to_owned(),
                        "host_list: extends cannot change match".into(),
                    ));
                }
                _ => errors.push((
                    (*name).to_owned(),
                    "host_list: set exactly one of id or extends".into(),
                )),
            }
        }
        for spec in f.value_list {
            let values: Vec<String> = match spec.values.iter().map(|v| value_entry(v)).collect() {
                Ok(v) => v,
                Err(e) => {
                    errors.push(((*name).to_owned(), format!("value_list: {e}")));
                    continue;
                }
            };
            // A declaration may start empty (its values come from other
            // packs' extends); an extension that adds nothing is a mistake.
            if values.is_empty() && spec.extends.is_some() {
                errors.push(((*name).to_owned(), "value_list: values is empty".into()));
                continue;
            }
            match (spec.id, spec.extends) {
                (Some(id), None) if out.values.contains_key(&id) => errors.push((
                    (*name).to_owned(),
                    format!("value_list {id:?} is declared twice; use extends to add values"),
                )),
                (Some(id), None) => {
                    out.values.insert(id, values);
                }
                (None, Some(target)) => value_additions.push(((*name).to_owned(), target, values)),
                _ => errors.push((
                    (*name).to_owned(),
                    "value_list: set exactly one of id or extends".into(),
                )),
            }
        }
        if let Err(m) = entities(f.vendor, f.host, f.repo, &mut out.store) {
            errors.push(((*name).to_owned(), m));
        }
    }
    for ((name, _), used) in files.iter().zip(used) {
        if !used {
            errors.push((
                (*name).to_owned(),
                "no [[name_list]] names this file".into(),
            ));
        }
    }
    for (name, target, hosts) in additions {
        match out.hosts.get_mut(&target) {
            Some(l) => l.hosts.extend(hosts),
            None => errors.push((
                name,
                format!("host_list extends {target:?}, which no pack declares"),
            )),
        }
    }
    for (name, target, text) in name_additions {
        match names.get_mut(&target) {
            Some(l) => l.push(text),
            None => errors.push((
                name,
                format!("name_list extends {target:?}, which no pack declares"),
            )),
        }
    }
    for (name, target, values) in value_additions {
        match out.values.get_mut(&target) {
            Some(l) => l.extend(values),
            None => errors.push((
                name,
                format!("value_list extends {target:?}, which no pack declares"),
            )),
        }
    }
    for l in out.hosts.values_mut() {
        l.hosts.sort();
        l.hosts.dedup();
    }
    for l in out.values.values_mut() {
        l.sort();
        l.dedup();
    }
    out.names = names
        .into_iter()
        .map(|(id, parts)| (id, Arc::new(NameList::new(parts))))
        .collect();
    (out, errors)
}

/// Add one list file's vendors, hosts and repositories to `into`.
fn entities(
    vendors: Vec<VendorSpec>,
    hosts: Vec<HostSpec>,
    repos: Vec<RepoSpec>,
    into: &mut StoreInput,
) -> Result<(), String> {
    for v in vendors {
        if into.vendors.iter().any(|x| x.id == v.id) {
            return Err(format!("vendor {:?} is listed twice", v.id));
        }
        into.vendors.push(Vendor {
            id: v.id,
            approved: v.approved,
            country: v.country,
            bank_changed_days_ago: v.bank_changed_days_ago,
        });
    }
    for h in hosts {
        if into.hosts.iter().any(|x| x.name == h.name) {
            return Err(format!("host {:?} is listed twice", h.name));
        }
        into.hosts.push(Host {
            name: h.name.to_ascii_lowercase(),
            approved: h.approved,
            internal: h.internal,
        });
    }
    for r in repos {
        if into.repos.iter().any(|x| x.name == r.name) {
            return Err(format!("repo {:?} is listed twice", r.name));
        }
        into.repos.push(Repo {
            name: r.name,
            protected_branches: r.protected_branches,
        });
    }
    Ok(())
}
