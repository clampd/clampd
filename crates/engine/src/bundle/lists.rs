//! `[[vendor]]`, `[[host]]` and `[[repo]]` lists (03b §4.3), the entities
//! guardrails can read; `[[host_list]]` and `[[name_list]]`, which
//! detectors name.

use serde::Deserialize;
use std::collections::BTreeMap;

use crate::detect::{HostList, HostLists, NameList, NameLists};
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
/// `names` holds one `<ecosystem>:<name>[@<version>]` per line; blank lines
/// and `#` comments are skipped.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NameListSpec {
    id: Option<String>,
    extends: Option<String>,
    names: String,
}

/// One entry, checked: a known ecosystem and a name already normalised, so
/// a lookup never needs to normalise the list.
fn name_entry(line: &str) -> Result<&str, String> {
    let (eco, rest) = line
        .split_once(':')
        .ok_or_else(|| format!("{line:?} is not <ecosystem>:<name>"))?;
    if !packages::ECOSYSTEMS.contains(&eco) {
        return Err(format!(
            "{line:?}: ecosystem {eco:?} is not one of {:?}",
            packages::ECOSYSTEMS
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

/// Merge every `[[host_list]]` and `[[name_list]]` of the bundle's list
/// files: declarations first, then additions, so file order does not
/// matter. Errors carry the source name.
pub(crate) fn named_lists(
    sources: &[(&str, &str)],
) -> Result<(HostLists, NameLists), Vec<(String, String)>> {
    let mut lists = HostLists::new();
    let mut names: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut errors = Vec::new();
    let mut additions = Vec::new();
    let mut name_additions = Vec::new();
    for (name, text) in sources {
        // Syntax errors are reported by `parse`.
        let Ok(f) = toml::from_str::<File>(text) else {
            continue;
        };
        for spec in f.name_list {
            let entries: Result<Vec<String>, String> = spec
                .names
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(|l| name_entry(l).map(str::to_owned))
                .collect();
            let entries = match entries {
                Ok(e) if !e.is_empty() => e,
                Ok(_) => {
                    errors.push(((*name).to_owned(), "name_list: names is empty".into()));
                    continue;
                }
                Err(e) => {
                    errors.push(((*name).to_owned(), format!("name_list: {e}")));
                    continue;
                }
            };
            match (spec.id, spec.extends) {
                (Some(id), None) if names.contains_key(&id) => errors.push((
                    (*name).to_owned(),
                    format!("name_list {id:?} is declared twice; use extends to add names"),
                )),
                (Some(id), None) => {
                    names.insert(id, entries);
                }
                (None, Some(target)) => name_additions.push(((*name).to_owned(), target, entries)),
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
                    if lists.contains_key(&id) {
                        errors.push((
                            (*name).to_owned(),
                            format!("host_list {id:?} is declared twice; use extends to add hosts"),
                        ));
                        continue;
                    }
                    lists.insert(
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
    }
    for (name, target, hosts) in additions {
        match lists.get_mut(&target) {
            Some(l) => l.hosts.extend(hosts),
            None => errors.push((
                name,
                format!("host_list extends {target:?}, which no pack declares"),
            )),
        }
    }
    for (name, target, entries) in name_additions {
        match names.get_mut(&target) {
            Some(l) => l.extend(entries),
            None => errors.push((
                name,
                format!("name_list extends {target:?}, which no pack declares"),
            )),
        }
    }
    for l in lists.values_mut() {
        l.hosts.sort();
        l.hosts.dedup();
    }
    let names = names
        .into_iter()
        .map(|(id, mut entries)| {
            // Generated lists come sorted; sort only what is not.
            if !entries.is_sorted() {
                entries.sort();
            }
            entries.dedup();
            (id, Arc::new(NameList { entries }))
        })
        .collect();
    if errors.is_empty() {
        Ok((lists, names))
    } else {
        Err(errors)
    }
}

/// Add one list file to `into`.
pub(crate) fn parse(text: &str, into: &mut StoreInput) -> Result<(), String> {
    let f: File = toml::from_str(text).map_err(|e| format!("lists: {e}"))?;
    for v in f.vendor {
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
    for h in f.host {
        if into.hosts.iter().any(|x| x.name == h.name) {
            return Err(format!("host {:?} is listed twice", h.name));
        }
        into.hosts.push(Host {
            name: h.name.to_ascii_lowercase(),
            approved: h.approved,
            internal: h.internal,
        });
    }
    for r in f.repo {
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
