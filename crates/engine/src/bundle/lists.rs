//! `[[vendor]]`, `[[host]]` and `[[repo]]` lists (03b §4.3), the entities
//! guardrails can read.

use serde::Deserialize;

use crate::detect::{HostList, HostLists};
use crate::policy::{Host, Repo, StoreInput, Vendor};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    host_list: Vec<HostListSpec>,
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

/// Merge every `[[host_list]]` of the bundle's list files: declarations
/// first, then additions, so file order does not matter. Errors carry the
/// source name.
pub(crate) fn host_lists(sources: &[(&str, &str)]) -> Result<HostLists, Vec<(String, String)>> {
    let mut lists = HostLists::new();
    let mut errors = Vec::new();
    let mut additions = Vec::new();
    for (name, text) in sources {
        // Syntax errors are reported by `parse`.
        let Ok(f) = toml::from_str::<File>(text) else {
            continue;
        };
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
    for l in lists.values_mut() {
        l.hosts.sort();
        l.hosts.dedup();
    }
    if errors.is_empty() {
        Ok(lists)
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
