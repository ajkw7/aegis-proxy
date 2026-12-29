use aegis_config::{PathMatchConfig, RouteConfig};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// Hostname tier for Gateway API route ordering.
///
/// Exact hosts (`0`) beat wildcard hosts (`1`), which beat catch-all (`2`).
/// Within exact and wildcard tiers, longer hostnames take precedence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostTierKey {
    pub kind_rank: u8,
    pub rev_len: Reverse<usize>,
}

/// Complete Gateway API precedence sort key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PrecedenceKey {
    pub host_tier: HostTierKey,
    pub path_kind_rank: u8,
    pub rev_path_len: Reverse<usize>,
    pub method_rank: u8,
    pub rev_header_count: Reverse<usize>,
    pub rev_query_count: Reverse<usize>,
    pub creation_missing: u8,
    pub creation_timestamp: String,
    pub namespaced_name: String,
    pub rule_idx: usize,
    pub match_idx: usize,
    pub tier_idx: usize,
}

pub struct RankedRoute {
    pub key: PrecedenceKey,
    pub route: RouteConfig,
}

/// Splits effective hostnames into distinct precedence tiers so exact hosts
/// always sort ahead of wildcard hosts and longer wildcards ahead of shorter ones.
pub fn group_hostnames_by_tier(
    effective_hosts: &BTreeSet<String>,
) -> Vec<(HostTierKey, Vec<String>)> {
    if effective_hosts.is_empty() || effective_hosts.contains("") {
        let mut tiers: BTreeMap<HostTierKey, Vec<String>> = BTreeMap::new();
        for host in effective_hosts {
            if host.is_empty() {
                tiers
                    .entry(HostTierKey {
                        kind_rank: 2,
                        rev_len: Reverse(0),
                    })
                    .or_default();
            } else {
                let tier = host_tier_key(host);
                tiers.entry(tier).or_default().push(host.clone());
            }
        }
        if tiers.is_empty() {
            tiers.insert(
                HostTierKey {
                    kind_rank: 2,
                    rev_len: Reverse(0),
                },
                Vec::new(),
            );
        }
        return tiers.into_iter().collect();
    }

    let mut tiers: BTreeMap<HostTierKey, Vec<String>> = BTreeMap::new();
    for host in effective_hosts {
        let tier = host_tier_key(host);
        tiers.entry(tier).or_default().push(host.clone());
    }
    tiers.into_iter().collect()
}

fn host_tier_key(host: &str) -> HostTierKey {
    if host.is_empty() {
        HostTierKey {
            kind_rank: 2,
            rev_len: Reverse(0),
        }
    } else if host.starts_with("*.") {
        HostTierKey {
            kind_rank: 1,
            rev_len: Reverse(host.len()),
        }
    } else {
        HostTierKey {
            kind_rank: 0,
            rev_len: Reverse(host.len()),
        }
    }
}

pub fn build_precedence_key(
    host_tier: HostTierKey,
    path_match: &PathMatchConfig,
    has_method: bool,
    (header_count, query_count): (usize, usize),
    creation_timestamp: Option<&str>,
    namespaced_name: &str,
    indices: (usize, usize, usize),
) -> PrecedenceKey {
    let (path_kind_rank, path_len) = match path_match {
        PathMatchConfig::Exact(v) => (0, v.len()),
        PathMatchConfig::Regex(v) => (1, v.len()),
        PathMatchConfig::Prefix(v) => (2, v.len()),
    };
    let (creation_missing, ts) = match creation_timestamp.filter(|s| !s.is_empty()) {
        Some(t) => (0, t.to_string()),
        None => (1, String::new()),
    };
    PrecedenceKey {
        host_tier,
        path_kind_rank,
        rev_path_len: Reverse(path_len),
        method_rank: if has_method { 0 } else { 1 },
        rev_header_count: Reverse(header_count),
        rev_query_count: Reverse(query_count),
        creation_missing,
        creation_timestamp: ts,
        namespaced_name: namespaced_name.to_string(),
        rule_idx: indices.0,
        match_idx: indices.1,
        tier_idx: indices.2,
    }
}
