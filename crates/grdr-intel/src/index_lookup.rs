// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Candidate lookup resolution, version-range filtering, and strictest verdict selection (`docs/design/14`).

use std::collections::BTreeMap;

use crate::IntelError;
use crate::canonical::{
    canonicalize_domain, extract_canonical_host, parse_canonical_ip, split_purl_body_and_version,
};
use crate::fuse::BinaryFuse24;
use crate::index::IntelVerdictEntry;
use crate::index_ext::{CidrRule, parent_domain_candidates};
use crate::record::{IntelStatus, ObservableKind};
use crate::semver::{
    PackageEcosystem, is_unbounded_all_versions_range, version_in_vulnerable_range_for_ecosystem,
};

pub(crate) fn resolve_candidate_entries(
    fuse: &BinaryFuse24,
    exact_entries: &BTreeMap<String, Vec<IntelVerdictEntry>>,
    cidr_entries: &[CidrRule],
    kind: ObservableKind,
    value: &str,
    index_key: &str,
    candidate_ver: Option<&str>,
) -> Result<(bool, Vec<IntelVerdictEntry>), IntelError> {
    let fuse_hit = fuse.might_contain(index_key)?;
    if let Some(entries) = exact_entries.get(index_key) {
        let matched = filter_matching_entries(entries, kind, candidate_ver);
        if !matched.is_empty() {
            return Ok((true, matched.into_iter().cloned().collect()));
        }
    }
    if kind == ObservableKind::Domain {
        let dom = canonicalize_domain(value);
        for parent in parent_domain_candidates(&dom) {
            let pkey = format!("Domain:{parent}");
            if let Some(entries) = exact_entries.get(&pkey) {
                let matched = filter_matching_entries(entries, kind, None);
                if !matched.is_empty() {
                    return Ok((true, matched.into_iter().cloned().collect()));
                }
            }
        }
    } else if kind == ObservableKind::Url {
        if let Some(host) = extract_canonical_host(kind, value) {
            if let Some(ip) = parse_canonical_ip(&host) {
                let ip_key = format!("IpAddress:{ip}");
                if let Some(entries) = exact_entries.get(&ip_key) {
                    let matched = filter_matching_entries(entries, ObservableKind::IpAddress, None);
                    if !matched.is_empty() {
                        return Ok((true, matched.into_iter().cloned().collect()));
                    }
                }
                let cidr_hits: Vec<IntelVerdictEntry> = cidr_entries
                    .iter()
                    .filter(|r| r.matches_ip(ip) && r.entry.status != IntelStatus::None)
                    .map(|r| r.entry.clone())
                    .collect();
                if !cidr_hits.is_empty() {
                    return Ok((true, cidr_hits));
                }
            } else {
                for dom_cand in std::iter::once(host.clone()).chain(parent_domain_candidates(&host))
                {
                    let dkey = format!("Domain:{dom_cand}");
                    if let Some(entries) = exact_entries.get(&dkey) {
                        let matched =
                            filter_matching_entries(entries, ObservableKind::Domain, None);
                        if !matched.is_empty() {
                            return Ok((true, matched.into_iter().cloned().collect()));
                        }
                    }
                }
            }
        }
    } else if kind == ObservableKind::IpAddress
        && let Some(ip) = parse_canonical_ip(value)
    {
        let cidr_hits: Vec<IntelVerdictEntry> = cidr_entries
            .iter()
            .filter(|r| r.matches_ip(ip) && r.entry.status != IntelStatus::None)
            .map(|r| r.entry.clone())
            .collect();
        if !cidr_hits.is_empty() {
            return Ok((true, cidr_hits));
        }
    }
    Ok((fuse_hit, Vec::new()))
}

pub(crate) fn entry_pinned_purl_version(entry: &IntelVerdictEntry) -> Option<&str> {
    if entry.kind != ObservableKind::PackagePurl {
        return None;
    }
    let bare = entry
        .canonical_value
        .strip_prefix("PackagePurl:")
        .unwrap_or(&entry.canonical_value);
    split_purl_body_and_version(bare).1
}

fn filter_matching_entries<'a>(
    entries: &'a [IntelVerdictEntry],
    kind: ObservableKind,
    candidate_ver: Option<&str>,
) -> Vec<&'a IntelVerdictEntry> {
    entries
        .iter()
        .filter(|entry| entry.status != IntelStatus::None)
        .filter(|entry| {
            if kind != ObservableKind::PackagePurl {
                return true;
            }
            match (
                &entry.version_range,
                entry_pinned_purl_version(entry),
                candidate_ver,
            ) {
                (Some(range), _, Some(ver)) => {
                    let eco = PackageEcosystem::from_purl(
                        entry
                            .canonical_value
                            .strip_prefix("PackagePurl:")
                            .unwrap_or(&entry.canonical_value),
                    );
                    version_in_vulnerable_range_for_ecosystem(ver, range, eco)
                }
                (None, Some(pinned), Some(ver)) => pinned == ver,
                (Some(_), _, None) | (None, _, None) | (None, None, Some(_)) => true,
            }
        })
        .collect()
}

fn effective_entry_status(
    entry: &IntelVerdictEntry,
    kind: ObservableKind,
    candidate_ver: Option<&str>,
) -> IntelStatus {
    if entry.status == IntelStatus::Malicious
        && kind == ObservableKind::PackagePurl
        && candidate_ver.is_none()
    {
        if let Some(ref range) = entry.version_range {
            if !is_unbounded_all_versions_range(range) {
                return IntelStatus::Suspicious;
            }
        } else if entry_pinned_purl_version(entry).is_some() {
            return IntelStatus::Suspicious;
        }
    }
    entry.status
}

pub(crate) fn select_strictest_entry<'a>(
    entries: &[&'a IntelVerdictEntry],
    kind: ObservableKind,
    candidate_ver: Option<&str>,
) -> Option<(IntelStatus, &'a IntelVerdictEntry)> {
    let active_rank = |status: IntelStatus| -> u8 {
        match status {
            IntelStatus::Malicious => 4,
            IntelStatus::Suspicious => 3,
            IntelStatus::Vulnerable => 2,
            IntelStatus::Withdrawn => 1,
            IntelStatus::None => 0,
        }
    };
    entries
        .iter()
        .copied()
        .map(|e| (effective_entry_status(e, kind, candidate_ver), e))
        .max_by(|(sa, a), (sb, b)| {
            active_rank(*sa)
                .cmp(&active_rank(*sb))
                .then_with(|| a.severity.cmp(&b.severity))
                .then_with(|| b.record_id.cmp(&a.record_id))
        })
}
