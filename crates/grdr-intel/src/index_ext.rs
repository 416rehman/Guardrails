// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Delta merge, `state_digest`, CIDR rules, parent-domain lookup, and all-artefact guard helpers.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use grdr_crypto::{encode_lower_hex, sha256_digest};

use crate::IntelError;
use crate::canonical::{
    canonical_index_key_and_version, canonicalize_domain, normalize_observable, parse_canonical_ip,
};
use crate::fuse::BinaryFuse24;
use crate::index::{IntelIndex, IntelVerdictEntry};
use crate::pack::{GuardEntry, GuardEntryKind, ValidatedIntelPack};
use crate::record::{GrdrIntelId, IntelStatus, ObservableKind, compute_status};
use crate::semver::validate_version_range_syntax;
use crate::validators::validate_observable_syntax;

const MAX_ENTRY_STR_BYTES: usize = 4_096;
const MAX_INDEX_GUARD_DOMAINS: usize = 10_000;
const MAX_INDEX_KEYS: usize = 500_000;
const MAX_INDEX_TOTAL_ENTRIES: usize = 1_000_000;
const MAX_ENTRIES_PER_KEY: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CidrRule {
    pub network: String,
    pub prefix_len: u8,
    pub entry: IntelVerdictEntry,
}

impl CidrRule {
    #[must_use]
    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        let Ok(net) = self.network.parse::<IpAddr>() else {
            return false;
        };
        match (net, ip) {
            (IpAddr::V4(n), IpAddr::V4(c)) => ipv4_in_cidr(n, self.prefix_len, c),
            (IpAddr::V6(n), IpAddr::V6(c)) => ipv6_in_cidr(n, self.prefix_len, c),
            _ => false,
        }
    }
}

pub(crate) fn parse_cidr_prefix(raw: &str) -> Option<(IpAddr, u8)> {
    let (addr_s, prefix_s) = raw.trim().split_once('/')?;
    let ip = parse_canonical_ip(addr_s)?;
    let prefix = prefix_s.parse::<u8>().ok()?;
    match ip {
        IpAddr::V4(v4) if (8..=32).contains(&prefix) => {
            let masked = mask_ipv4(v4, prefix);
            Some((IpAddr::V4(masked), prefix))
        }
        IpAddr::V6(v6) if (16..=128).contains(&prefix) => {
            let masked = mask_ipv6(v6, prefix);
            Some((IpAddr::V6(masked), prefix))
        }
        _ => None,
    }
}

fn mask_ipv4(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let bits = u32::from(ip);
    let mask = if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32_u8.saturating_sub(prefix))
    };
    Ipv4Addr::from(bits & mask)
}

fn ipv4_in_cidr(net: Ipv4Addr, prefix: u8, cand: Ipv4Addr) -> bool {
    mask_ipv4(cand, prefix) == mask_ipv4(net, prefix)
}

fn mask_ipv6(ip: Ipv6Addr, prefix: u8) -> Ipv6Addr {
    let bits = u128::from(ip);
    let mask = if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128_u8.saturating_sub(prefix))
    };
    Ipv6Addr::from(bits & mask)
}

fn ipv6_in_cidr(net: Ipv6Addr, prefix: u8, cand: Ipv6Addr) -> bool {
    mask_ipv6(cand, prefix) == mask_ipv6(net, prefix)
}

pub(crate) fn parent_domain_candidates(host: &str) -> Vec<String> {
    let labels: Vec<&str> = host.split('.').filter(|s| !s.is_empty()).collect();
    let mut out = Vec::new();
    // Stop before single-label TLDs so matching `evil.test` never matches `test`.
    for start in 1..labels.len() {
        let rest = labels.get(start..).unwrap_or(&[]);
        if rest.len() >= 2 {
            out.push(rest.join("."));
        }
    }
    out
}

pub(crate) fn canonical_guard_entry_key(entry: &GuardEntry) -> Option<String> {
    match entry.kind {
        GuardEntryKind::Domain => {
            let dom = canonicalize_domain(&entry.value);
            (!dom.is_empty()).then(|| format!("Domain:{dom}"))
        }
        GuardEntryKind::PackagePurl => {
            let (base, _) =
                canonical_index_key_and_version(ObservableKind::PackagePurl, &entry.value);
            (!base.is_empty()).then_some(base)
        }
        GuardEntryKind::McpServer => {
            let clean = entry.value.trim().to_ascii_lowercase();
            (!clean.is_empty() && !clean.chars().any(char::is_whitespace))
                .then(|| format!("McpServer:{clean}"))
        }
        GuardEntryKind::Sha256 => {
            let norm = normalize_observable(ObservableKind::Sha256, &entry.value);
            (!norm.is_empty()).then_some(norm)
        }
        GuardEntryKind::IpAddress => {
            let norm = normalize_observable(ObservableKind::IpAddress, &entry.value);
            (!norm.is_empty()).then_some(norm)
        }
        GuardEntryKind::Url => {
            let norm = normalize_observable(ObservableKind::Url, &entry.value);
            (!norm.is_empty()).then_some(norm)
        }
        GuardEntryKind::SignerFingerprint => {
            let norm = normalize_observable(ObservableKind::SignerFingerprint, &entry.value);
            (!norm.is_empty()).then_some(norm)
        }
    }
}

pub(crate) fn compute_state_digest(
    exact_entries: &BTreeMap<String, Vec<IntelVerdictEntry>>,
    guard_domains: &BTreeSet<String>,
    guard_entries: &BTreeSet<String>,
    cidr_entries: &[CidrRule],
    rapid_lane: bool,
) -> [u8; 32] {
    let payload = serde_json::json!({
        "rapid_lane": rapid_lane,
        "guard_domains": guard_domains,
        "guard_entries": guard_entries,
        "exact_entries": exact_entries,
        "cidr_entries": cidr_entries,
    })
    .to_string();
    sha256_digest(payload.as_bytes())
}

pub(crate) fn state_digest_hex(digest: &[u8; 32]) -> String {
    encode_lower_hex(digest)
}

/// Merges a validated delta pack into an existing index state.
///
/// Cross-pack withdrawals assume the caller has verified `delta`'s publisher and signature
/// against the same trusted feed scope as the base index.
pub(crate) fn merge_pack_into_index(
    base_entries: &BTreeMap<String, Vec<IntelVerdictEntry>>,
    base_guard_domains: &BTreeSet<String>,
    base_guard_entries: &BTreeSet<String>,
    base_cidrs: &[CidrRule],
    base_rapid_lane: bool,
    delta: &ValidatedIntelPack,
    activation_epoch: u64,
) -> Result<IntelIndex, IntelError> {
    let withdrawn_ids: BTreeSet<&str> = delta
        .records
        .iter()
        .filter(|rec| {
            compute_status(rec) == IntelStatus::Withdrawn
                && rec
                    .withdrawal_tombstone
                    .as_ref()
                    .is_none_or(|t| t.record_id == rec.id)
        })
        .map(|rec| rec.id.as_str())
        .collect();

    let mut merged: BTreeMap<String, Vec<IntelVerdictEntry>> = BTreeMap::new();
    for (k, entries) in base_entries {
        let updated: Vec<IntelVerdictEntry> = entries
            .iter()
            .cloned()
            .map(|mut e| {
                if withdrawn_ids.contains(e.record_id.as_str()) {
                    e.status = IntelStatus::Withdrawn;
                }
                e
            })
            .collect();
        if !updated.is_empty() {
            merged.insert(k.clone(), updated);
        }
    }
    let mut merged_cidrs: Vec<CidrRule> = base_cidrs
        .iter()
        .cloned()
        .map(|mut r| {
            if withdrawn_ids.contains(r.entry.record_id.as_str()) {
                r.entry.status = IntelStatus::Withdrawn;
            }
            r
        })
        .collect();

    for (index_key, entry) in collect_pack_entries(delta, activation_epoch)? {
        let bucket = merged.entry(index_key).or_default();
        if !bucket.contains(&entry) {
            bucket.push(entry);
        }
    }

    let mut guard_domains = base_guard_domains.clone();
    for d in &delta.manifest.guard_domains {
        let canon = canonicalize_domain(d);
        if !canon.is_empty() {
            guard_domains.insert(canon);
        }
    }
    let mut guard_entries = base_guard_entries.clone();
    for ge in &delta.manifest.guard_entries {
        if let Some(k) = canonical_guard_entry_key(ge) {
            guard_entries.insert(k);
        }
    }

    let keys: Vec<String> = merged.keys().cloned().collect();
    let fuse = BinaryFuse24::build(&keys)?;
    let merged_cidrs = std::mem::take(&mut merged_cidrs);
    validate_index_fields(
        &fuse,
        &merged,
        &guard_domains,
        &guard_entries,
        &merged_cidrs,
    )?;
    Ok(IntelIndex::from_parts(
        fuse,
        merged,
        guard_domains,
        guard_entries,
        merged_cidrs,
        base_rapid_lane || delta.manifest.channel == "rapid",
    ))
}

pub(crate) fn collect_pack_entries(
    pack: &ValidatedIntelPack,
    activation_epoch: u64,
) -> Result<Vec<(String, IntelVerdictEntry)>, IntelError> {
    let mut out = Vec::new();
    for rec in &pack.records {
        let status = compute_status(rec);
        if status == IntelStatus::None {
            continue;
        }
        for obs in &rec.observables {
            validate_observable_syntax(obs.kind, &obs.value, MAX_ENTRY_STR_BYTES)
                .map_err(|msg| IntelError::InvalidRecord(msg.into()))?;
            if let Some(ref vr) = obs.version_range {
                validate_version_range_syntax(vr)?;
            }
            let full_canonical = normalize_observable(obs.kind, &obs.value);
            if full_canonical.is_empty() {
                continue;
            }
            let (index_key, pinned_ver) = canonical_index_key_and_version(obs.kind, &obs.value);
            let effective_range = match (&obs.version_range, pinned_ver.as_deref()) {
                (Some(r), _) => Some(r.clone()),
                (None, Some(v)) => {
                    let pinned_range = format!("=={v}");
                    validate_version_range_syntax(&pinned_range)
                        .ok()
                        .map(|()| pinned_range)
                }
                (None, None) => None,
            };
            out.push((
                index_key,
                IntelVerdictEntry {
                    record_id: rec.id.as_str().to_owned(),
                    kind: obs.kind,
                    canonical_value: full_canonical,
                    version_range: effective_range,
                    status,
                    severity: rec.severity,
                    activation_epoch,
                },
            ));
        }
    }
    Ok(out)
}

pub(crate) fn validate_verdict_entry_fields(
    record_id: &str,
    kind: ObservableKind,
    canonical_value: &str,
    version_range: Option<&str>,
) -> Result<String, IntelError> {
    let canonical_id = GrdrIntelId::parse(record_id)?;
    if canonical_value.len() > MAX_ENTRY_STR_BYTES || canonical_value.chars().any(char::is_control)
    {
        return Err(IntelError::InvalidRecord(
            "entry canonical_value contains controls or exceeds bound".into(),
        ));
    }
    let prefix = format!("{kind:?}:");
    let bare = canonical_value.strip_prefix(&prefix).ok_or_else(|| {
        IntelError::InvalidRecord("entry canonical_value missing kind prefix".into())
    })?;
    validate_observable_syntax(kind, bare, MAX_ENTRY_STR_BYTES)
        .map_err(|msg| IntelError::InvalidRecord(msg.into()))?;
    if normalize_observable(kind, bare) != canonical_value {
        return Err(IntelError::InvalidRecord(
            "non-canonical entry canonical_value".into(),
        ));
    }
    if let Some(vr) = version_range {
        validate_version_range_syntax(vr)?;
    }
    Ok(canonical_id.as_str().to_owned())
}

pub(crate) fn validate_index_fields(
    fuse: &BinaryFuse24,
    exact_entries: &BTreeMap<String, Vec<IntelVerdictEntry>>,
    guard_domains: &BTreeSet<String>,
    guard_entries: &BTreeSet<String>,
    cidr_entries: &[CidrRule],
) -> Result<(), IntelError> {
    fuse.validate()?;
    if guard_domains.len() > MAX_INDEX_GUARD_DOMAINS {
        return Err(IntelError::NonRestrictivePack(
            "index guard_domains exceeds bound".into(),
        ));
    }
    for domain in guard_domains {
        if domain.is_empty() || domain.len() > 253 || canonicalize_domain(domain) != *domain {
            return Err(IntelError::NonRestrictivePack(
                "index guard_domains entry is not canonical".into(),
            ));
        }
    }
    if guard_entries.len() > MAX_INDEX_GUARD_DOMAINS {
        return Err(IntelError::NonRestrictivePack(
            "index guard_entries exceeds bound".into(),
        ));
    }
    for entry in guard_entries {
        if entry.trim().is_empty()
            || entry.len() > MAX_ENTRY_STR_BYTES
            || entry.chars().any(char::is_control)
        {
            return Err(IntelError::NonRestrictivePack(
                "index guard_entries entry is empty, oversized, or contains controls".into(),
            ));
        }
        let Some((prefix, tail)) = entry.split_once(':') else {
            return Err(IntelError::NonRestrictivePack(
                "index guard_entries entry missing kind prefix".into(),
            ));
        };
        let valid_prefix = matches!(
            prefix,
            "Domain"
                | "PackagePurl"
                | "McpServer"
                | "Sha256"
                | "IpAddress"
                | "Url"
                | "SignerFingerprint"
        );
        if !valid_prefix || tail.trim().is_empty() {
            return Err(IntelError::NonRestrictivePack(
                "index guard_entries entry has unrecognized kind prefix or empty value".into(),
            ));
        }
    }
    if cidr_entries.len() > MAX_INDEX_KEYS {
        return Err(IntelError::InvalidRecord(
            "index cidr_entries exceeds bound".into(),
        ));
    }
    for rule in cidr_entries {
        let candidate = format!("{}/{}", rule.network, rule.prefix_len);
        let Some((net, prefix_len)) = parse_cidr_prefix(&candidate) else {
            return Err(IntelError::InvalidRecord(
                "index cidr_entries contains invalid or overly broad CIDR rule".into(),
            ));
        };
        if net.to_string() != rule.network || prefix_len != rule.prefix_len {
            return Err(IntelError::InvalidRecord(
                "index cidr_entries rule is not canonical".into(),
            ));
        }
    }
    if exact_entries.len() > MAX_INDEX_KEYS {
        return Err(IntelError::InvalidRecord(
            "index exact_entries key count exceeds bound".into(),
        ));
    }
    let mut total_entries: usize = 0;
    for (key, entries) in exact_entries {
        if key.trim().is_empty()
            || key.len() > MAX_ENTRY_STR_BYTES
            || key.chars().any(char::is_control)
            || entries.is_empty()
            || entries.len() > MAX_ENTRIES_PER_KEY
        {
            return Err(IntelError::InvalidRecord(
                "index exact_entries bucket invalid or exceeds bound".into(),
            ));
        }
        total_entries = total_entries
            .checked_add(entries.len())
            .filter(|&n| n <= MAX_INDEX_TOTAL_ENTRIES)
            .ok_or_else(|| {
                IntelError::InvalidRecord("index exact_entries total count exceeds bound".into())
            })?;
        if !fuse.might_contain(key)? {
            return Err(IntelError::CorruptFilter(
                "index exact_entries key absent from fuse filter".into(),
            ));
        }
        for entry in entries {
            let prefix = format!("{:?}:", entry.kind);
            let bare = entry.canonical_value.strip_prefix(&prefix).unwrap_or("");
            let (expected_key, _) = canonical_index_key_and_version(entry.kind, bare);
            if expected_key != *key {
                return Err(IntelError::InvalidRecord(
                    "index entry does not match bucket key".into(),
                ));
            }
        }
    }
    Ok(())
}
