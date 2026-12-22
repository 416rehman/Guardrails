// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use grdr_model::{AuditEntry, CodedError};
use grdr_proto::common::CollectionKind;
use grdr_schema::limits::load_embedded_limits;
use jiff::Timestamp;
use uuid::Uuid;

use super::persistence::{EmbeddedStorage, KV_NAMESPACE_STATE};
use super::{AppState, MAX_RETAINED_EVENTS, StoreData};

pub(super) const AUDIT_KEY: &str = "audit";
pub(crate) const AUDIT_ACCESS: &str = "audit.access";
// Reads and device denials keep their own budgets, so a burst of either never pushes
// administrative changes out of the log.
const MAX_ACCESS_ENTRIES: usize = MAX_RETAINED_EVENTS / 4;
const MAX_AUTHENTICATED_DENIALS: usize = MAX_RETAINED_EVENTS / 4;
const MAX_UNAUTHENTICATED_DENIALS: usize = MAX_RETAINED_EVENTS / 8;
const UNAUTHENTICATED_BUCKET: &str = "__unauthenticated__";
static AUDIT_RING_TOTAL_CAP: OnceLock<Result<usize, String>> = OnceLock::new();

/// The share of the log an entry counts against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Budget {
    Change,
    Access,
    AuthenticatedDenial,
    UnauthenticatedDenial,
}

impl Budget {
    const PRIORITY_ORDER: [Self; 4] = [
        Self::Change,
        Self::Access,
        Self::AuthenticatedDenial,
        Self::UnauthenticatedDenial,
    ];

    fn of(entry: &AuditEntry) -> Self {
        if entry.kind == AUDIT_ACCESS {
            Self::Access
        } else if !(entry.kind.starts_with("device.") && entry.kind.ends_with("_denied")) {
            Self::Change
        } else if entry.actor == "unauthenticated" {
            Self::UnauthenticatedDenial
        } else {
            Self::AuthenticatedDenial
        }
    }

    fn max(self) -> usize {
        match self {
            Self::Change => MAX_RETAINED_EVENTS,
            Self::Access => MAX_ACCESS_ENTRIES,
            Self::AuthenticatedDenial => MAX_AUTHENTICATED_DENIALS,
            Self::UnauthenticatedDenial => MAX_UNAUTHENTICATED_DENIALS,
        }
    }
}

fn audit_total_cap() -> usize {
    match AUDIT_RING_TOTAL_CAP.get_or_init(|| {
        load_embedded_limits()
            .map(|c| c.server.rest.audit_ring_total_entries)
            .map_err(|e| e.to_string())
    }) {
        Ok(cap) => *cap,
        Err(_) => MAX_RETAINED_EVENTS,
    }
}

fn org_bucket(entry: &AuditEntry) -> &str {
    if let Some(org) = entry.organisation.as_deref() {
        org
    } else if Budget::of(entry) == Budget::UnauthenticatedDenial {
        UNAUTHENTICATED_BUCKET
    } else {
        "__unassigned__"
    }
}

/// Keeps the first entries of each budget per organisation in `audit`, which is ordered newest
/// first, then bounds total size fairly across organisations so one noisy tenant cannot evict
/// another tenant's entries.
pub(crate) fn keep_within_budgets(audit: &mut Vec<AuditEntry>) {
    keep_within_budgets_capped(audit, audit_total_cap());
}

pub(super) fn keep_within_budgets_capped(audit: &mut Vec<AuditEntry>, total_cap: usize) {
    let mut kept: BTreeMap<(String, Budget), usize> = BTreeMap::new();
    audit.retain(|entry| {
        if is_support_record(&entry.kind) {
            return true;
        }
        let key = (org_bucket(entry).to_owned(), Budget::of(entry));
        let count = kept.entry(key).or_default();
        *count = count.saturating_add(1);
        *count <= Budget::of(entry).max()
    });
    let non_support_count = audit
        .iter()
        .filter(|entry| !is_support_record(&entry.kind))
        .count();
    if non_support_count <= total_cap {
        return;
    }
    let mut per_org: BTreeMap<String, usize> = BTreeMap::new();
    for entry in audit.iter().filter(|e| !is_support_record(&e.kind)) {
        let count = per_org.entry(org_bucket(entry).to_owned()).or_default();
        *count = count.saturating_add(1);
    }
    let mut excess = non_support_count.saturating_sub(total_cap);
    while excess > 0 {
        let Some(max_count) = per_org.values().copied().max() else {
            break;
        };
        if max_count == 0 {
            break;
        }
        let second = per_org
            .values()
            .copied()
            .filter(|&c| c < max_count)
            .max()
            .unwrap_or(0);
        let top_orgs = per_org.values().filter(|&&c| c == max_count).count();
        let step = max_count.saturating_sub(second);
        let max_drop = step.saturating_mul(top_orgs);
        if excess >= max_drop {
            for count in per_org.values_mut().filter(|c| **c == max_count) {
                *count = second;
            }
            excess = excess.saturating_sub(max_drop);
        } else {
            let base = excess.checked_div(top_orgs).unwrap_or(0);
            let rem = excess.checked_rem(top_orgs).unwrap_or(0);
            let mut idx = 0usize;
            for count in per_org.values_mut().filter(|c| **c == max_count) {
                let extra = usize::from(idx < rem);
                *count = count.saturating_sub(base.saturating_add(extra));
                idx = idx.saturating_add(1);
            }
            excess = 0;
        }
    }
    let mut budget_quotas = allocate_org_budget_quotas(audit, &per_org);
    audit.retain(|entry| {
        if is_support_record(&entry.kind) {
            return true;
        }
        let key = (org_bucket(entry).to_owned(), Budget::of(entry));
        match budget_quotas.get_mut(&key) {
            Some(rem) if *rem > 0 => {
                *rem = rem.saturating_sub(1);
                true
            }
            _ => false,
        }
    });
}

fn allocate_org_budget_quotas(
    audit: &[AuditEntry],
    per_org: &BTreeMap<String, usize>,
) -> BTreeMap<(String, Budget), usize> {
    let mut available: BTreeMap<(String, Budget), usize> = BTreeMap::new();
    for entry in audit.iter().filter(|e| !is_support_record(&e.kind)) {
        let key = (org_bucket(entry).to_owned(), Budget::of(entry));
        let count = available.entry(key).or_default();
        *count = count.saturating_add(1);
    }
    let mut quotas: BTreeMap<(String, Budget), usize> = BTreeMap::new();
    for (org, &org_cap) in per_org {
        let mut remaining = org_cap;
        for budget in Budget::PRIORITY_ORDER {
            if remaining == 0 {
                break;
            }
            let avail = available.get(&(org.clone(), budget)).copied().unwrap_or(0);
            let allow = avail.min(remaining);
            if allow > 0 {
                quotas.insert((org.clone(), budget), allow);
                remaining = remaining.saturating_sub(allow);
            }
        }
    }
    quotas
}

/// Support access records stay out of the shared count cap, so no burst of records, support
/// records included, can push the record of operator access out of the organisation's log; they
/// leave it by age only (`AppState::append_support_audit`).
pub(crate) fn is_support_record(kind: &str) -> bool {
    kind.starts_with("support.")
}

pub(super) fn trim_support_records(audit: &mut Vec<AuditEntry>, cutoff: Timestamp) {
    audit.retain(|entry| !is_support_record(&entry.kind) || entry.timestamp >= cutoff);
}

pub(super) fn add_entries(audit: &mut Vec<AuditEntry>, entries: &[AuditEntry]) {
    let mut ids: HashSet<_> = audit.iter().map(|entry| entry.id.clone()).collect();
    audit.extend(
        entries
            .iter()
            .filter(|entry| ids.insert(entry.id.clone()))
            .cloned(),
    );
    audit.sort_unstable_by(|a, b| (b.timestamp, &b.id).cmp(&(a.timestamp, &a.id)));
    keep_within_budgets(audit);
}

pub(super) fn decode_audit(raw: Option<&str>) -> Result<Vec<AuditEntry>, CodedError> {
    raw.map(serde_json::from_str)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(|_| audit_error())
}

pub(super) fn audit_error() -> CodedError {
    CodedError::new(
        grdr_model::error::CODE_STORE_IO,
        "Could not encode or decode the administrative audit log.",
        "Inspect the relational store.",
    )
}

pub(super) fn filter_org_audit(entries: &mut Vec<AuditEntry>, tenant_id: &str, default_org: &str) {
    entries.retain(|entry| audit_belongs_to_org(entry, tenant_id, default_org));
}

fn endpoint_entry(
    kind: &str,
    actor: &str,
    target: &str,
    summary: &str,
    organisation: Option<String>,
) -> AuditEntry {
    AuditEntry {
        organisation,
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp: Timestamp::now(),
        kind: kind.to_owned(),
        actor: actor.to_owned(),
        summary: summary.to_owned(),
        target: target.to_owned(),
        policy_change: None,
    }
}

impl EmbeddedStorage {
    fn mutate_audit(
        &self,
        mut update: impl FnMut(&mut Vec<AuditEntry>),
    ) -> Result<Vec<AuditEntry>, CodedError> {
        loop {
            let previous = self.kv_get(KV_NAMESPACE_STATE, AUDIT_KEY)?;
            let mut audit = decode_audit(previous.as_deref())?;
            update(&mut audit);
            let encoded = serde_json::to_string(&audit).map_err(|_| audit_error())?;
            if previous.as_deref() == Some(encoded.as_str()) {
                return Ok(audit);
            }
            if self.kv_put_if_unchanged(
                KV_NAMESPACE_STATE,
                AUDIT_KEY,
                previous.as_deref(),
                &encoded,
            )? {
                return Ok(audit);
            }
        }
    }

    /// Merges `entries`, then lets `trim` drop records from the merged log, in one conditional
    /// write.
    pub(super) fn merge_audit_trimmed(
        &self,
        entries: &[AuditEntry],
        trim: impl Fn(&mut Vec<AuditEntry>),
    ) -> Result<Vec<AuditEntry>, CodedError> {
        self.mutate_audit(|audit| {
            add_entries(audit, entries);
            trim(audit);
        })
    }

    pub(super) fn merge_audit(
        &self,
        entries: &[AuditEntry],
    ) -> Result<Vec<AuditEntry>, CodedError> {
        self.merge_audit_trimmed(entries, |_| {})
    }

    pub(super) fn upsert_audit_entry(
        &self,
        entry: &AuditEntry,
    ) -> Result<Vec<AuditEntry>, CodedError> {
        self.mutate_audit(|audit| {
            if let Some(existing) = audit.iter_mut().find(|item| item.id == entry.id) {
                *existing = entry.clone();
            } else {
                add_entries(audit, std::slice::from_ref(entry));
            }
        })
    }
}

impl AppState {
    pub(crate) fn support_audit_cutoff(&self, now: Timestamp) -> Result<Timestamp, CodedError> {
        let retention_hours =
            i64::from(self.limits.server.operator.support_record_retention_days).saturating_mul(24);
        now.checked_sub(jiff::SignedDuration::from_hours(retention_hours))
            .map_err(|_| audit_error())
    }

    fn raw_audit_snapshot(&self, data: &StoreData) -> Result<Vec<AuditEntry>, CodedError> {
        let mut audit = match &self.storage {
            Some(storage) => {
                decode_audit(storage.kv_get(KV_NAMESPACE_STATE, AUDIT_KEY)?.as_deref())?
            }
            None => data.audit.clone(),
        };
        if let Ok(cutoff) = self.support_audit_cutoff(Timestamp::now()) {
            trim_support_records(&mut audit, cutoff);
        }
        Ok(audit)
    }

    /// Trims support records past retention in durable and in-memory logs when any are present.
    pub(crate) async fn prune_expired_support_audit(&self) {
        let Ok(cutoff) = self.support_audit_cutoff(Timestamp::now()) else {
            return;
        };
        let needs_trim = {
            let guard = self.inner.read().await;
            let stored = match &self.storage {
                Some(storage) => storage
                    .kv_get(KV_NAMESPACE_STATE, AUDIT_KEY)
                    .ok()
                    .flatten()
                    .and_then(|raw| decode_audit(Some(&raw)).ok())
                    .unwrap_or_default(),
                None => Vec::new(),
            };
            guard
                .audit
                .iter()
                .chain(stored.iter())
                .any(|entry| is_support_record(&entry.kind) && entry.timestamp < cutoff)
        };
        if !needs_trim {
            return;
        }
        let trim = |audit: &mut Vec<AuditEntry>| trim_support_records(audit, cutoff);
        let mut data = self.inner.write().await;
        let mut changed = false;
        if let Some(storage) = &self.storage {
            match storage.merge_audit_trimmed(&[], trim) {
                Ok(merged) => {
                    add_entries(&mut data.audit, &merged);
                    changed = true;
                }
                Err(err) => {
                    tracing::warn!(code = %err.code, "support audit retention prune failed");
                }
            }
        } else {
            let before = data.audit.len();
            trim(&mut data.audit);
            changed = data.audit.len() < before;
        }
        if changed {
            trim(&mut data.audit);
            self.bump_revision(CollectionKind::AuditEvents);
        }
    }

    pub(crate) fn audit_snapshot_for(
        &self,
        data: &StoreData,
        tenant_id: &str,
    ) -> Result<Vec<AuditEntry>, CodedError> {
        let mut entries = self.raw_audit_snapshot(data)?;
        filter_org_audit(&mut entries, tenant_id, self.org_id().as_str());
        Ok(entries)
    }

    #[cfg(test)]
    pub(crate) fn audit_snapshot(&self, data: &StoreData) -> Result<Vec<AuditEntry>, CodedError> {
        self.raw_audit_snapshot(data)
    }

    pub(crate) async fn audit_endpoint(
        &self,
        kind: &str,
        actor: &str,
        target: &str,
        summary: &str,
    ) -> Result<(), CodedError> {
        self.record_endpoint_audit(endpoint_entry(
            kind,
            actor,
            target,
            summary,
            Some(self.org_id().to_string()),
        ))
        .await
    }

    /// Records an entry that belongs to organisation `org`; only that organisation lists it.
    pub(crate) async fn audit_org_endpoint(
        &self,
        org: &str,
        kind: &str,
        actor: &str,
        target: &str,
        summary: &str,
    ) -> Result<(), CodedError> {
        self.record_endpoint_audit(endpoint_entry(
            kind,
            actor,
            target,
            summary,
            Some(org.to_owned()),
        ))
        .await
    }

    /// Adds `entry` to the audit log durably. An entry whose id is already there is not added
    /// again, so a record can be delivered more than once.
    pub(crate) async fn record_audit(&self, entry: AuditEntry) -> Result<(), CodedError> {
        self.record_endpoint_audit(entry).await
    }

    async fn record_endpoint_audit(&self, entry: AuditEntry) -> Result<(), CodedError> {
        let cutoff = self.support_audit_cutoff(entry.timestamp).ok();
        let entry = [entry];
        let trim = |audit: &mut Vec<AuditEntry>| {
            if let Some(cutoff) = cutoff {
                trim_support_records(audit, cutoff);
            }
        };
        if let Some(storage) = &self.storage {
            let merged = storage.merge_audit_trimmed(&entry, trim)?;
            let mut data = self.inner.write().await;
            add_entries(&mut data.audit, &merged);
            trim(&mut data.audit);
        } else {
            let mut data = self.inner.write().await;
            add_entries(&mut data.audit, &entry);
            trim(&mut data.audit);
        }
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(())
    }

    /// Writes one support access record to the organisation's log, in the same write dropping
    /// support records older than the retention window. Their number stays bounded because each
    /// operator asks for few grants a day (`support_requests_per_requester_day`). The audit feed
    /// then routes it to the organisation's sinks.
    pub(crate) async fn append_support_audit(&self, entry: AuditEntry) -> Result<(), CodedError> {
        #[cfg(test)]
        if self
            .fail_support_audit
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(CodedError::new(
                grdr_model::error::CODE_STORE_IO,
                "The test store refuses support audit writes.",
                "Clear fail_support_audit.",
            ));
        }
        let cutoff = self.support_audit_cutoff(entry.timestamp)?;
        let trim = |audit: &mut Vec<AuditEntry>| trim_support_records(audit, cutoff);
        let entries = [entry];
        let mut data = self.inner.write().await;
        if let Some(storage) = &self.storage {
            let merged = storage.merge_audit_trimmed(&entries, trim)?;
            add_entries(&mut data.audit, &merged);
        } else {
            add_entries(&mut data.audit, &entries);
        }
        trim(&mut data.audit);
        self.bump_revision(CollectionKind::AuditEvents);
        self.observe_live_feed(&data);
        Ok(())
    }

    pub(crate) fn append_endpoint_audit(
        &self,
        data: &mut StoreData,
        entries: &[AuditEntry],
    ) -> Result<(), CodedError> {
        if entries.is_empty() {
            return Ok(());
        }
        let cutoff = self.support_audit_cutoff(Timestamp::now()).ok();
        let trim = |audit: &mut Vec<AuditEntry>| {
            if let Some(cutoff) = cutoff {
                trim_support_records(audit, cutoff);
            }
        };
        if let Some(storage) = &self.storage {
            let merged = storage.merge_audit_trimmed(entries, trim)?;
            add_entries(&mut data.audit, &merged);
        } else {
            add_entries(&mut data.audit, entries);
        }
        trim(&mut data.audit);
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(())
    }
}

pub(crate) fn audit_belongs_to_org(entry: &AuditEntry, tenant_id: &str, default_org: &str) -> bool {
    if Budget::of(entry) == Budget::UnauthenticatedDenial {
        return false;
    }
    match entry.organisation.as_deref() {
        Some(org) => org == tenant_id,
        None => tenant_id == default_org,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_entry(id: &str, org: &str, kind: &str, sec: i64) -> AuditEntry {
        AuditEntry {
            organisation: Some(org.to_owned()),
            id: id.to_owned(),
            timestamp: Timestamp::from_second(sec).unwrap_or(Timestamp::UNIX_EPOCH),
            kind: kind.to_owned(),
            actor: "acc_test".to_owned(),
            summary: id.to_owned(),
            target: kind.to_owned(),
            policy_change: None,
        }
    }

    #[test]
    fn keep_within_budgets_partitions_by_org_and_evicts_fairly() {
        let mut entries = Vec::new();
        for i in 0..8 {
            entries.push(mk_entry(
                &format!("noisy_{i:02}"),
                "org_noisy",
                AUDIT_ACCESS,
                1000 + i64::from(i),
            ));
        }
        for i in 0..3 {
            entries.push(mk_entry(
                &format!("quiet_{i:02}"),
                "org_quiet",
                AUDIT_ACCESS,
                500 + i64::from(i),
            ));
        }
        entries.sort_unstable_by(|a, b| (b.timestamp, &b.id).cmp(&(a.timestamp, &a.id)));
        keep_within_budgets_capped(&mut entries, 6);
        assert_eq!(entries.len(), 6);
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.organisation.as_deref() == Some("org_quiet"))
                .count(),
            3
        );
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.organisation.as_deref() == Some("org_noisy"))
                .count(),
            3
        );
    }

    #[test]
    fn keep_within_budgets_preserves_change_ahead_of_access_and_denials_under_global_cap() {
        let mut entries = Vec::new();
        for i in 0..3 {
            entries.push(mk_entry(
                &format!("chg_noisy_{i:02}"),
                "org_noisy",
                "policy.rule.updated",
                100 + i64::from(i),
            ));
        }
        for i in 0..5 {
            entries.push(mk_entry(
                &format!("acc_noisy_{i:02}"),
                "org_noisy",
                AUDIT_ACCESS,
                200 + i64::from(i),
            ));
        }
        for i in 0..5 {
            entries.push(mk_entry(
                &format!("auth_denial_{i:02}"),
                "org_noisy",
                "device.token_denied",
                300 + i64::from(i),
            ));
        }
        for i in 0..5 {
            let mut unauth = mk_entry(
                &format!("unauth_denial_{i:02}"),
                "org_noisy",
                "device.enrol_denied",
                400 + i64::from(i),
            );
            unauth.actor = "unauthenticated".to_owned();
            entries.push(unauth);
        }
        for i in 0..6 {
            entries.push(mk_entry(
                &format!("chg_other_{i:02}"),
                "org_other",
                "policy.rule.updated",
                500 + i64::from(i),
            ));
        }
        entries.sort_unstable_by(|a, b| (b.timestamp, &b.id).cmp(&(a.timestamp, &a.id)));
        keep_within_budgets_capped(&mut entries, 12);
        assert_eq!(entries.len(), 12);
        let noisy_ids: Vec<&str> = entries
            .iter()
            .filter(|e| e.organisation.as_deref() == Some("org_noisy"))
            .map(|e| e.id.as_str())
            .collect();
        assert_eq!(
            noisy_ids,
            vec![
                "acc_noisy_04",
                "acc_noisy_03",
                "acc_noisy_02",
                "chg_noisy_02",
                "chg_noisy_01",
                "chg_noisy_00",
            ]
        );
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.organisation.as_deref() == Some("org_other"))
                .count(),
            6
        );
    }

    #[test]
    fn keep_within_budgets_evicts_oldest_change_only_after_lower_budgets_exhausted() {
        let mut entries = Vec::new();
        for i in 0..5 {
            entries.push(mk_entry(
                &format!("chg_a_{i:02}"),
                "org_a",
                "policy.rule.updated",
                100 + i64::from(i),
            ));
        }
        for i in 0..4 {
            let mut unauth = mk_entry(
                &format!("unauth_a_{i:02}"),
                "org_a",
                "device.enrol_denied",
                200 + i64::from(i),
            );
            unauth.actor = "unauthenticated".to_owned();
            entries.push(unauth);
        }
        for i in 0..5 {
            entries.push(mk_entry(
                &format!("chg_b_{i:02}"),
                "org_b",
                "policy.rule.updated",
                300 + i64::from(i),
            ));
        }
        entries.sort_unstable_by(|a, b| (b.timestamp, &b.id).cmp(&(a.timestamp, &a.id)));
        keep_within_budgets_capped(&mut entries, 8);
        assert_eq!(entries.len(), 8);
        let a_ids: Vec<&str> = entries
            .iter()
            .filter(|e| e.organisation.as_deref() == Some("org_a"))
            .map(|e| e.id.as_str())
            .collect();
        assert_eq!(a_ids, vec!["chg_a_04", "chg_a_03", "chg_a_02", "chg_a_01"]);
    }
}
