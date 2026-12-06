// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashSet;

use grdr_model::{AuditEntry, CodedError};
use grdr_proto::common::CollectionKind;
use jiff::Timestamp;
use uuid::Uuid;

use super::persistence::{EmbeddedStorage, KV_NAMESPACE_STATE};
use super::{AppState, MAX_RETAINED_EVENTS, StoreData};

pub(super) const AUDIT_KEY: &str = "audit";
// Preserve room for authenticated denials and administrative actions during a burst.
const MAX_AUTHENTICATED_DENIALS: usize = MAX_RETAINED_EVENTS / 4;
const MAX_UNAUTHENTICATED_DENIALS: usize = MAX_RETAINED_EVENTS / 8;

fn device_denial(kind: &str) -> bool {
    kind.starts_with("device.") && kind.ends_with("_denied")
}

/// Support access records stay out of the shared count cap, so no burst of other records can push
/// the record of operator access out of the organisation's log; they have their own age and count
/// bounds instead (`AppState::append_support_audit`).
pub(crate) fn is_support_record(kind: &str) -> bool {
    kind.starts_with("support.")
}

/// Keeps every support record and the newest `MAX_RETAINED_EVENTS` other records.
pub(crate) fn cap_audit(audit: &mut Vec<AuditEntry>) {
    let mut others = 0usize;
    audit.retain(|entry| {
        if is_support_record(&entry.kind) {
            return true;
        }
        others = others.saturating_add(1);
        others <= MAX_RETAINED_EVENTS
    });
}

/// Drops support records older than `cutoff` and all but the newest `max` of the rest. `audit`
/// is newest first.
fn trim_support_records(audit: &mut Vec<AuditEntry>, cutoff: Timestamp, max: usize) {
    let mut kept = 0usize;
    audit.retain(|entry| {
        if !is_support_record(&entry.kind) {
            return true;
        }
        kept = kept.saturating_add(1);
        entry.timestamp >= cutoff && kept <= max
    });
}

fn add_entries(audit: &mut Vec<AuditEntry>, entries: &[AuditEntry]) {
    let mut ids: HashSet<_> = audit.iter().map(|entry| entry.id.clone()).collect();
    audit.extend(
        entries
            .iter()
            .filter(|entry| ids.insert(entry.id.clone()))
            .cloned(),
    );
    audit.sort_unstable_by(|a, b| (b.timestamp, &b.id).cmp(&(a.timestamp, &a.id)));
    let mut auth_denials = 0usize;
    let mut unauth_denials = 0usize;
    audit.retain(|entry| {
        if !device_denial(&entry.kind) {
            return true;
        }
        if entry.actor == "unauthenticated" {
            unauth_denials = unauth_denials.saturating_add(1);
            unauth_denials <= MAX_UNAUTHENTICATED_DENIALS
        } else {
            auth_denials = auth_denials.saturating_add(1);
            auth_denials <= MAX_AUTHENTICATED_DENIALS
        }
    });
    cap_audit(audit);
}

fn decode_audit(raw: Option<&str>) -> Result<Vec<AuditEntry>, CodedError> {
    raw.map(serde_json::from_str)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(|_| audit_error())
}

fn audit_error() -> CodedError {
    CodedError::new(
        grdr_model::error::CODE_STORE_IO,
        "Could not encode or decode the administrative audit log.",
        "Inspect the relational store.",
    )
}

impl EmbeddedStorage {
    pub(super) fn merge_audit(
        &self,
        entries: &[AuditEntry],
    ) -> Result<Vec<AuditEntry>, CodedError> {
        self.merge_audit_trimmed(entries, |_| {})
    }

    /// Merges `entries`, then lets `trim` drop records from the merged log, in one conditional
    /// write.
    pub(super) fn merge_audit_trimmed(
        &self,
        entries: &[AuditEntry],
        trim: impl Fn(&mut Vec<AuditEntry>),
    ) -> Result<Vec<AuditEntry>, CodedError> {
        loop {
            let previous = self.kv_get(KV_NAMESPACE_STATE, AUDIT_KEY)?;
            let mut audit = decode_audit(previous.as_deref())?;
            add_entries(&mut audit, entries);
            trim(&mut audit);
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
}

impl AppState {
    pub(crate) fn audit_snapshot(&self, data: &StoreData) -> Result<Vec<AuditEntry>, CodedError> {
        match &self.storage {
            Some(storage) => {
                decode_audit(storage.kv_get(KV_NAMESPACE_STATE, AUDIT_KEY)?.as_deref())
            }
            None => Ok(data.audit.clone()),
        }
    }

    pub(crate) async fn audit_endpoint(
        &self,
        kind: &str,
        actor: &str,
        target: &str,
        summary: &str,
    ) -> Result<(), CodedError> {
        let entry = [AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: Timestamp::now(),
            kind: kind.to_owned(),
            actor: actor.to_owned(),
            summary: summary.to_owned(),
            target: target.to_owned(),
        }];
        if let Some(storage) = &self.storage {
            let merged = storage.merge_audit(&entry)?;
            let mut data = self.inner.write().await;
            add_entries(&mut data.audit, &merged);
        } else {
            let mut data = self.inner.write().await;
            add_entries(&mut data.audit, &entry);
        }
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(())
    }

    /// Writes one support access record to the organisation's log, in the same write dropping
    /// support records older than the retention window and all but the newest
    /// `support_record_max`. The audit feed then routes it to the organisation's sinks.
    pub(crate) async fn append_support_audit(&self, entry: AuditEntry) -> Result<(), CodedError> {
        let limits = &self.limits.server.operator;
        let cutoff = entry
            .timestamp
            .checked_sub(jiff::SignedDuration::from_hours(
                i64::from(limits.support_record_retention_days).saturating_mul(24),
            ))
            .map_err(|_| audit_error())?;
        let max = usize::try_from(limits.support_record_max).unwrap_or(usize::MAX);
        let trim = |audit: &mut Vec<AuditEntry>| trim_support_records(audit, cutoff, max);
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
        if entries.is_empty() && data.audit.len() <= MAX_RETAINED_EVENTS {
            return Ok(());
        }
        if let Some(storage) = &self.storage {
            let merged = storage.merge_audit(entries)?;
            add_entries(&mut data.audit, &merged);
        } else {
            add_entries(&mut data.audit, entries);
        }
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(())
    }
}
