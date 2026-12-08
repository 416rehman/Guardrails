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

/// Support access records stay out of the shared count cap, so no burst of records, support
/// records included, can push the record of operator access out of the organisation's log; they
/// leave it by age only (`AppState::append_support_audit`).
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

fn trim_support_records(audit: &mut Vec<AuditEntry>, cutoff: Timestamp) {
    audit.retain(|entry| !is_support_record(&entry.kind) || entry.timestamp >= cutoff);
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

    pub(crate) fn audit_snapshot(&self, data: &StoreData) -> Result<Vec<AuditEntry>, CodedError> {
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

    pub(crate) async fn audit_endpoint(
        &self,
        kind: &str,
        actor: &str,
        target: &str,
        summary: &str,
    ) -> Result<(), CodedError> {
        let now = Timestamp::now();
        let entry = [AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: now,
            kind: kind.to_owned(),
            actor: actor.to_owned(),
            summary: summary.to_owned(),
            target: target.to_owned(),
            policy_change: None,
        }];
        let cutoff = self.support_audit_cutoff(now).ok();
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
        if entries.is_empty() && data.audit.len() <= MAX_RETAINED_EVENTS {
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
