// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashSet;

use grdr_model::{AuditActorKind, AuditEntry, CodedError};
use grdr_proto::common::CollectionKind;
use grdr_schema::audit_kinds::{AuditLimitSubject, audit_kind_spec};
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use super::audit_actor::AuditActor;
use super::audit_limiter::{Admission, WindowBounds};
use super::audit_retention::AuditExpiry;
use super::device_credentials::CredentialIssuer;
use super::persistence::{EmbeddedStorage, KV_NAMESPACE_STATE};
use super::{AppState, StoreData};

pub(super) const AUDIT_KEY: &str = "audit";
pub(crate) const AUDIT_ACCESS: &str = "audit.access";

/// Support access records leave the log on their own, operator-set window
/// (`AppState::support_audit_cutoff`), apart from the organisation's audit retention.
pub(crate) fn is_support_record(kind: &str) -> bool {
    kind.starts_with("support.")
}

/// A device or caller that never authenticated; its entries belong to no organisation's history.
fn is_anonymous_server_wide(entry: &AuditEntry) -> bool {
    entry.actor_kind == AuditActorKind::Anonymous && entry.org_id.is_none()
}

/// Entries to store, and the earlier entries whose repeat count a merge raised.
#[derive(Default)]
struct Limited {
    record: Vec<AuditEntry>,
    anchors: Vec<AuditEntry>,
}

fn apply_anchor_counts(audit: &mut [AuditEntry], anchors: &[AuditEntry]) {
    for anchor in anchors {
        if let Some(held) = audit
            .iter_mut()
            .find(|e| e.id == anchor.id && e.org_id == anchor.org_id)
        {
            held.repeat_count = Some(
                held.repeat_count
                    .unwrap_or(1)
                    .max(anchor.repeat_count.unwrap_or(1)),
            );
        }
    }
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

fn endpoint_entry(
    kind: &str,
    actor: &AuditActor,
    target: &str,
    summary: &str,
    org_id: Option<String>,
) -> AuditEntry {
    AuditEntry {
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp: Timestamp::now(),
        kind: kind.to_owned(),
        actor: actor.id.clone(),
        actor_kind: actor.kind,
        acting_as: actor.acting_as.clone(),
        repeat_count: None,
        summary: summary.to_owned(),
        target: target.to_owned(),
        org_id,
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

    /// Merges `entries`, raises `anchors` repeat counts, and trims in one conditional write.
    pub(super) fn merge_audit_limited(
        &self,
        entries: &[AuditEntry],
        anchors: &[AuditEntry],
        trim: impl Fn(&mut Vec<AuditEntry>),
    ) -> Result<Vec<AuditEntry>, CodedError> {
        self.mutate_audit(|audit| {
            add_entries(audit, entries);
            apply_anchor_counts(audit, anchors);
            trim(audit);
        })
    }

    /// Merges `entries`, then lets `trim` drop records from the merged log, in one conditional
    /// write.
    pub(super) fn merge_audit_trimmed(
        &self,
        entries: &[AuditEntry],
        trim: impl Fn(&mut Vec<AuditEntry>),
    ) -> Result<Vec<AuditEntry>, CodedError> {
        self.merge_audit_limited(entries, &[], trim)
    }

    pub(super) fn merge_audit(
        &self,
        entries: &[AuditEntry],
    ) -> Result<Vec<AuditEntry>, CodedError> {
        self.merge_audit_trimmed(entries, |_| {})
    }

    /// Takes back entries a failed write had added, by id.
    pub(super) fn remove_audit_entries(&self, entries: &[AuditEntry]) -> Result<(), CodedError> {
        let ids: HashSet<&str> = entries.iter().map(|entry| entry.id.as_str()).collect();
        self.mutate_audit(|audit| audit.retain(|entry| !ids.contains(entry.id.as_str())))
            .map(drop)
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
        now.checked_sub(SignedDuration::from_hours(retention_hours))
            .map_err(|_| audit_error())
    }

    /// The age rules every organisation's history is kept by right now.
    pub(crate) fn audit_expiry(&self, data: &StoreData, now: Timestamp) -> AuditExpiry {
        AuditExpiry::new(
            data,
            now,
            self.support_audit_cutoff(now).ok(),
            self.limits.server.rest.audit_routine_per_org_max,
        )
    }

    fn raw_audit_snapshot(&self, data: &StoreData) -> Result<Vec<AuditEntry>, CodedError> {
        let mut audit = match &self.storage {
            Some(storage) => {
                decode_audit(storage.kv_get(KV_NAMESPACE_STATE, AUDIT_KEY)?.as_deref())?
            }
            None => data.audit.clone(),
        };
        self.audit_expiry(data, Timestamp::now()).retain(&mut audit);
        Ok(audit)
    }

    /// Removes entries past their retention window from the durable and the in-memory log.
    pub(crate) async fn prune_expired_audit(&self) {
        {
            let data = self.inner.read().await;
            let expiry = self.audit_expiry(&data, Timestamp::now());
            let stored = match &self.storage {
                Some(storage) => storage
                    .kv_get(KV_NAMESPACE_STATE, AUDIT_KEY)
                    .ok()
                    .flatten()
                    .and_then(|raw| decode_audit(Some(&raw)).ok())
                    .unwrap_or_default(),
                None => Vec::new(),
            };
            if data
                .audit
                .iter()
                .chain(stored.iter())
                .all(|entry| expiry.keeps(entry))
            {
                return;
            }
        }
        let mut data = self.inner.write().await;
        let expiry = self.audit_expiry(&data, Timestamp::now());
        let trim = |audit: &mut Vec<AuditEntry>| expiry.retain(audit);
        let before = data.audit.len();
        if let Some(storage) = &self.storage {
            match storage.merge_audit_trimmed(&[], trim) {
                Ok(merged) => add_entries(&mut data.audit, &merged),
                Err(err) => {
                    tracing::warn!(code = %err.code, "audit retention prune failed");
                    return;
                }
            }
        }
        trim(&mut data.audit);
        if data.audit.len() < before {
            self.bump_revision(CollectionKind::AuditEvents);
        }
    }

    pub(crate) fn audit_snapshot_for(
        &self,
        data: &StoreData,
        tenant_id: &str,
    ) -> Result<Vec<AuditEntry>, CodedError> {
        let mut entries = self.raw_audit_snapshot(data)?;
        entries.retain(|entry| audit_belongs_to_org(entry, tenant_id));
        Ok(entries)
    }

    #[cfg(test)]
    pub(crate) fn audit_snapshot(&self, data: &StoreData) -> Result<Vec<AuditEntry>, CodedError> {
        self.raw_audit_snapshot(data)
    }

    pub(crate) async fn audit_endpoint(
        &self,
        kind: &str,
        actor: &AuditActor,
        target: &str,
        summary: &str,
    ) -> Result<(), CodedError> {
        self.record_endpoint_audit(endpoint_entry(kind, actor, target, summary, None))
            .await
    }

    /// Records an entry that belongs to organisation `org`; only that organisation lists it.
    pub(crate) async fn audit_org_endpoint(
        &self,
        org: &str,
        kind: &str,
        actor: &AuditActor,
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
        let mut data = self.inner.write().await;
        self.write_audit(&mut data, &[entry])?;
        Ok(())
    }

    /// Writes one support access record to the organisation's log. Their number stays bounded
    /// because each operator asks for few grants a day (`support_requests_per_requester_day`).
    /// The audit feed then routes it to the organisation's sinks.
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
        let mut data = self.inner.write().await;
        self.write_audit(&mut data, &[entry])?;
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
        self.write_audit(data, entries)
    }

    /// Stores `entries` after the routine limits, drops what has left its retention window, and
    /// keeps the durable and in-memory logs the same.
    fn write_audit(&self, data: &mut StoreData, entries: &[AuditEntry]) -> Result<(), CodedError> {
        let limited = self.limit_repeats(data, entries);
        let expiry = self.audit_expiry(data, Timestamp::now());
        let trim = |audit: &mut Vec<AuditEntry>| expiry.retain(audit);
        if let Some(storage) = &self.storage {
            let merged = storage.merge_audit_limited(&limited.record, &limited.anchors, trim)?;
            add_entries(&mut data.audit, &merged);
        } else {
            add_entries(&mut data.audit, &limited.record);
        }
        apply_anchor_counts(&mut data.audit, &limited.anchors);
        trim(&mut data.audit);
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(())
    }

    /// Applies the per-subject limits of the kinds that declare one. An entry over its
    /// subject's budget is counted on that subject's last recorded entry and not stored.
    fn limit_repeats(&self, data: &StoreData, entries: &[AuditEntry]) -> Limited {
        let rest = &self.limits.server.rest;
        let bounds = WindowBounds {
            window: SignedDuration::from_secs(
                i64::try_from(rest.audit_subject_window_secs).unwrap_or(i64::MAX),
            ),
            budget: rest.audit_routine_per_subject,
            max_windows: rest.audit_subject_windows_max,
        };
        let mut limited = Limited::default();
        let mut limiter = self
            .audit_limiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in entries {
            let Some(subject) = audit_kind_spec(&entry.kind)
                .limit_by
                .map(|by| self.limit_subject(by, entry))
            else {
                limited.record.push(entry.clone());
                continue;
            };
            let org_id = entry.org_id.as_deref();
            let admission = limiter.admit(
                org_id,
                &entry.kind,
                &subject,
                &entry.id,
                entry.timestamp,
                bounds,
            );
            let Admission::Merged {
                anchor_id,
                repeat_count,
            } = admission
            else {
                limited.record.push(entry.clone());
                continue;
            };
            if let Some(held) = limited
                .record
                .iter_mut()
                .find(|e| e.id == anchor_id && e.org_id == entry.org_id)
            {
                held.repeat_count = Some(held.repeat_count.unwrap_or(1).max(repeat_count));
            } else if let Some(held) = data
                .audit
                .iter()
                .find(|e| e.id == anchor_id && e.org_id == entry.org_id)
            {
                let mut updated = held.clone();
                updated.repeat_count = Some(updated.repeat_count.unwrap_or(1).max(repeat_count));
                limited
                    .anchors
                    .retain(|a| a.id != updated.id || a.org_id != updated.org_id);
                limited.anchors.push(updated);
            } else {
                limiter.replace_anchor(org_id, &entry.kind, &subject, &entry.id);
                limited.record.push(entry.clone());
            }
        }
        limited
    }

    fn limit_subject(&self, by: AuditLimitSubject, entry: &AuditEntry) -> String {
        match by {
            AuditLimitSubject::Device => entry.target.clone(),
            AuditLimitSubject::Actor => entry.actor.clone(),
            AuditLimitSubject::Credential => self
                .credentials()
                .ok()
                .and_then(|credentials| {
                    credentials
                        .devices
                        .get(&entry.target)
                        .map(|device| match &device.issuer {
                            CredentialIssuer::DeploymentKey(id) => id.clone(),
                            CredentialIssuer::EnrolmentRule(id) => format!("rule:{id}"),
                        })
                })
                .unwrap_or_else(|| entry.target.clone()),
            AuditLimitSubject::Source => {
                format!(
                    "{}\u{1f}{}\u{1f}{}",
                    entry.actor, entry.target, entry.summary
                )
            }
        }
    }
}

pub(crate) fn audit_belongs_to_org(entry: &AuditEntry, tenant_id: &str) -> bool {
    match entry.org_id.as_deref() {
        Some(org) => org == tenant_id,
        None => tenant_id == crate::auth::DEFAULT_TENANT && !is_anonymous_server_wide(entry),
    }
}
