// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, HashSet};

use grdr_model::{AuditEntry, CodedError};
use grdr_proto::common::CollectionKind;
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

/// The share of the log an entry counts against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Budget {
    Change,
    Access,
    AuthenticatedDenial,
    UnauthenticatedDenial,
}

impl Budget {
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

/// Keeps the first entries of each budget in `audit`, which is ordered newest first.
pub(super) fn keep_within_budgets(audit: &mut Vec<AuditEntry>) {
    let mut kept: BTreeMap<Budget, usize> = BTreeMap::new();
    audit.retain(|entry| {
        let budget = Budget::of(entry);
        let count = kept.entry(budget).or_default();
        *count = count.saturating_add(1);
        *count <= budget.max()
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
    keep_within_budgets(audit);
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
    actor: &str,
    target: &str,
    summary: &str,
    org_id: Option<String>,
) -> AuditEntry {
    AuditEntry {
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp: Timestamp::now(),
        kind: kind.to_owned(),
        actor: actor.to_owned(),
        summary: summary.to_owned(),
        target: target.to_owned(),
        org_id,
    }
}

impl EmbeddedStorage {
    pub(super) fn merge_audit(
        &self,
        entries: &[AuditEntry],
    ) -> Result<Vec<AuditEntry>, CodedError> {
        loop {
            let previous = self.kv_get(KV_NAMESPACE_STATE, AUDIT_KEY)?;
            let mut audit = decode_audit(previous.as_deref())?;
            add_entries(&mut audit, entries);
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
        self.record_endpoint_audit(endpoint_entry(kind, actor, target, summary, None))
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

    async fn record_endpoint_audit(&self, entry: AuditEntry) -> Result<(), CodedError> {
        let entry = [entry];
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

    pub(crate) fn append_endpoint_audit(
        &self,
        data: &mut StoreData,
        entries: &[AuditEntry],
    ) -> Result<(), CodedError> {
        if entries.is_empty() {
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
