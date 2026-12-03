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
// Preserve room for administrative actions during a burst of denials.
const MAX_DEVICE_DENIALS: usize = MAX_RETAINED_EVENTS / 2;

fn device_denial(kind: &str) -> bool {
    kind.starts_with("device.") && kind.ends_with("_denied")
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
    let mut denials = 0usize;
    audit.retain(|entry| {
        if device_denial(&entry.kind) {
            denials = denials.saturating_add(1);
            denials <= MAX_DEVICE_DENIALS
        } else {
            true
        }
    });
    audit.truncate(MAX_RETAINED_EVENTS);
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
        let mut data = self.inner.write().await;
        self.append_endpoint_audit(
            &mut data,
            &[AuditEntry {
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: Timestamp::now(),
                kind: kind.to_owned(),
                actor: actor.to_owned(),
                summary: summary.to_owned(),
                target: target.to_owned(),
            }],
        )
    }

    pub(super) fn append_endpoint_audit(
        &self,
        data: &mut StoreData,
        entries: &[AuditEntry],
    ) -> Result<(), CodedError> {
        if entries.is_empty() && data.audit.len() <= MAX_RETAINED_EVENTS {
            return Ok(());
        }
        if let Some(storage) = &self.storage {
            data.audit = storage.merge_audit(entries)?;
        } else {
            add_entries(&mut data.audit, entries);
        }
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(())
    }
}
