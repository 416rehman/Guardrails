// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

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
    audit.splice(..0, entries.iter().cloned());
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

impl EmbeddedStorage {
    fn append_endpoint_audit(&self, entries: &[AuditEntry]) -> Result<Vec<AuditEntry>, CodedError> {
        let audit_error = || {
            CodedError::new(
                grdr_model::error::CODE_STORE_IO,
                "Could not update the administrative audit log.",
                "Inspect the relational store.",
            )
        };
        loop {
            let previous = self.kv_get(KV_NAMESPACE_STATE, AUDIT_KEY)?;
            let mut audit = previous
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|_| audit_error())?
                .unwrap_or_default();
            add_entries(&mut audit, entries);
            let encoded = serde_json::to_string(&audit).map_err(|_| audit_error())?;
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
            data.audit = storage.append_endpoint_audit(entries)?;
        } else {
            add_entries(&mut data.audit, entries);
        }
        self.bump_revision(CollectionKind::AuditEvents);
        Ok(())
    }
}
