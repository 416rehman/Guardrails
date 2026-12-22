// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#[path = "surfaces_comply_dsar_cascade.rs"]
pub(crate) mod cascade;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_comply::{
    HoldsLedger, SubjectRequestExecution, SubjectRequestKind,
    SubjectRequestLifecycle as ComplySubjectLifecycle,
};
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{AuditEntry, CodedError};
use grdr_strings::sanitize_untrusted_text as sanitize_inert_text;

use crate::auth::AuthContext;
use crate::store::surfaces_comply_helpers::comply_to_coded;
use crate::store::surfaces_comply_seed::ensure_compliance_seeded_for;
use crate::store::surfaces_exports::{OutboxMode, tenant_evidence_for_org};
use crate::store::surfaces_types::{
    CollectionExclusionRecord, SubjectReqRecord, SubjectRequestLifecycle,
};
use crate::store::{AppState, StoreData};

use self::cascade::{apply_store_erasure_cascade, collect_subject_targets};

struct ReadyPendingErasure {
    idx: usize,
    subject_ref: String,
    exec: SubjectRequestExecution,
}

impl AppState {
    // Awaits W5 proto/RPC surface exposure outside surfaces_comply* ownership.
    #[allow(dead_code)]
    pub async fn execute_server_subject_request(
        &self,
        kind: SubjectRequestKind,
        subject_ref: &str,
        auth: &AuthContext,
    ) -> Result<SubjectRequestExecution, CodedError> {
        let now = Timestamp::now();
        let trimmed = subject_ref.trim();
        if trimmed.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Subject reference cannot be empty.",
                "Provide a user identifier, email, or pseudonym.",
            ));
        }

        if auth.tenant_id != self.org_id().as_str() {
            return Err(CodedError::new(
                grdr_ports::CODE_TENANT_SCOPE_MISMATCH,
                "Subject request belongs to a different organisation.",
                "Run this request against the organisation's own store.",
            ));
        }

        let local = self.outbox_mode() != OutboxMode::Shared;
        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);

        let evidence =
            tenant_evidence_for_org(&guard, &auth.tenant_id, self.org_id().as_str(), local);
        let (pseudonyms, root_sessions) = collect_subject_targets(&evidence, trimmed);
        let ledger = HoldsLedger {
            holds: guard
                .compliance_for(&auth.tenant_id)
                .map(|c| c.legal_holds.clone())
                .unwrap_or_default(),
        };
        let exec = grdr_comply::execute_subject_request(
            &auth.tenant_id,
            kind,
            trimmed,
            &pseudonyms,
            &root_sessions,
            &ledger,
            now,
        )
        .map_err(comply_to_coded)?;

        // Fail closed before mutating store state or recording Executed status.
        if let Some(ref cascade) = exec.erasure_cascade
            && self.storage.is_some()
        {
            let now_ms = now.as_millisecond();
            for sid in &cascade.destroyed_session_content_keys {
                self.erase_lake_session(sid, &exec.record.id, now_ms)?;
            }
        }

        let (status, hold_ids) = match &exec.record.lifecycle {
            ComplySubjectLifecycle::PendingHeld {
                hold_ids,
                disclose_hold,
            } => (
                SubjectRequestLifecycle::PendingHeld,
                if *disclose_hold {
                    hold_ids.clone()
                } else {
                    Vec::new()
                },
            ),
            ComplySubjectLifecycle::Submitted | ComplySubjectLifecycle::Fulfilled { .. } => {
                (SubjectRequestLifecycle::Executed, Vec::new())
            }
        };

        let is_executed_erasure =
            kind == SubjectRequestKind::Erasure && status == SubjectRequestLifecycle::Executed;
        let stored_subject_ref = if is_executed_erasure {
            "[erased]".to_owned()
        } else {
            sanitize_inert_text(&exec.record.subject_ref)
        };

        if let Some(comp) = guard.compliance_mut(&auth.tenant_id) {
            comp.subject_requests.insert(
                0,
                SubjectReqRecord {
                    request_id: exec.record.id.clone(),
                    organisation: auth.tenant_id.clone(),
                    kind: format!("{kind:?}").to_ascii_lowercase(),
                    subject_ref: stored_subject_ref,
                    status,
                    hold_ids,
                    requested_at: now.to_string(),
                    detail: sanitize_inert_text(&exec.record.detail),
                },
            );
            for raw_entry in &exec.exclusion_added {
                let entry = sanitize_inert_text(raw_entry);
                let already = comp
                    .exclusions
                    .iter()
                    .any(|e| e.organisation == auth.tenant_id && e.entry == entry);
                if !already {
                    comp.exclusions.push(CollectionExclusionRecord {
                        organisation: auth.tenant_id.clone(),
                        request_id: exec.record.id.clone(),
                        entry,
                        recorded_at: now.to_string(),
                    });
                }
            }
        }

        if !exec.exclusion_added.is_empty() {
            guard.audit.insert(
                0,
                AuditEntry {
                    organisation: Some(auth.tenant_id.clone()),
                    policy_change: None,
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "compliance.dsar.exclusion_recorded".to_owned(),
                    actor: auth.principal_id.clone(),
                    summary: format!(
                        "Recorded {} collection exclusion(s) under GDPR Art. 18/21",
                        exec.exclusion_added.len()
                    ),
                    target: exec.record.id.clone(),
                },
            );
        }

        if let Some(ref cascade) = exec.erasure_cascade {
            let scrubbed = apply_store_erasure_cascade(
                &mut guard,
                &auth.tenant_id,
                self.org_id().as_str(),
                local,
                trimmed,
                &cascade.pseudonyms_unlinked,
                &cascade.destroyed_session_content_keys,
                &exec.record.id,
                now,
            );
            guard.audit.insert(
                0,
                AuditEntry {
                    organisation: Some(auth.tenant_id.clone()),
                    policy_change: None,
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "compliance.dsar.erased".to_owned(),
                    actor: auth.principal_id.clone(),
                    summary: format!(
                        "GDPR Art. 17 erasure executed across {scrubbed} record(s) and {} session(s)",
                        cascade.destroyed_session_content_keys.len()
                    ),
                    target: exec.record.id.clone(),
                },
            );
        }

        self.persist_store(&mut guard)?;
        Ok(exec)
    }

    #[allow(dead_code)]
    pub async fn reprocess_held_erasures(&self, auth: &AuthContext) -> Result<usize, CodedError> {
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        ensure_compliance_seeded_for(&mut guard, &auth.tenant_id, now);

        let ledger = HoldsLedger {
            holds: guard
                .compliance_for(&auth.tenant_id)
                .map(|c| c.legal_holds.clone())
                .unwrap_or_default(),
        };
        self.reprocess_held_erasures_with_holds(&mut guard, &ledger, auth, now)
            .await
    }

    #[allow(dead_code)]
    pub(crate) async fn reprocess_held_erasures_with_holds(
        &self,
        guard: &mut StoreData,
        ledger: &HoldsLedger,
        auth: &AuthContext,
        now: Timestamp,
    ) -> Result<usize, CodedError> {
        if auth.tenant_id != self.org_id().as_str() {
            return Err(CodedError::new(
                grdr_ports::CODE_TENANT_SCOPE_MISMATCH,
                "Subject request belongs to a different organisation.",
                "Run this request against the organisation's own store.",
            ));
        }

        let local = self.outbox_mode() != OutboxMode::Shared;
        let pending: Vec<(usize, String)> = guard
            .compliance_for(&auth.tenant_id)
            .map(|c| {
                c.subject_requests
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| {
                        r.organisation == auth.tenant_id
                            && r.kind == "erasure"
                            && r.status == SubjectRequestLifecycle::PendingHeld
                    })
                    .map(|(idx, r)| (idx, r.subject_ref.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let evidence =
            tenant_evidence_for_org(guard, &auth.tenant_id, self.org_id().as_str(), local);
        let mut ready = Vec::new();
        for (idx, subject_ref) in pending {
            let (pseudonyms, root_sessions) = collect_subject_targets(&evidence, &subject_ref);
            let exec = grdr_comply::execute_subject_request(
                &auth.tenant_id,
                SubjectRequestKind::Erasure,
                &subject_ref,
                &pseudonyms,
                &root_sessions,
                ledger,
                now,
            )
            .map_err(comply_to_coded)?;
            if exec.erasure_cascade.is_some() {
                ready.push(ReadyPendingErasure {
                    idx,
                    subject_ref,
                    exec,
                });
            }
        }

        // Checkpoint each cleared request immediately after its lake DEKs are destroyed.
        let now_ms = now.as_millisecond();
        let mut executed_count = 0usize;
        for item in ready {
            let Some(cascade) = item.exec.erasure_cascade else {
                continue;
            };
            if self.storage.is_some() {
                for sid in &cascade.destroyed_session_content_keys {
                    self.erase_lake_session(sid, &item.exec.record.id, now_ms)?;
                }
            }
            let scrubbed = apply_store_erasure_cascade(
                guard,
                &auth.tenant_id,
                self.org_id().as_str(),
                local,
                &item.subject_ref,
                &cascade.pseudonyms_unlinked,
                &cascade.destroyed_session_content_keys,
                &item.exec.record.id,
                now,
            );
            if let Some(comp) = guard.compliance_mut(&auth.tenant_id)
                && let Some(rec) = comp.subject_requests.get_mut(item.idx)
            {
                rec.status = SubjectRequestLifecycle::Executed;
                rec.hold_ids.clear();
                rec.subject_ref = "[erased]".to_owned();
                rec.detail = sanitize_inert_text(&item.exec.record.detail);
            }
            guard.audit.insert(
                0,
                AuditEntry {
                    organisation: Some(auth.tenant_id.clone()),
                    policy_change: None,
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "compliance.dsar.erased".to_owned(),
                    actor: auth.principal_id.clone(),
                    summary: format!(
                        "Post-hold GDPR Art. 17 erasure executed across {scrubbed} record(s) and {} session(s)",
                        cascade.destroyed_session_content_keys.len()
                    ),
                    target: item.exec.record.id,
                },
            );
            self.persist_store(guard)?;
            executed_count = executed_count.saturating_add(1);
        }
        Ok(executed_count)
    }
}
