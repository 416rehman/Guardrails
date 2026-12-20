// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashMap;

use jiff::Timestamp;

use grdr_core::{detect, policy, session};
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_model::{
    ActionAttempt, ApprovalRequest, BatchEventsInput, BatchEventsResponse, CodedError, DecideInput,
    DecisionReceipt, Grant, GrantScope, Incident, SignatureStatus, SigningKeypairExt as _,
    TrustedKeyInfo, receipt_target_fingerprint, verify_grant, verify_receipt,
};
#[cfg(test)]
use grdr_model::{SessionDetailResponse, SessionSummary};
use grdr_proto::common::CollectionKind;

use super::AppState;
use super::decision_state::{
    expire_pending_approvals, record_attempt_and_receipt, record_receipt_side_effects,
    trim_retained,
};
use super::device_credentials::{forbidden, invalid_proof};
use super::device_inventory::grant_applies_to;
use crate::device_auth::EndpointRequest;

impl AppState {
    pub async fn evaluate_and_record(
        &self,
        input: DecideInput,
    ) -> Result<DecisionReceipt, CodedError> {
        self.evaluate_for_org(None, input).await
    }

    /// Evaluates an action for a caller authenticated for `org_id`. The session and device are
    /// bound to that organisation first, so another organisation cannot reuse either name.
    pub async fn evaluate_and_record_for_org(
        &self,
        org_id: &str,
        input: DecideInput,
    ) -> Result<DecisionReceipt, CodedError> {
        self.evaluate_for_org(Some(org_id), input).await
    }

    /// Marks every collection a recorded decision can change, so open Console views refresh.
    pub(crate) fn bump_decision_revisions(&self) {
        for collection in [
            CollectionKind::Sessions,
            CollectionKind::Approvals,
            CollectionKind::Findings,
            CollectionKind::Incidents,
            CollectionKind::Users,
            CollectionKind::AuditEvents,
        ] {
            self.bump_revision(collection);
        }
    }

    async fn evaluate_for_org(
        &self,
        bound_org: Option<&str>,
        input: DecideInput,
    ) -> Result<DecisionReceipt, CodedError> {
        if input.target.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Action target cannot be empty.",
                "Specify a command, file path, host, or tool name to evaluate.",
            ));
        }

        let now = Timestamp::now();
        let attempt = input.into_attempt(
            "sess-live-eval",
            "dev-demo-01",
            "console-tester",
            "Evaluated action attempt",
            now,
        );

        let (receipt, org_id) = {
            let mut guard = self.inner.write().await;
            let mut staged = guard.clone();
            if let Some(org_id) = bound_org {
                staged.respond.register_tenant_binding(
                    org_id,
                    Some(&attempt.session_id),
                    Some(&attempt.device_id),
                )?;
            }
            let org_id = staged
                .org_for_record(&attempt.session_id, &attempt.device_id)
                .to_owned();
            let mut sess_state = session::replay_session_states(&staged.attempts, &staged.receipts)
                .remove(&attempt.session_id)
                .unwrap_or_else(|| session::SessionRuleState::new(attempt.session_id.clone()));
            let mut receipt = {
                let packs = staged.packs_for(&org_id).to_vec();
                let kill_switch = staged.kill_switch_for(&org_id).clone();
                policy::evaluate_with_session(
                    &attempt,
                    &packs,
                    &mut staged.grants,
                    &kill_switch,
                    &mut sess_state,
                    now,
                )
            };
            self.signing_key.sign_receipt(&mut receipt).map_err(|_| {
                CodedError::new(
                    CODE_STORE_IO,
                    "Could not sign the decision receipt.",
                    "Check the server signing key and retry.",
                )
            })?;
            record_attempt_and_receipt(&mut staged, attempt.clone(), receipt.clone(), now);
            let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
            let detect_report = self.detect.evaluate(
                &mut staged,
                &org_id,
                local,
                crate::detect::observe_decision(&attempt, &receipt),
                self.detect_clock(now),
            )?;
            if let Some(storage) = &self.storage {
                storage.record_decision_audit(&self.signing_key, &receipt)?;
                storage.quarantine_detect_states(&detect_report.quarantined)?;
            }
            self.persist_store_snapshot(&staged)?;
            if let Some(storage) = &self.storage
                && let Some(next_state) = staged.detections.detect.get(&org_id)
                && guard.detections.detect.get(&org_id) != Some(next_state)
                && let Err(err) = storage.persist_detect_state(&org_id, next_state)
            {
                if let Err(rollback_err) = self.persist_store_snapshot(&guard) {
                    tracing::error!(code = %rollback_err.code, "failed to restore snapshot after detect state write error");
                }
                return Err(err);
            }
            *guard = staged;
            self.observe_live_feed(&guard);
            (receipt, org_id)
        };

        self.emit_live(
            &org_id,
            crate::access::perm::SESSION_METADATA_READ,
            "session.verdict",
            format!(
                "{:?} {} -> {}",
                receipt.verdict,
                attempt.action_class.as_str(),
                attempt.target
            ),
            Some(receipt.verdict),
        );

        Ok(receipt)
    }

    pub async fn ingest_batch(
        &self,
        endpoint: &EndpointRequest,
        mut batch: BatchEventsInput,
    ) -> Result<BatchEventsResponse, CodedError> {
        let now = Timestamp::now();
        // `grdr-uplink` counts both new and idempotent records toward watermark advancement.
        let accepted = batch.attempts.len().saturating_add(batch.receipts.len());
        let mut findings_created: usize = 0;
        let committed_records: usize;
        let org_id: String;

        {
            org_id = self
                .org_for_device_or_credential(&endpoint.proof.device_id)
                .await?;
            let mut guard = self.inner.write().await;
            let (_, device_keys) = self.verify_enrolled_endpoint_no_nonce(&endpoint.proof)?;
            let device_id = endpoint.proof.device_id.as_str();
            if batch.device_id != device_id
                || batch
                    .attempts
                    .iter()
                    .any(|attempt| attempt.device_id != device_id)
                || batch
                    .receipts
                    .iter()
                    .any(|receipt| receipt.device_id != device_id)
            {
                return Err(forbidden("Ingest device ID does not match the credential."));
            }
            let max_id_bytes = self.limits.server.detect.max_id_bytes;
            if batch.attempts.iter().any(|attempt| {
                !grdr_model::proto_conv::is_valid_event_id(&attempt.id, max_id_bytes)
            }) || batch.receipts.iter().any(|receipt| {
                !grdr_model::proto_conv::is_valid_event_id(&receipt.attempt_id, max_id_bytes)
            }) {
                return Err(CodedError::new(
                    CODE_INVALID_INPUT,
                    "Attempt ID is empty, too long, or contains disallowed characters.",
                    "Provide a valid attempt ID within server.detect.max_id_bytes.",
                ));
            }
            let foreign_session = batch
                .attempts
                .iter()
                .map(|attempt| attempt.session_id.as_str())
                .chain(
                    batch
                        .receipts
                        .iter()
                        .map(|receipt| receipt.session_id.as_str()),
                )
                .any(|sid| {
                    guard
                        .respond
                        .session_orgs
                        .get(sid)
                        .is_some_and(|owner| owner != org_id.as_str())
                });
            if foreign_session {
                return Err(forbidden(
                    "Ingest session ID belongs to a different organisation.",
                ));
            }
            let mut staged = guard.clone();
            let mut staged_dedup = self.load_receipt_dedup(device_id)?;
            let raw_attempts = std::mem::take(&mut batch.attempts);
            let mut validated_attempts = Vec::with_capacity(raw_attempts.len());
            let mut new_attempts = Vec::with_capacity(raw_attempts.len());
            for attempt in raw_attempts {
                if !staged_dedup.check_and_stage_attempt(&attempt, &self.limits, now)? {
                    new_attempts.push(attempt.clone());
                }
                validated_attempts.push(attempt);
            }
            batch.attempts = new_attempts;
            let mut new_receipts = Vec::new();
            let mut updated_grants = HashMap::new();
            let mut signing_keys_to_pin: HashMap<String, TrustedKeyInfo> = HashMap::new();
            let grant_keys = self.trusted_keys();
            let max_skew_secs = self.limits.server.ingest.max_skew_seconds;
            {
                let mut known_receipts: HashMap<_, _> = staged
                    .receipts
                    .iter()
                    .map(|receipt| (receipt.receipt_id.as_str(), receipt))
                    .collect();
                for receipt in &batch.receipts {
                    let Some(matched_key) = device_keys.iter().find(|candidate| {
                        verify_receipt(receipt, std::slice::from_ref(*candidate))
                            == SignatureStatus::Verified
                    }) else {
                        return Err(invalid_proof());
                    };
                    if let Some(previous) = known_receipts.insert(&receipt.receipt_id, receipt) {
                        if previous.signature == receipt.signature
                            && previous.device_id == device_id
                        {
                            let _ = staged_dedup.check_and_stage(receipt, &self.limits, now)?;
                            continue;
                        }
                        return Err(forbidden(
                            "Receipt ID is already assigned to different evidence.",
                        ));
                    }
                    if staged_dedup.check_and_stage(receipt, &self.limits, now)? {
                        continue;
                    }
                    signing_keys_to_pin
                        .entry(matched_key.key_id.clone())
                        .or_insert_with(|| matched_key.clone());
                    if let Some(id) = &receipt.grant_id {
                        let (position, original) = staged
                            .grants
                            .iter()
                            .enumerate()
                            .find(|(_, grant)| {
                                grant.grant_id == *id && grant_applies_to(grant, device_id)
                            })
                            .filter(|(_, grant)| {
                                verify_grant(grant, &grant_keys) == SignatureStatus::Verified
                            })
                            .ok_or_else(|| {
                                forbidden(
                                    "Receipt grant is unavailable to the authenticated device.",
                                )
                            })?;
                        let active_grant = updated_grants.get(&position).unwrap_or(original);
                        let linked_attempt = validated_attempts
                            .iter()
                            .chain(&staged.attempts)
                            .find(|attempt| {
                                attempt.id == receipt.attempt_id
                                    && attempt.device_id == device_id
                                    && attempt.session_id == receipt.session_id
                                    && attempt.action_class == receipt.action_class
                                    && (receipt.target == attempt.target
                                        || receipt.target
                                            == receipt_target_fingerprint(&attempt.target))
                            });
                        if !receipt_matches_grant(
                            active_grant,
                            receipt,
                            linked_attempt,
                            max_skew_secs,
                            now,
                        ) {
                            return Err(forbidden(
                                "Receipt grant is unavailable to the authenticated device.",
                            ));
                        }
                        let grant = updated_grants
                            .entry(position)
                            .or_insert_with(|| original.clone());
                        let remaining = grant.remaining_uses;
                        grant.consume_use();
                        if grant.remaining_uses != remaining {
                            self.signing_key.sign_grant(grant).map_err(|_| {
                                CodedError::new(
                                    CODE_STORE_IO,
                                    "Could not sign the updated grant.",
                                    "Retry ingest.",
                                )
                            })?;
                        }
                    }
                    let mut receipt = receipt.clone();
                    receipt.signature_verified = Some(true);
                    new_receipts.push(receipt);
                }
            }
            batch.receipts = new_receipts;
            if !batch.receipts.is_empty()
                && let Some(storage) = &self.storage
            {
                for signing_key in signing_keys_to_pin.into_values() {
                    storage.pin_receipt_key(&self.signing_key, device_id, &signing_key)?;
                }
            }
            let device_name = staged
                .devices
                .iter()
                .find(|d| d.id == batch.device_id)
                .map(|d| d.hostname.clone())
                .unwrap_or_else(|| batch.device_id.clone());

            super::session_evidence::resolve_batch_provenance(
                &mut staged,
                &mut batch,
                &device_keys,
            );
            for (position, grant) in staged.grants.iter_mut().enumerate() {
                if let Some(updated) = updated_grants.remove(&position) {
                    *grant = updated;
                }
            }
            for receipt in &batch.receipts {
                let findings_before = staged.findings.len();
                let rec_org = staged
                    .org_for_record(&receipt.session_id, device_id)
                    .to_owned();
                record_receipt_side_effects(&mut staged, &rec_org, &device_name, receipt, now);
                if staged.findings.len() > findings_before {
                    findings_created = findings_created.saturating_add(1);
                }
                staged.receipts.push(receipt.clone());
            }
            let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
            let observed = crate::detect::observe_batch(&batch, &staged.attempts, &device_name)?;
            let detect_report = self.detect.evaluate(
                &mut staged,
                &org_id,
                local,
                observed,
                self.detect_clock(now),
            )?;
            findings_created = findings_created.saturating_add(detect_report.findings_created);
            committed_records = batch.attempts.len().saturating_add(batch.receipts.len());
            if committed_records > 0 {
                if let Some(storage) = &self.storage {
                    storage.claim_store_writer()?;
                    storage.quarantine_detect_states(&detect_report.quarantined)?;
                }
                trim_retained(&mut staged);
                staged_dedup.commit(self)?;
                if let Err(err) = self.persist_store_snapshot(&staged) {
                    self.rollback_ingest_store(&guard, &staged, &staged_dedup);
                    return Err(err);
                }
                if let Some(storage) = &self.storage
                    && let Some(next_state) = staged.detections.detect.get(&org_id)
                    && guard.detections.detect.get(&org_id) != Some(next_state)
                    && let Err(err) = storage.persist_detect_state(&org_id, next_state)
                {
                    self.rollback_ingest_store(&guard, &staged, &staged_dedup);
                    return Err(err);
                }
                if let Some(storage) = &self.storage
                    && let Err(err) = storage.append_and_commit_batch(&batch)
                {
                    self.rollback_ingest_store(&guard, &staged, &staged_dedup);
                    return Err(err);
                }
                *guard = staged;
                self.observe_live_feed(&guard);
            }
        }

        if committed_records > 0 {
            self.emit_live(
                &org_id,
                crate::access::perm::SESSION_METADATA_READ,
                "uplink.batch",
                format!("Ingested {committed_records} endpoint trace record(s)"),
                None,
            );
        }

        Ok(BatchEventsResponse {
            accepted,
            findings_created,
        })
    }

    #[cfg(test)]
    pub async fn sessions(&self) -> Vec<SessionSummary> {
        let guard = self.inner.read().await;
        super::activity_reads::summarize_sessions_for(&guard, &guard, crate::auth::DEFAULT_TENANT)
    }

    pub async fn incidents_for(&self, org_id: &str) -> Vec<Incident> {
        let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
        let guard = self.inner.read().await;
        let attempts: Vec<_> = guard
            .attempts
            .iter()
            .filter(|a| {
                super::surfaces_exports::org_owns_record(
                    &guard,
                    org_id,
                    &a.session_id,
                    &a.device_id,
                    local,
                )
            })
            .cloned()
            .collect();
        let receipts: Vec<_> = guard
            .receipts
            .iter()
            .filter(|r| {
                super::surfaces_exports::org_owns_record(
                    &guard,
                    org_id,
                    &r.session_id,
                    &r.device_id,
                    local,
                )
            })
            .cloned()
            .collect();
        let findings: Vec<_> = guard
            .findings
            .iter()
            .filter(|f| {
                super::surfaces_exports::org_owns_record(
                    &guard,
                    org_id,
                    &f.session_id,
                    &f.device_id,
                    local,
                )
            })
            .cloned()
            .collect();
        let states = session::replay_session_states(&attempts, &receipts);
        detect::correlate_incidents(&findings, &states)
    }

    pub async fn list_approvals_for(&self, org_id: &str) -> Vec<ApprovalRequest> {
        let now = Timestamp::now();
        let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
        let mut guard = self.inner.write().await;
        if expire_pending_approvals(&mut guard.approvals, now) {
            let _ = self.persist_store(&guard);
        }
        guard
            .approvals
            .iter()
            .filter(|a| {
                super::surfaces_exports::org_owns_record(
                    &guard,
                    org_id,
                    &a.session_id,
                    &a.device_id,
                    local,
                )
            })
            .cloned()
            .collect()
    }

    #[cfg(test)]
    pub async fn session_detail(
        &self,
        session_id: &str,
    ) -> Result<SessionDetailResponse, CodedError> {
        let guard = self.inner.read().await;
        super::activity_reads::build_session_detail(
            self,
            &guard,
            crate::auth::DEFAULT_TENANT,
            session_id,
        )
    }

    pub fn trusted_keys(&self) -> Vec<TrustedKeyInfo> {
        self.fleet_key.pinned_keys(&self.signing_key)
    }
}

fn receipt_matches_grant(
    grant: &Grant,
    receipt: &DecisionReceipt,
    linked_attempt: Option<&ActionAttempt>,
    max_skew_secs: u64,
    now: Timestamp,
) -> bool {
    if !grant_applies_to(grant, &receipt.device_id)
        || now.as_second().abs_diff(receipt.decided_at.as_second()) > max_skew_secs
        || grant.action_class != receipt.action_class
        || (matches!(grant.scope, GrantScope::Once | GrantScope::Session)
            && grant.session_id != receipt.session_id)
    {
        return false;
    }
    if let Some(attempt) = linked_attempt {
        return grant.matches(attempt, receipt.decided_at);
    }
    if grant.target_pattern.starts_with("sha256:") && receipt.target.starts_with("sha256:") {
        return grant.is_active(receipt.decided_at) && grant.target_pattern == receipt.target;
    }
    let probe = ActionAttempt {
        id: receipt.attempt_id.clone(),
        session_id: receipt.session_id.clone(),
        device_id: receipt.device_id.clone(),
        device_name: String::new(),
        agent_name: receipt.agent_name.clone(),
        action_class: receipt.action_class,
        control_point: receipt.control_point,
        target: receipt.target.clone(),
        summary: String::new(),
        timestamp: receipt.decided_at,
        ..Default::default()
    };
    grant.matches(&probe, receipt.decided_at)
}
