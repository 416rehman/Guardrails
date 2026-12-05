// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashMap;

use jiff::Timestamp;
use uuid::Uuid;

use grdr_core::{detect, policy, session};
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_STORE_IO};
use grdr_model::eval::add_seconds;
use grdr_model::{
    ActionAttempt, ApprovalRequest, ApprovalState, BatchEventsInput, BatchEventsResponse,
    CodedError, DecideInput, DecisionReceipt, Grant, GrantScope, Incident, SessionDetailResponse,
    SessionSummary, SignatureStatus, SigningKeypairExt as _, TrustedKeyInfo, Verdict,
    receipt_target_fingerprint, summarize_session_turns, summarize_sessions, verify_grant,
    verify_receipt,
};

use super::AppState;
use super::decision_state::{
    bump_rule_counters, expire_pending_approvals, find_rule_metadata, record_attempt_and_receipt,
    trim_retained,
};
use super::device_credentials::{forbidden, invalid_proof};
use super::device_inventory::grant_applies_to;
use super::integrity::server_keys;
use super::organisation::OrganisationState;
use super::users;
use crate::device_auth::EndpointRequest;

impl AppState {
    pub async fn evaluate_and_record(
        &self,
        input: DecideInput,
        principal: &str,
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

        let receipt = {
            let mut guard = self.inner.write().await;
            let organisation = self.organisation_directory.get(self.org_id())?;
            if !organisation.is_some_and(|org| org.state == OrganisationState::Active) {
                return Err(CodedError::new(
                    grdr_model::error::CODE_POLICY_DENIED,
                    "This organisation cannot evaluate new mutations in its current state.",
                    "Check the organisation's lifecycle state.",
                ));
            }
            let mut sess_state = session::replay_session_states(&guard.attempts, &guard.receipts)
                .remove(&attempt.session_id)
                .unwrap_or_else(|| session::SessionRuleState::new(attempt.session_id.clone()));
            let mut receipt = {
                let data = &mut *guard;
                policy::evaluate_with_session(
                    &attempt,
                    &data.packs,
                    &mut data.grants,
                    &data.kill_switch,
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
            if let Some(storage) = &self.storage {
                storage.record_decision_audit(&self.signing_key, &receipt)?;
            }
            record_attempt_and_receipt(
                &mut guard,
                attempt.clone(),
                receipt.clone(),
                now,
                principal,
            );
            self.persist_store(&mut guard)?;
            receipt
        };

        self.emit_live(
            self.org_id().as_str(),
            "activity:read",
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

        {
            let mut guard = self.inner.write().await;
            let organisation = self.organisation_directory.get(self.org_id())?;
            if !organisation.is_some_and(|org| match org.state {
                OrganisationState::Active => true,
                OrganisationState::Suspended => batch.attempts.is_empty(),
                _ => false,
            }) {
                return Err(CodedError::new(
                    grdr_model::error::CODE_POLICY_DENIED,
                    "This organisation is currently refusing this telemetry batch.",
                    "Retain the batch on the endpoint until intake resumes.",
                ));
            }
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
                bump_rule_counters(&mut staged.packs, receipt);
                if receipt.verdict == Verdict::StepUp {
                    let (rule_title, required_grade) =
                        find_rule_metadata(&staged.packs, receipt.rule_id.as_deref());
                    staged.approvals.insert(
                        0,
                        ApprovalRequest {
                            organisation: None,
                            requested_by: Some(device_id.into()),
                            id: format!("apr_{}", Uuid::now_v7().simple()),
                            receipt_id: receipt.receipt_id.clone(),
                            session_id: receipt.session_id.clone(),
                            device_id: receipt.device_id.clone(),
                            device_name: device_name.clone(),
                            agent_name: receipt.agent_name.clone(),
                            action_class: receipt.action_class,
                            target: receipt.target.clone(),
                            rule_id: receipt
                                .rule_id
                                .clone()
                                .unwrap_or_else(|| "policy.step_up".into()),
                            rule_title,
                            required_grade,
                            reason: receipt.reason.clone(),
                            requested_at: receipt.decided_at,
                            state: ApprovalState::Pending {
                                expires_at: add_seconds(now, 1800),
                            },
                        },
                    );
                }
                if let Some(finding) = detect::finding_from_receipt(receipt, &device_name) {
                    staged.findings.insert(0, finding);
                    findings_created = findings_created.saturating_add(1);
                }
                staged.receipts.push(receipt.clone());
            }
            committed_records = batch.attempts.len().saturating_add(batch.receipts.len());
            if committed_records > 0 {
                if let Some(storage) = &self.storage {
                    storage.claim_store_writer()?;
                }
                trim_retained(&mut staged);
                staged.bind_organisation(self.org_id())?;
                staged_dedup.commit(self)?;
                if let Err(err) = self.persist_store_snapshot(&staged) {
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
                self.org_id().as_str(),
                "activity:read",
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

    pub async fn sessions(&self) -> Vec<SessionSummary> {
        let guard = self.inner.read().await;
        let states = session::replay_session_states(&guard.attempts, &guard.receipts);
        let mut summaries = summarize_sessions(&guard.attempts, &guard.receipts);
        session::attach_session_labels(&mut summaries, &states);
        users::mask_sessions(&mut summaries, &guard);
        summaries
    }

    pub async fn incidents(&self) -> Vec<Incident> {
        let guard = self.inner.read().await;
        let states = session::replay_session_states(&guard.attempts, &guard.receipts);
        detect::correlate_incidents(self.org_id().as_str(), &guard.findings, &states)
    }

    pub async fn list_approvals(&self) -> Vec<ApprovalRequest> {
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        if expire_pending_approvals(&mut guard.approvals, now) {
            let _ = self.persist_store(&mut guard);
        }
        guard.approvals.clone()
    }

    pub async fn session_detail(
        &self,
        session_id: &str,
    ) -> Result<SessionDetailResponse, CodedError> {
        let guard = self.inner.read().await;
        let states = session::replay_session_states(&guard.attempts, &guard.receipts);
        let mut summaries = summarize_sessions(&guard.attempts, &guard.receipts);
        session::attach_session_labels(&mut summaries, &states);
        let summary = summaries
            .into_iter()
            .find(|s| s.id == session_id)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Session `{session_id}` was not found."),
                    "Return to Sessions to pick an active session.",
                )
            })?;

        let mut summary_vec = [summary];
        users::mask_sessions(&mut summary_vec, &guard);
        let [summary] = summary_vec;

        let mut attempts: Vec<ActionAttempt> = guard
            .attempts
            .iter()
            .filter(|a| a.session_id == session_id)
            .cloned()
            .collect();
        users::mask_attempts(&mut attempts, &guard);

        let enrolled_keys = self.receipt_device_keys()?;
        let fleet_keys = self.trusted_keys();
        let receipts: Vec<DecisionReceipt> = guard
            .receipts
            .iter()
            .filter(|r| r.session_id == session_id)
            .cloned()
            .map(|mut r| {
                let status = match enrolled_keys.get(&r.device_id) {
                    Some(keys) if verify_receipt(&r, keys) == SignatureStatus::Verified => {
                        SignatureStatus::Verified
                    }
                    _ => verify_receipt(&r, &fleet_keys),
                };
                r.signature_verified = match status {
                    SignatureStatus::Verified => Some(true),
                    SignatureStatus::Invalid => Some(false),
                    SignatureStatus::Unsigned => None,
                };
                r
            })
            .collect();

        let turns = summarize_session_turns(&attempts, &receipts);
        let user = summary.user_id.as_deref().and_then(|uid| {
            users::build_user_profiles(&guard)
                .into_iter()
                .find(|u| u.id == uid)
        });

        Ok(SessionDetailResponse {
            session: summary,
            attempts,
            receipts,
            turns,
            user,
        })
    }

    pub fn trusted_keys(&self) -> Vec<TrustedKeyInfo> {
        server_keys(&self.signing_key)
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
