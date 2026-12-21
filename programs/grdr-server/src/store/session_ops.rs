// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::HashMap;

use jiff::Timestamp;

use grdr_core::{detect, policy, session};
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_model::{
    ActionAttempt, ApprovalRequest, BatchEventsInput, BatchEventsResponse, CodedError, DecideInput,
    DecisionReceipt, Incident, SignatureStatus, SigningKeypairExt as _, TrustedKeyInfo,
    receipt_target_fingerprint, verify_grant, verify_receipt,
};
#[cfg(test)]
use grdr_model::{SessionDetailResponse, SessionSummary};

use super::AppState;
use super::decision_state::{
    expire_pending_approvals, record_attempt_and_receipt, record_receipt_side_effects,
    trim_retained,
};
use super::device_credentials::{forbidden, invalid_proof};
use super::device_inventory::grant_applies_to;
use super::organisation::OrganisationState;
use super::session_evidence::receipt_matches_grant;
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

        let (receipt, org_id) = {
            let mut guard = self.inner.write().await;
            let organisation = self.organisation_directory.current(self.org_id())?;
            if !organisation.is_some_and(|org| org.state == OrganisationState::Active) {
                return Err(CodedError::new(
                    grdr_model::error::CODE_POLICY_DENIED,
                    "This organisation cannot evaluate new mutations in its current state.",
                    "Check the organisation's lifecycle state.",
                ));
            }
            let mut staged = guard.clone();
            let org_id = staged
                .org_for_record(
                    &attempt.session_id,
                    &attempt.device_id,
                    self.org_id().as_str(),
                )
                .to_owned();
            let mut sess_state = session::replay_session_states(&staged.attempts, &staged.receipts)
                .remove(&attempt.session_id)
                .unwrap_or_else(|| session::SessionRuleState::new(attempt.session_id.clone()));
            sess_state.tuned_rules =
                super::rule_tunables::tuned_session_rules(&staged, &org_id, &attempt.device_id);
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
            record_attempt_and_receipt(
                &mut staged,
                attempt.clone(),
                receipt.clone(),
                now,
                self.org_id().as_str(),
                principal,
            );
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
        self.fleet_signer()?;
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
            let dir_now = self.organisation_directory.now();
            let organisation = self.organisation_directory.current(self.org_id())?;
            match organisation.as_ref().map(|org| org.state) {
                Some(OrganisationState::Active) => {}
                Some(OrganisationState::Suspended) => {
                    ensure_spine_only_batch(
                        &batch.attempts,
                        "Bulk and evidence telemetry ingest is deferred while the organisation is suspended.",
                    )?;
                }
                Some(OrganisationState::Deleting)
                    if organisation
                        .as_ref()
                        .is_some_and(|org| !org.writes_fenced(dir_now)) =>
                {
                    ensure_spine_only_batch(
                        &batch.attempts,
                        "Bulk and evidence telemetry ingest is deferred while the organisation is pending deletion.",
                    )?;
                }
                _ => {
                    return Err(CodedError::new(
                        grdr_model::error::CODE_POLICY_DENIED,
                        "This organisation is currently refusing this telemetry batch.",
                        "Retain the batch on the endpoint until intake resumes.",
                    ));
                }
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
                    .org_for_record(&receipt.session_id, device_id, self.org_id().as_str())
                    .to_owned();
                record_receipt_side_effects(
                    &mut staged,
                    &rec_org,
                    &device_name,
                    receipt,
                    now,
                    device_id,
                );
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
                staged.bind_organisation(self.org_id())?;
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
        super::activity_reads::summarize_sessions_for(&guard, &guard, self.org_id().as_str())
    }

    pub async fn incidents_for(&self, org_id: &str) -> Vec<Incident> {
        let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
        let guard = self.inner.read().await;
        let server_org = self.org_id().as_str();
        let attempts: Vec<_> = guard
            .attempts
            .iter()
            .filter(|a| {
                super::surfaces_exports::org_owns_record(
                    &guard,
                    org_id,
                    server_org,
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
                    server_org,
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
                super::surfaces_exports::org_owns_finding(&guard, org_id, server_org, f, local)
            })
            .cloned()
            .collect();
        let states = session::replay_session_states(&attempts, &receipts);
        detect::correlate_incidents(org_id, &findings, &states)
    }

    pub async fn list_approvals_for(&self, org_id: &str) -> Vec<ApprovalRequest> {
        let now = Timestamp::now();
        let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
        let server_org = self.org_id().as_str();
        let mut guard = self.inner.write().await;
        if expire_pending_approvals(&mut guard.approvals, now) {
            let _ = self.persist_store(&mut guard);
        }
        guard
            .approvals
            .iter()
            .filter(|a| {
                super::surfaces_exports::org_owns_record(
                    &guard,
                    org_id,
                    server_org,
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
            self.org_id().as_str(),
            session_id,
        )
    }

    pub fn trusted_keys(&self) -> Vec<TrustedKeyInfo> {
        self.fleet_key.pinned_keys(&self.signing_key)
    }
}

fn ensure_spine_only_batch(attempts: &[ActionAttempt], message: &str) -> Result<(), CodedError> {
    if attempts.iter().all(|attempt| {
        crate::auth::attempt_is_spine(attempt.span_kind, attempt.secondary_actions.is_empty())
    }) {
        return Ok(());
    }
    Err(CodedError::new(
        super::organisation::CODE_ORGANISATION_DEFERRED,
        message,
        "Retain bulk and evidence records on the device and retry later.",
    ))
}
