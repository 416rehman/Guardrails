// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;
use uuid::Uuid;

use grdr_core::{detect, policy, session};
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND, CODE_STORE_IO};
use grdr_model::eval::add_seconds;
use grdr_model::{
    ActionAttempt, ApprovalRequest, ApprovalState, AuditEntry, BatchEventsInput,
    BatchEventsResponse, CheckinRefusal, CodedError, DecideInput, DecisionReceipt, Device,
    DeviceCheckinRequest, DeviceCheckinResponse, Grant, Incident, SessionDetailResponse,
    SessionSummary, SignatureStatus, SigningKeypairExt as _, TrustedKeyInfo, Verdict, slugify_id,
    summarize_session_turns, summarize_sessions, verify_pack,
};

use super::AppState;
use super::decision_state::{
    bump_rule_counters, expire_pending_approvals, find_rule_metadata, record_attempt_and_receipt,
    trim_retained,
};
use super::integrity::{receipt_signature_error, server_keys};
use super::organisation::OrganisationState;
use super::users;

const GRANT_ANY_DEVICE: &str = "*";
const ERROR_CODE_PREFIX: &str = "GRDR-";
const ERROR_CODE_MAX_LEN: usize = 32;

/// A device receives only the grants that name it or every device.
fn grant_applies_to(grant: &Grant, device_id: &str) -> bool {
    grant.device_id == GRANT_ANY_DEVICE || grant.device_id == device_id
}

fn is_error_code(code: &str) -> bool {
    code.starts_with(ERROR_CODE_PREFIX)
        && code.len() <= ERROR_CODE_MAX_LEN
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}

impl AppState {
    pub async fn checkin_device(
        &self,
        req: DeviceCheckinRequest,
    ) -> Result<DeviceCheckinResponse, CodedError> {
        if req.hostname.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Device hostname cannot be empty.",
                "Provide a non-empty hostname in DeviceCheckinRequest.",
            ));
        }

        if let Some(refusal) = &req.last_refusal
            && !is_error_code(&refusal.code)
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Check-in refusal code is not a GRDR error code.",
                "Report the GRDR-<AREA>-<NNNN> code of the refusal.",
            ));
        }

        let now = Timestamp::now();
        let last_refusal = req.last_refusal.map(|refusal| CheckinRefusal {
            refused_at: refusal.refused_at.min(now),
            ..refusal
        });
        let device_id = req
            .device_id
            .filter(|id| !id.trim().is_empty())
            .unwrap_or_else(|| format!("dev-{}", slugify_id(&req.hostname, 48, "node")));

        let device = Device {
            id: device_id.clone(),
            hostname: req.hostname,
            os: req.os,
            arch: req.arch,
            install_profile: req.install_profile,
            daemon_version: req.daemon_version,
            online: true,
            hook_effective: req.hook_effective,
            agents: req.agents,
            mcp_servers: req.mcp_servers,
            artifacts: req.artifacts,
            user_id: req.user_id,
            user_display: req.user_display,
            last_seen: now,
            public_key: req
                .device_public_key
                .map(|key| TrustedKeyInfo::device_key(key.key_id, key.public_key_b64)),
            last_refusal,
        };

        let trusted_keys = self.trusted_keys();
        let (packs, grants, kill_switch) = {
            let mut guard = self.inner.write().await;
            if let Some(storage) = &self.storage
                && let Some(key) = &device.public_key
            {
                storage.pin_receipt_key(&self.signing_key, &device_id, key)?;
            }
            let code_before = guard
                .devices
                .iter()
                .find(|d| d.id == device_id)
                .and_then(|d| d.last_refusal.as_ref().map(|r| r.code.clone()));
            let code_now = device.last_refusal.as_ref().map(|r| r.code.as_str());
            if code_now.is_some() && code_now != code_before.as_deref() {
                guard.audit.insert(
                    0,
                    AuditEntry {
                        organisation: None,
                        id: format!("aud_{}", Uuid::now_v7().simple()),
                        timestamp: now,
                        kind: "device.checkin_refused".into(),
                        actor: device.hostname.clone(),
                        summary: format!(
                            "Endpoint {} refused a check-in reply ({})",
                            device.hostname,
                            device
                                .last_refusal
                                .as_ref()
                                .map_or("unknown", |r| r.code.as_str())
                        ),
                        target: device.id.clone(),
                    },
                );
            }
            if let Some(existing) = guard.devices.iter_mut().find(|d| d.id == device_id) {
                *existing = device.clone();
            } else {
                guard.devices.push(device.clone());
                guard.audit.insert(
                    0,
                    AuditEntry {
                        organisation: None,
                        id: format!("aud_{}", Uuid::now_v7().simple()),
                        timestamp: now,
                        kind: "device.enrolled".into(),
                        actor: device.hostname.clone(),
                        summary: format!(
                            "Enrolled endpoint {} ({} agents)",
                            device.hostname,
                            device.agents.len()
                        ),
                        target: device.id.clone(),
                    },
                );
            }
            trim_retained(&mut guard);
            self.persist_store(&mut guard)?;
            (
                guard
                    .packs
                    .iter()
                    .filter(|pack| verify_pack(pack, &trusted_keys) == SignatureStatus::Verified)
                    .cloned()
                    .collect(),
                guard
                    .grants
                    .iter()
                    .filter(|g| g.is_active(now) && grant_applies_to(g, &device_id))
                    .cloned()
                    .collect(),
                guard.kill_switch.clone(),
            )
        };

        self.emit_live(
            self.org_id().as_str(),
            "inventory:read",
            "inventory.device",
            format!(
                "Endpoint {} checked in ({} agents)",
                device.hostname,
                device.agents.len()
            ),
            None,
        );

        Ok(DeviceCheckinResponse {
            device,
            packs,
            grants,
            kill_switch,
            server_time: now,
            trusted_keys,
        })
    }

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
        mut batch: BatchEventsInput,
        principal: &str,
    ) -> Result<BatchEventsResponse, CodedError> {
        let now = Timestamp::now();
        let accepted = batch.attempts.len().saturating_add(batch.receipts.len());
        let mut findings_created: usize = 0;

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
            let device_key = guard
                .devices
                .iter()
                .find(|device| device.id == batch.device_id)
                .and_then(|device| device.public_key.as_ref());
            for receipt in &batch.receipts {
                if receipt.device_id != batch.device_id {
                    return Err(receipt_signature_error());
                }
                if !self.verify_ingested_receipt(receipt, device_key)? {
                    return Err(receipt_signature_error());
                }
            }
            let device_name = guard
                .devices
                .iter()
                .find(|d| d.id == batch.device_id)
                .map(|d| d.hostname.clone())
                .unwrap_or_else(|| batch.device_id.clone());

            super::session_evidence::resolve_batch_provenance(&mut guard, &mut batch);
            for receipt in &batch.receipts {
                if guard
                    .receipts
                    .iter()
                    .any(|existing| existing.receipt_id == receipt.receipt_id)
                {
                    continue;
                }
                bump_rule_counters(&mut guard.packs, receipt);
                if let Some(grant_id) = receipt.grant_id.as_deref()
                    && let Some(grant) = guard.grants.iter_mut().find(|g| g.grant_id == grant_id)
                {
                    grant.consume_use();
                }
                if receipt.verdict == Verdict::StepUp {
                    let (rule_title, required_grade) =
                        find_rule_metadata(&guard.packs, receipt.rule_id.as_deref());
                    guard.approvals.insert(
                        0,
                        ApprovalRequest {
                            organisation: None,
                            requested_by: Some(principal.into()),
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
                    guard.findings.insert(0, finding);
                    findings_created = findings_created.saturating_add(1);
                }
                let mut receipt = receipt.clone();
                receipt.signature_verified = Some(true);
                guard.receipts.push(receipt);
            }
            self.observe_live_feed(&guard);
            trim_retained(&mut guard);
            self.persist_store(&mut guard)?;
            if let Some(storage) = &self.storage {
                storage.append_and_commit_batch(&batch)?;
            }
        }

        if accepted > 0 {
            self.emit_live(
                self.org_id().as_str(),
                "activity:read",
                "uplink.batch",
                format!("Ingested {accepted} endpoint trace record(s)"),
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

        let receipts: Vec<DecisionReceipt> = guard
            .receipts
            .iter()
            .filter(|r| r.session_id == session_id)
            .cloned()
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
