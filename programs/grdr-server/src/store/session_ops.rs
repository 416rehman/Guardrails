// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use grdr_core::{detect, policy, session};
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_model::{
    ActionAttempt, ApprovalRequest, CodedError, DecideInput, DecisionReceipt, Grant, GrantScope,
    Incident, SigningKeypairExt as _, TrustedKeyInfo,
};
#[cfg(test)]
use grdr_model::{SessionDetailResponse, SessionSummary};

use super::AppState;
use super::decision_state::{expire_pending_approvals, record_attempt_and_receipt};
use super::device_inventory::grant_applies_to;
use super::integrity::server_keys;

impl AppState {
    pub async fn evaluate_and_record(
        &self,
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
        server_keys(&self.signing_key)
    }
}

pub(super) fn receipt_matches_grant(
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
