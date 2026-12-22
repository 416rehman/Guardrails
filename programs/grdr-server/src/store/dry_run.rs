// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use jiff::Timestamp;

use grdr_core::{policy, session};
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{CodedError, DecideInput, DecisionReceipt, PolicyPack};

use super::{AppState, OutboxMode, org_owns_record};

impl AppState {
    /// Decides what the policy would do with an action without recording it. It reads copies of
    /// the session state and grants, signs nothing, stores no attempt, receipt or counter, and
    /// emits no live event, so repeating it changes nothing a later reader can see.
    ///
    /// `draft` replaces the organisation's live packs when the caller tests a PolicyChange.
    pub async fn evaluate_dry_run(
        &self,
        org_id: &str,
        input: DecideInput,
        draft: Option<Vec<PolicyPack>>,
    ) -> Result<DecisionReceipt, CodedError> {
        if input.target.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Action target cannot be empty.",
                "Specify a command, file path, host, or tool name to test.",
            ));
        }
        let max_target_bytes = self.limits.endpoint.ipc.decide_field_max_bytes;
        if input.target.len() > max_target_bytes {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                format!("Action target exceeds decide_field_max_bytes ({max_target_bytes})."),
                "Shorten the target to fit within endpoint.ipc.decide_field_max_bytes.",
            ));
        }
        let max_id_bytes = self.limits.server.detect.max_id_bytes;
        validate_field_len("agent_name", &input.agent_name, max_id_bytes)?;
        if let Some(sid) = input.session_id.as_deref() {
            validate_field_len("session_id", sid.trim(), max_id_bytes)?;
        }
        if let Some(did) = input.device_id.as_deref() {
            validate_field_len("device_id", did.trim(), max_id_bytes)?;
        }

        let continues_session = input
            .session_id
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty());
        let local = self.outbox_mode() != OutboxMode::Shared;
        let server_org = self.org_id().as_str();
        if org_id != server_org {
            return Err(CodedError::new(
                grdr_ports::CODE_TENANT_SCOPE_MISMATCH,
                "Dry-run request organisation does not match this server instance.",
                "Send the dry-run request to the owning organisation endpoint.",
            ));
        }
        let now = Timestamp::now();
        let attempt = input.into_dry_run_attempt("Dry-run action attempt", now);

        let (session_attempts, session_receipts, mut grants, packs, kill_switch) = {
            let guard = self.inner.read().await;
            let attempt_org_ok = org_owns_record(
                &guard,
                org_id,
                server_org,
                &attempt.session_id,
                &attempt.device_id,
                local,
            );
            let session_attempts = if continues_session && attempt_org_ok {
                guard
                    .attempts
                    .iter()
                    .filter(|a| {
                        a.session_id == attempt.session_id
                            && org_owns_record(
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
            } else {
                Vec::new()
            };
            let session_receipts = if continues_session && attempt_org_ok {
                guard
                    .receipts
                    .iter()
                    .filter(|r| {
                        r.session_id == attempt.session_id
                            && org_owns_record(
                                &guard,
                                org_id,
                                server_org,
                                &r.session_id,
                                &r.device_id,
                                local,
                            )
                    })
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            let grants: Vec<_> = guard
                .grants
                .iter()
                .filter(|grant| {
                    (!attempt.device_id.is_empty() || grant.device_id == "*")
                        && org_owns_record(
                            &guard,
                            org_id,
                            server_org,
                            &grant.session_id,
                            &grant.device_id,
                            local,
                        )
                })
                .cloned()
                .collect();
            let packs = draft.unwrap_or_else(|| guard.packs_for(org_id).to_vec());
            let kill_switch = guard.kill_switch_for(org_id).clone();
            (
                session_attempts,
                session_receipts,
                grants,
                packs,
                kill_switch,
            )
        };

        let mut session_state = if session_attempts.is_empty() && session_receipts.is_empty() {
            None
        } else {
            session::replay_session_states(&session_attempts, &session_receipts)
                .remove(&attempt.session_id)
        }
        .unwrap_or_else(|| session::SessionRuleState::new(attempt.session_id.clone()));

        Ok(policy::evaluate_with_session(
            &attempt,
            &packs,
            &mut grants,
            &kill_switch,
            &mut session_state,
            now,
        ))
    }
}

fn validate_field_len(field: &str, value: &str, max_bytes: usize) -> Result<(), CodedError> {
    if value.len() > max_bytes {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            format!("{field} exceeds max_id_bytes ({max_bytes})."),
            "Provide an identifier within server.detect.max_id_bytes.",
        ));
    }
    Ok(())
}
