// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_core::analyze::{classify_target, normalize_attempt_target};
use grdr_core::policy::{
    ActorKind, CryptoEntropy, EngineInput, EngineOutput, EngineSnapshot, RequestBuildOptions,
    VerificationHints,
};
use grdr_core::session::SessionRuleState;
use grdr_model::{
    ApprovalGrade, CommandParseStatus, ControlPoint, IdentityMode, Mode, ProvenanceSource, Verdict,
};
use grdr_wire::messages::{EngineForwardFrame, EngineResultFrame};
use jiff::Timestamp;

use super::{MAX_CONSUMED_GRANT_TOMBSTONES, MAX_SNAPSHOT_AUTHORED_BYTES, StatelessEngine};
use crate::codec::{
    build_attempt, encode_core_records, encode_state_and_config_records, map_verdict_to_wire,
    session_labels_from_snapshot,
};
use crate::types::{EngineError, RESERVED_INTERNAL_REQUEST_PREFIX};

impl StatelessEngine {
    pub(crate) fn evaluate_forward(
        &mut self,
        fwd: &EngineForwardFrame,
        now_wall: Timestamp,
    ) -> Result<EngineResultFrame, EngineError> {
        if fwd.request_id.starts_with(RESERVED_INTERNAL_REQUEST_PREFIX)
            || fwd.attempt_id.starts_with(RESERVED_INTERNAL_REQUEST_PREFIX)
        {
            return Err(EngineError::ProtocolError(
                "invalid request prefix".to_owned(),
            ));
        }
        if fwd.epoch != self.epoch {
            // A decision that crossed a policy change on the pipe: answer it unevaluated with
            // this engine's epoch, which the daemon refuses as stale, instead of exiting.
            return Ok(EngineResultFrame {
                request_id: fwd.request_id.clone(),
                attempt_id: fwd.attempt_id.clone(),
                epoch: self.epoch,
                ..EngineResultFrame::default()
            });
        }

        let attempt = build_attempt(fwd, &self.default_device_id, &self.hostname, now_wall)?;
        let prev_session = session_view_from_snapshot(&self.latest_snapshot, &attempt.session_id);
        let (_, command_status) = normalize_attempt_target(attempt.action_class, &attempt.target);
        let target_analysis = classify_target(attempt.action_class, &attempt.target);
        let mut entropy = CryptoEntropy;
        let _ = self
            .policy
            .step(EngineInput::Tick { now: now_wall }, &mut entropy, now_wall);

        let opts = RequestBuildOptions {
            identity_mode: IdentityMode::Named,
            host_profile: self.install_profile,
            actor_kind: if attempt.agent_name.trim().is_empty() {
                ActorKind::Human
            } else {
                ActorKind::Agent
            },
            agent_tier: if self.detector.is_known_agent(&attempt.agent_name) {
                "A".to_owned()
            } else {
                "B".to_owned()
            },
            os_name: std::env::consts::OS.to_owned(),
            attribution_grade: ApprovalGrade::G2,
            min_attribution_grade: ApprovalGrade::G1,
            eligible_grant_ids: Some(fwd.eligible_grant_ids.iter().cloned().collect()),
            verification: VerificationHints {
                llm_tenant_verified: attempt.control_point == ControlPoint::Proxy
                    && attempt.provenance == ProvenanceSource::Mediated
                    && fwd
                        .attributes
                        .get("tenant.verified")
                        .is_some_and(|v| v == "true"),
                cloud_verified: attempt.control_point == ControlPoint::Proxy
                    && attempt.provenance == ProvenanceSource::Mediated
                    && fwd
                        .attributes
                        .get("cloud.verified")
                        .is_some_and(|v| v == "true"),
            },
            ..RequestBuildOptions::default()
        };

        let output = self
            .policy
            .step(
                EngineInput::Evaluate {
                    attempt: attempt.clone(),
                    options: Box::new(opts),
                    host_deadline_ms: None,
                },
                &mut entropy,
                now_wall,
            )
            .map_err(|err| EngineError::ProtocolError(format!("policy step failed: {err}")))?;

        let EngineOutput::Evaluated {
            receipt,
            obligations,
            consumed_grant_ids,
            executed_verb,
            retry_token,
            required_grade,
            local_click_eligible,
            ..
        } = output
        else {
            return Err(EngineError::ProtocolError(format!(
                "unexpected engine output variant: {output:?}"
            )));
        };
        let mut unsigned_receipt = *receipt;

        let mut min_grade = required_grade.unwrap_or(ApprovalGrade::G1);
        if unsigned_receipt.verdict == Verdict::Allow {
            if command_status == CommandParseStatus::Malformed {
                unsigned_receipt.verdict = Verdict::Deny;
                unsigned_receipt.rule_id = Some("session.malformed-command".to_owned());
                unsigned_receipt.mode_applied = Some(Mode::Block);
                unsigned_receipt.reason =
                    "Malformed command syntax blocked by command normalizer.".to_owned();
                unsigned_receipt.next_step =
                    "Fix quoting or inspect the command before retrying.".to_owned();
            } else if command_status == CommandParseStatus::Unresolved {
                unsigned_receipt.verdict = Verdict::StepUp;
                unsigned_receipt.rule_id = Some("session.opaque-command".to_owned());
                unsigned_receipt.mode_applied = Some(Mode::Ask);
                unsigned_receipt.reason = "Opaque shell construct requires approval.".to_owned();
                unsigned_receipt.next_step =
                    "Review the expanded command and approve before retrying.".to_owned();
            } else if let Some(escalation) =
                prev_session.pre_evaluate_escalation(&attempt, &target_analysis)
            {
                min_grade = min_grade.max(escalation.min_grade);
                unsigned_receipt.verdict = escalation.verdict;
                unsigned_receipt.rule_id = Some(escalation.rule_id.to_owned());
                unsigned_receipt.mode_applied = Some(Mode::Ask);
                unsigned_receipt.reason = escalation.reason.to_owned();
                unsigned_receipt.next_step = escalation.next_step.to_owned();
            }
        }

        let det = self
            .detector
            .inspect_attempt(&attempt, fwd, unsigned_receipt.verdict, now_wall);
        let policy_step_up = required_grade.is_some() && det.escalated_verdict.is_none();
        if let Some(escalated) = det.escalated_verdict {
            unsigned_receipt.verdict = escalated;
            min_grade = min_grade.max(ApprovalGrade::G1);
            if let Some(rid) = det.override_rule_id {
                unsigned_receipt.rule_id = Some(rid);
            }
            if let Some(reason) = det.override_reason {
                unsigned_receipt.reason = reason;
            }
        }

        let snap = self.policy.snapshot();
        for spent_gid in snap.spent_once_grants.keys() {
            if self.consumed_grant_ids.len() < MAX_CONSUMED_GRANT_TOMBSTONES {
                self.consumed_grant_ids.insert(spent_gid.clone());
            }
        }
        self.latest_snapshot = snap.clone();
        let labels = session_labels_from_snapshot(&snap, &attempt.session_id);
        let session_step = self.bump_session_step(&attempt.session_id);

        let mut authored_records = encode_core_records(&attempt, &unsigned_receipt, &det.findings)?;
        encode_state_and_config_records(
            &mut self.pending_compiled_down,
            &snap,
            self.detector.snapshot_state(),
            self.bundle.device_max_grade(),
            &mut self.last_snapshot_seq,
            MAX_SNAPSHOT_AUTHORED_BYTES,
            &mut authored_records,
        )?;

        let mut obligation_texts: Vec<String> = if unsigned_receipt.next_step.is_empty() {
            Vec::new()
        } else {
            vec![unsigned_receipt.next_step]
        };
        for ob in obligations {
            if !ob.detail.is_empty() && !obligation_texts.contains(&ob.detail) {
                obligation_texts.push(ob.detail);
            }
        }

        let step_up = unsigned_receipt.verdict == Verdict::StepUp;

        Ok(EngineResultFrame {
            request_id: fwd.request_id.clone(),
            attempt_id: unsigned_receipt.attempt_id,
            verdict: map_verdict_to_wire(unsigned_receipt.verdict) as i32,
            rule_id: unsigned_receipt.rule_id.unwrap_or_default(),
            reason: unsigned_receipt.reason,
            labels,
            obligations: obligation_texts,
            authored_records,
            session_step,
            consumed_grant_ids: if unsigned_receipt.verdict == Verdict::Allow {
                consumed_grant_ids
            } else {
                Vec::new()
            },
            epoch: self.epoch,
            retry_token: retry_token.filter(|_| {
                policy_step_up && executed_verb == grdr_model::ExecutedVerb::DenyWithRetryToken
            }),
            approval_context: (local_click_eligible && policy_step_up)
                .then(|| self.policy.local_approval_context(&attempt.session_id)),
            required_grade: step_up
                .then(|| grdr_wire::approval_frames::grade_name(min_grade).to_owned()),
        })
    }

    fn bump_session_step(&mut self, session_id: &str) -> u64 {
        let key = if session_id.trim().is_empty() {
            "default".to_owned()
        } else {
            session_id.to_owned()
        };
        if !self.eval_counts.contains_key(&key)
            && self.eval_counts.len() >= self.max_sessions
            && let Some(first_key) = self.eval_counts.keys().next().cloned()
        {
            self.eval_counts.remove(&first_key);
        }
        let next = self
            .eval_counts
            .get(&key)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.eval_counts.insert(key, next);
        next
    }
}

fn session_view_from_snapshot(snap: &EngineSnapshot, session_id: &str) -> SessionRuleState {
    let key = if session_id.trim().is_empty() {
        "default"
    } else {
        session_id
    };
    let mut view = SessionRuleState::new(key);
    if let Some(entry) = snap.sessions.iter().find(|s| s.session_id == key) {
        view.labels = entry.labels.clone();
        view.denial_count = entry.denial_count;
        view.step_up_count = entry.step_up_count;
        view.event_seq = entry.event_seq;
    }
    view
}
