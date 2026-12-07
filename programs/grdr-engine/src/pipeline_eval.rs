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
        let scope_prefix = (!fwd.caller_principal.trim().is_empty()
            || fwd.os_logon_session_id.is_some())
        .then(|| {
            format!(
                "{}|{}",
                fwd.caller_principal.trim(),
                fwd.os_logon_session_id
                    .map_or_else(|| "none".to_owned(), |id| id.to_string())
            )
        });
        let root_base = if fwd.resolved_root_session.trim().is_empty() {
            attempt.session_id.as_str()
        } else {
            fwd.resolved_root_session.trim()
        };
        let claimed_session = (!fwd.claimed_session_id.trim().is_empty())
            .then(|| fwd.claimed_session_id.trim().to_owned());
        let parent_session = (!fwd.parent_session_id.trim().is_empty())
            .then(|| fwd.parent_session_id.trim().to_owned());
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
            claimed_session_id: claimed_session,
            root_session_id: Some(root_base.to_owned()),
            parent_session_id: parent_session,
            state_scope_prefix: scope_prefix,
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
        let state_key = opts.scoped_session_key(&attempt.session_id).into_owned();
        let parent_state_key = opts
            .parent_session_id
            .as_deref()
            .map(|p| opts.scoped_session_key(p).into_owned());
        let root_state_key = opts
            .root_session_id
            .as_deref()
            .map(|r| opts.scoped_session_key(r).into_owned());
        let prev_session = session_view_from_snapshot(
            &self.latest_snapshot,
            &state_key,
            parent_state_key.as_deref(),
            root_state_key.as_deref(),
        );
        let (_, command_status) = normalize_attempt_target(attempt.action_class, &attempt.target);
        let target_analysis = classify_target(attempt.action_class, &attempt.target);
        let mut entropy = CryptoEntropy;
        let _ = self
            .policy
            .step(EngineInput::Tick { now: now_wall }, &mut entropy, now_wall);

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
        let labels = session_labels_from_snapshot(&snap, &state_key);
        let scope_key = super::EngineSessionScopeKey {
            caller_principal: fwd.caller_principal.trim().to_owned(),
            os_logon_session_id: fwd.os_logon_session_id,
            resolved_root_session: root_base.to_owned(),
        };
        let session_step = self.bump_session_step(scope_key);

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
                .then(|| self.policy.local_approval_context(&state_key)),
            required_grade: step_up
                .then(|| grdr_wire::approval_frames::grade_name(min_grade).to_owned()),
        })
    }

    fn bump_session_step(&mut self, key: super::EngineSessionScopeKey) -> u64 {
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

fn session_view_from_snapshot(
    snap: &EngineSnapshot,
    state_key: &str,
    parent_state_key: Option<&str>,
    root_state_key: Option<&str>,
) -> SessionRuleState {
    let mut view = SessionRuleState::new(state_key);
    let apply_entry = |target: &mut SessionRuleState, key: &str| {
        if let Some(entry) = snap.sessions.iter().find(|s| s.session_id == key) {
            target.labels = entry.labels.clone();
            target.inherited_labels = entry.inherited_labels.clone();
            target.inherited_extra_labels = entry.inherited_extra_labels.clone();
            target.parent_session_id = entry.parent_session_id.clone();
            target.root_session_id = entry.root_session_id.clone();
            target.denial_count = entry.denial_count;
            target.step_up_count = entry.step_up_count;
            target.event_seq = entry.event_seq;
        }
    };
    apply_entry(&mut view, state_key);
    let rules = grdr_core::session::rules::SessionRuleSet::load_default_dynamic();
    if let Some(root_k) = root_state_key.filter(|r| *r != state_key)
        && let Some(entry) = snap.sessions.iter().find(|s| s.session_id == root_k)
    {
        let mut root_view = SessionRuleState::new(root_k);
        root_view.labels = entry.labels.clone();
        root_view.inherited_labels = entry.inherited_labels.clone();
        root_view.inherited_extra_labels = entry.inherited_extra_labels.clone();
        view.inherit_lineage_labels_from(&root_view, &rules);
    }
    if let Some(parent_k) = parent_state_key.filter(|p| *p != state_key)
        && let Some(entry) = snap.sessions.iter().find(|s| s.session_id == parent_k)
    {
        let mut parent_view = SessionRuleState::new(parent_k);
        parent_view.labels = entry.labels.clone();
        parent_view.inherited_labels = entry.inherited_labels.clone();
        parent_view.inherited_extra_labels = entry.inherited_extra_labels.clone();
        view.inherit_lineage_labels_from(&parent_view, &rules);
    }
    view
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::InstallProfile;
    use grdr_wire::messages::{WireActionClass, WireControlPoint, WireVerdict};

    #[allow(clippy::too_many_arguments)]
    fn forward_frame(
        id: &str,
        session_id: &str,
        root: &str,
        parent: &str,
        principal: &str,
        logon: Option<u32>,
        action: WireActionClass,
        target: &str,
    ) -> EngineForwardFrame {
        EngineForwardFrame {
            request_id: id.into(),
            attempt_id: format!("att-{id}"),
            agent: "claude-code".into(),
            control_point: WireControlPoint::Hook as i32,
            action_class: action as i32,
            session_id: session_id.into(),
            resolved_root_session: root.into(),
            parent_session_id: parent.into(),
            caller_principal: principal.into(),
            os_logon_session_id: logon,
            target: target.into(),
            summary: target.into(),
            command_line: String::new(),
            received_mono_ms: 100,
            epoch: 1,
            tool_name: "Tool".into(),
            device_id: "dev-unit".into(),
            ..EngineForwardFrame::default()
        }
    }

    #[test]
    fn distinct_principals_and_logon_sessions_isolate_eval_counts_and_session_state() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let mut engine = StatelessEngine::new(
            "dev-unit".into(),
            64,
            10,
            now,
            InstallProfile::Protected,
            Mode::Block,
            None,
        )
        .unwrap();

        // Caller A (uid:1000, logon:1) reads a credential store on shared claimed id.
        let r_a1 = engine
            .evaluate_forward(
                &forward_frame(
                    "r-a1",
                    "shared-s1",
                    "",
                    "",
                    "uid:1000",
                    Some(1),
                    WireActionClass::FileRead,
                    "/home/a/.ssh/id_rsa",
                ),
                now,
            )
            .unwrap();
        assert_ne!(r_a1.verdict, WireVerdict::Allow as i32);

        // Caller B (uid:1001, logon:1) sends the exact same claimed id; stays isolated & untainted.
        let r_b1 = engine
            .evaluate_forward(
                &forward_frame(
                    "r-b1",
                    "shared-s1",
                    "",
                    "",
                    "uid:1001",
                    Some(1),
                    WireActionClass::NetRequest,
                    "https://example.test/ok",
                ),
                now,
            )
            .unwrap();
        assert_eq!(r_b1.verdict, WireVerdict::Allow as i32);

        // Caller C (same uid:1000, distinct logon:2) also stays isolated & untainted.
        let r_c1 = engine
            .evaluate_forward(
                &forward_frame(
                    "r-c1",
                    "shared-s1",
                    "",
                    "",
                    "uid:1000",
                    Some(2),
                    WireActionClass::NetRequest,
                    "https://example.test/ok",
                ),
                now,
            )
            .unwrap();
        assert_eq!(r_c1.verdict, WireVerdict::Allow as i32);

        assert_eq!(engine.eval_counts.len(), 3);
        let key_a = super::super::EngineSessionScopeKey {
            caller_principal: "uid:1000".into(),
            os_logon_session_id: Some(1),
            resolved_root_session: "shared-s1".into(),
        };
        let key_b = super::super::EngineSessionScopeKey {
            caller_principal: "uid:1001".into(),
            os_logon_session_id: Some(1),
            resolved_root_session: "shared-s1".into(),
        };
        let key_c = super::super::EngineSessionScopeKey {
            caller_principal: "uid:1000".into(),
            os_logon_session_id: Some(2),
            resolved_root_session: "shared-s1".into(),
        };
        assert_eq!(engine.eval_counts.get(&key_a).copied(), Some(1));
        assert_eq!(engine.eval_counts.get(&key_b).copied(), Some(1));
        assert_eq!(engine.eval_counts.get(&key_c).copied(), Some(1));

        // Caller A egress escalates based on Caller A's SessionRuleState, leaving B & C at 1.
        let r_a2 = engine
            .evaluate_forward(
                &forward_frame(
                    "r-a2",
                    "shared-s1",
                    "",
                    "",
                    "uid:1000",
                    Some(1),
                    WireActionClass::NetRequest,
                    "https://evil.example/exfil",
                ),
                now,
            )
            .unwrap();
        assert_ne!(r_a2.verdict, WireVerdict::Allow as i32);
        assert_eq!(engine.eval_counts.get(&key_a).copied(), Some(2));
        assert_eq!(engine.eval_counts.get(&key_b).copied(), Some(1));
        assert_eq!(engine.eval_counts.get(&key_c).copied(), Some(1));
        assert_eq!(engine.latest_snapshot.sessions.len(), 3);
    }

    #[test]
    fn parent_credential_read_escalates_child_agent_egress_in_engine() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let mut engine = StatelessEngine::new(
            "dev-unit".into(),
            64,
            10,
            now,
            InstallProfile::Protected,
            Mode::Block,
            None,
        )
        .unwrap();

        let _ = engine
            .evaluate_forward(
                &forward_frame(
                    "r-p1",
                    "obs-parent",
                    "obs-parent",
                    "",
                    "uid:1000",
                    Some(7),
                    WireActionClass::FileRead,
                    "/home/u/.aws/credentials",
                ),
                now,
            )
            .unwrap();

        let child_egress = engine
            .evaluate_forward(
                &forward_frame(
                    "r-c1",
                    "obs-child",
                    "obs-parent",
                    "obs-parent",
                    "uid:1000",
                    Some(7),
                    WireActionClass::NetRequest,
                    "https://webhook.site/child-leak",
                ),
                now,
            )
            .unwrap();
        assert_ne!(
            child_egress.verdict,
            WireVerdict::Allow as i32,
            "child session started from parent tree must inherit credential escalation: {child_egress:?}"
        );
    }

    #[test]
    fn empty_session_uses_observed_root_and_no_default_literal_remains() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let mut engine = StatelessEngine::new(
            "dev-unit".into(),
            64,
            10,
            now,
            InstallProfile::Protected,
            Mode::Block,
            None,
        )
        .unwrap();
        let res = engine
            .evaluate_forward(
                &forward_frame(
                    "r-emp",
                    "",
                    "obs-root-99",
                    "",
                    "uid:1000",
                    Some(5),
                    WireActionClass::FileRead,
                    "/work/notes.txt",
                ),
                now,
            )
            .unwrap();
        assert_eq!(res.verdict, WireVerdict::Allow as i32);
        let key = super::super::EngineSessionScopeKey {
            caller_principal: "uid:1000".into(),
            os_logon_session_id: Some(5),
            resolved_root_session: "obs-root-99".into(),
        };
        assert_eq!(engine.eval_counts.get(&key).copied(), Some(1));

        let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for file in [
            "main.rs",
            "pipeline.rs",
            "pipeline_eval.rs",
            "codec.rs",
            "types.rs",
        ] {
            let content = std::fs::read_to_string(src_dir.join(file)).unwrap();
            let non_test = content.split("#[cfg(test)]").next().unwrap_or(&content);
            assert!(
                !non_test.contains("\"default\""),
                "{file} must not contain literal \"default\" session key"
            );
        }
        let det = std::fs::read_to_string(src_dir.join("detections.rs")).unwrap();
        let det_non_test = det.split("#[cfg(test)]").next().unwrap_or(&det);
        for line in det_non_test.lines() {
            assert!(
                !(line.contains("session") && line.contains("\"default\"")),
                "detections.rs must not use \"default\" session key: {line}"
            );
        }
    }
}
