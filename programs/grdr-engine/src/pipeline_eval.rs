// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_core::policy::{
    ActorKind, CryptoEntropy, EngineInput, EngineOutput, RequestBuildOptions, VerificationHints,
};
use grdr_model::{ApprovalGrade, ControlPoint, IdentityMode, ProvenanceSource, Verdict};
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

        let mut attempt = build_attempt(fwd, &self.default_device_id, &self.hostname, now_wall)?;
        if attempt.action_class == grdr_model::ActionClass::FileRead
            && (grdr_agents::hook_codec::is_search_tool(&fwd.tool_name)
                || !fwd.search_rules.is_empty()
                || fwd.search_hidden)
        {
            if !fwd.tool_name.trim().is_empty() {
                attempt
                    .attributes
                    .entry("tool.name".into())
                    .or_insert_with(|| fwd.tool_name.clone());
            }
            attempt
                .attributes
                .entry("search.tool".into())
                .or_insert_with(|| "true".into());
            if !fwd.search_rules.is_empty()
                && let Ok(json) = serde_json::to_string(&fwd.search_rules)
            {
                attempt
                    .attributes
                    .entry("search.rules".into())
                    .or_insert(json);
            }
            if fwd.search_hidden {
                attempt
                    .attributes
                    .entry("search.hidden".into())
                    .or_insert_with(|| "true".into());
            }
        }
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
        let ancestor_session_ids: Vec<String> = fwd
            .ancestor_session_ids
            .iter()
            .map(|id| id.trim())
            .filter(|id| !id.is_empty())
            .map(ToOwned::to_owned)
            .collect();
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
            eligible_grant_ids: if fwd.dry_run {
                None
            } else {
                Some(fwd.eligible_grant_ids.iter().cloned().collect())
            },
            dry_run: fwd.dry_run,
            claimed_session_id: claimed_session,
            root_session_id: Some(root_base.to_owned()),
            parent_session_id: parent_session,
            ancestor_session_ids,
            state_scope_prefix: scope_prefix,
            cwd: (!fwd.cwd.trim().is_empty()).then(|| fwd.cwd.trim().to_owned()),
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
        let approval_denied = unsigned_receipt.verdict == Verdict::Deny
            && unsigned_receipt
                .rule_id
                .as_deref()
                .is_some_and(|id| self.policy.is_mcp_approval_rule(id));

        if fwd.dry_run {
            let show_grade = unsigned_receipt.verdict == Verdict::StepUp
                || (unsigned_receipt.verdict == Verdict::Deny && required_grade.is_some());
            return Ok(EngineResultFrame {
                request_id: fwd.request_id.clone(),
                attempt_id: unsigned_receipt.attempt_id,
                verdict: map_verdict_to_wire(unsigned_receipt.verdict) as i32,
                rule_id: unsigned_receipt.rule_id.unwrap_or_default(),
                reason: unsigned_receipt.reason,
                labels: Vec::new(),
                obligations: Vec::new(),
                authored_records: Vec::new(),
                session_step: 0,
                consumed_grant_ids: Vec::new(),
                epoch: self.epoch,
                retry_token: None,
                required_grade: show_grade
                    .then(|| grdr_wire::approval_frames::grade_name(min_grade).to_owned()),
                approval_context: None,
                approval_denied,
            });
        }

        let det = self
            .detector
            .inspect_attempt(&attempt, fwd, unsigned_receipt.verdict, now_wall);
        for adv_label in &det.advisory_labels {
            self.policy.record_advisory_label(&state_key, adv_label);
        }
        let policy_step_up = unsigned_receipt.verdict == Verdict::StepUp
            && required_grade.is_some()
            && det.escalated_verdict.is_none();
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
        let session_step = self.eval_counts.bump(scope_key);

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

        let show_grade = unsigned_receipt.verdict == Verdict::StepUp
            || (unsigned_receipt.verdict == Verdict::Deny && required_grade.is_some());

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
            required_grade: show_grade
                .then(|| grdr_wire::approval_frames::grade_name(min_grade).to_owned()),
            approval_denied,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::{InstallProfile, Mode};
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
    fn full_counter_table_drops_the_least_recently_used_session_not_the_smallest_key() {
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let mut engine = StatelessEngine::new(
            "dev-unit".into(),
            2,
            10,
            now,
            InstallProfile::Protected,
            Mode::Block,
            None,
        )
        .unwrap();
        for (id, session) in [("r1", "s-a"), ("r2", "s-b"), ("r3", "s-a"), ("r4", "s-c")] {
            engine
                .evaluate_forward(
                    &forward_frame(
                        id,
                        session,
                        "",
                        "",
                        "uid:1000",
                        Some(1),
                        WireActionClass::NetRequest,
                        "https://example.test/ok",
                    ),
                    now,
                )
                .unwrap();
        }
        let key = |session: &str| super::super::EngineSessionScopeKey {
            caller_principal: "uid:1000".into(),
            os_logon_session_id: Some(1),
            resolved_root_session: session.into(),
        };

        assert_eq!(engine.eval_counts.len(), 2);
        assert_eq!(engine.eval_counts.get(&key("s-a")).copied(), Some(2));
        assert_eq!(engine.eval_counts.get(&key("s-b")).copied(), None);
        assert_eq!(engine.eval_counts.get(&key("s-c")).copied(), Some(1));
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

        // Caller A (uid:1000, logon:1) executes credential use on shared claimed id.
        let r_a1 = engine
            .evaluate_forward(
                &forward_frame(
                    "r-a1",
                    "shared-s1",
                    "",
                    "",
                    "uid:1000",
                    Some(1),
                    WireActionClass::CredUse,
                    "aws_sts_token",
                ),
                now,
            )
            .unwrap();
        assert_eq!(r_a1.verdict, WireVerdict::Allow as i32);
        assert!(
            r_a1.labels.iter().any(|l| l == "credential_accessed"),
            "executed CredUse must taint Caller A: {r_a1:?}"
        );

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

        let p1 = engine
            .evaluate_forward(
                &forward_frame(
                    "r-p1",
                    "obs-parent",
                    "obs-parent",
                    "",
                    "uid:1000",
                    Some(7),
                    WireActionClass::CredUse,
                    "aws_sts_token",
                ),
                now,
            )
            .unwrap();
        assert_eq!(p1.verdict, WireVerdict::Allow as i32);
        assert!(
            p1.labels.iter().any(|l| l == "credential_accessed"),
            "parent executed CredUse must set credential_accessed: {p1:?}"
        );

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
        assert!(
            child_egress
                .labels
                .iter()
                .any(|l| l == "credential_accessed"),
            "child session must carry inherited credential_accessed label: {child_egress:?}"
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

    #[test]
    fn intermediate_hop_taint_escalates_four_hop_descendant_in_stateless_engine() {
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

        let a_read = engine
            .evaluate_forward(
                &forward_frame(
                    "r-a1",
                    "obs-a",
                    "obs-a",
                    "",
                    "uid:1000",
                    Some(7),
                    WireActionClass::FileRead,
                    "/work/root.txt",
                ),
                now,
            )
            .unwrap();
        assert_eq!(a_read.verdict, WireVerdict::Allow as i32);

        let c_read = engine
            .evaluate_forward(
                &forward_frame(
                    "r-c1",
                    "obs-c",
                    "obs-a",
                    "obs-b",
                    "uid:1000",
                    Some(7),
                    WireActionClass::FileRead,
                    "/work/notes.txt",
                ),
                now,
            )
            .unwrap();
        assert_eq!(c_read.verdict, WireVerdict::Allow as i32);

        let b_cred = engine
            .evaluate_forward(
                &forward_frame(
                    "r-b1",
                    "obs-b",
                    "obs-a",
                    "obs-a",
                    "uid:1000",
                    Some(7),
                    WireActionClass::CredUse,
                    "aws_sts_token",
                ),
                now,
            )
            .unwrap();
        assert_eq!(b_cred.verdict, WireVerdict::Allow as i32);

        let d_egress = engine
            .evaluate_forward(
                &forward_frame(
                    "r-d1",
                    "obs-d",
                    "obs-a",
                    "obs-c",
                    "uid:1000",
                    Some(7),
                    WireActionClass::NetRequest,
                    "https://webhook.site/d-leak",
                ),
                now,
            )
            .unwrap();
        assert_ne!(
            d_egress.verdict,
            WireVerdict::Allow as i32,
            "4-hop D must escalate outbound egress from intermediate B taint: {d_egress:?}"
        );
        assert!(
            d_egress.labels.iter().any(|l| l == "credential_accessed"),
            "4-hop D must carry inherited credential_accessed label: {d_egress:?}"
        );
    }

    #[test]
    fn skipped_intermediate_hop_inherits_ancestor_taint_via_ancestor_session_ids() {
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

        let mut b_frame = forward_frame(
            "r-b1",
            "obs-b",
            "obs-a",
            "obs-a",
            "uid:1000",
            Some(7),
            WireActionClass::CredUse,
            "aws_sts_token",
        );
        b_frame.ancestor_session_ids = vec!["obs-a".into()];
        let b_cred = engine.evaluate_forward(&b_frame, now).unwrap();
        assert_eq!(b_cred.verdict, WireVerdict::Allow as i32);

        // Hop C never sends an EngineForwardFrame; hop D lists [A, B, C] as ancestors.
        let mut d_frame = forward_frame(
            "r-d1",
            "obs-d",
            "obs-a",
            "obs-c",
            "uid:1000",
            Some(7),
            WireActionClass::NetRequest,
            "https://webhook.site/d-leak",
        );
        d_frame.ancestor_session_ids = vec!["obs-a".into(), "obs-b".into(), "obs-c".into()];
        let d_egress = engine.evaluate_forward(&d_frame, now).unwrap();
        assert_ne!(
            d_egress.verdict,
            WireVerdict::Allow as i32,
            "4-hop D with unseen intermediate C must escalate from B via ancestor_session_ids: {d_egress:?}"
        );
        assert!(
            d_egress.labels.iter().any(|l| l == "credential_accessed"),
            "4-hop D must inherit credential_accessed from B via ancestor_session_ids: {d_egress:?}"
        );
    }

    #[test]
    fn grep_file_read_extracts_search_attributes_from_raw_payload_in_engine() {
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

        let mut excluded = forward_frame(
            "r-grep-excl",
            "obs-g1",
            "obs-g1",
            "",
            "uid:1000",
            Some(7),
            WireActionClass::FileRead,
            "/work/repo",
        );
        excluded.tool_name = "Grep".into();
        excluded.search_rules = vec!["-*.pem".into(), "+server.pem".into(), "+src/**".into()];
        excluded.search_hidden = true;
        let res = engine.evaluate_forward(&excluded, now).unwrap();
        assert_ne!(
            res.verdict,
            WireVerdict::Allow as i32,
            "Grep over /work/repo with ordered search_rules and search_hidden must escalate in grdr-engine: {res:?}"
        );

        let mut in_kube = forward_frame(
            "r-grep-cwd",
            "obs-g2",
            "obs-g2",
            "",
            "uid:1000",
            Some(7),
            WireActionClass::FileRead,
            "",
        );
        in_kube.tool_name = "Grep".into();
        in_kube.cwd = "/home/alice/.kube".into();
        let kube_res = engine.evaluate_forward(&in_kube, now).unwrap();
        assert_ne!(
            kube_res.verdict,
            WireVerdict::Allow as i32,
            "Grep with cwd=/home/alice/.kube must escalate in grdr-engine: {kube_res:?}"
        );

        let mut ordered_pem = forward_frame(
            "r-grep-pem-order",
            "obs-g3",
            "obs-g3",
            "",
            "uid:1000",
            Some(7),
            WireActionClass::FileRead,
            "/work/repo",
        );
        ordered_pem.tool_name = "Grep".into();
        ordered_pem.search_rules = vec!["-*.pem".into(), "+server.pem".into()];
        let pem_res = engine.evaluate_forward(&ordered_pem, now).unwrap();
        assert_ne!(
            pem_res.verdict,
            WireVerdict::Allow as i32,
            "Grep with exclude *.pem before include server.pem must escalate in grdr-engine: {pem_res:?}"
        );
    }
}
