// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Mutex;

use grdr_model::{ApprovalGrade, ControlPoint, ProvenanceSource};
use grdr_wire::messages::{
    DecideRequestFrame, DecideVerdictFrame, EngineForwardFrame, EngineResultFrame,
    WireControlPoint, WireVerdict,
};

use crate::decision_outcome::EngineMiss;
use crate::dir_guard::default_principal;
use crate::grant_ops::{consume_grant, eligible_grant_ids};
use crate::receipt_audit::{now_wall_checked, persist_snapshot};
use crate::state::{CallerPrincipal, ChildSlot, DaemonData, DaemonState, DecisionOrigin};
use crate::supervisor::{ChildRole, SupervisorError};

pub(crate) enum DecisionFreeze {
    KillSwitch(String),
    ApprovalStreak,
}

#[derive(Default)]
pub(crate) struct ApprovalRequirement {
    pub(crate) min_grade: Option<ApprovalGrade>,
    pub(crate) retry_token: Option<String>,
    pub(crate) policy_context: Option<String>,
}

impl ApprovalRequirement {
    pub(crate) fn from_engine(result: &mut EngineResultFrame) -> Option<Self> {
        if result.verdict != WireVerdict::Ask as i32 {
            return None;
        }
        let grade = grdr_wire::approval_frames::parse_grade(result.required_grade.as_deref()?)?;
        Some(Self {
            min_grade: Some(grade),
            retry_token: result.retry_token.take(),
            policy_context: result.approval_context.take().filter(|context| {
                context.len() == 64 && context.bytes().all(|byte| byte.is_ascii_hexdigit())
            }),
        })
    }

    pub(crate) fn for_floor(
        previous: Option<Self>,
        verdict: WireVerdict,
        same_rule: bool,
    ) -> Option<Self> {
        let mut requirement = if verdict == WireVerdict::Allow {
            Self::default()
        } else {
            previous?
        };
        if !same_rule {
            requirement.retry_token = None;
            requirement.policy_context = None;
        }
        Some(requirement)
    }
}

impl DaemonState {
    pub fn decide_request(
        &self,
        req: &DecideRequestFrame,
        caller: Option<&CallerPrincipal>,
    ) -> Result<DecideVerdictFrame, String> {
        self.decide_request_with_origin(req, caller, DecisionOrigin::Interactive, None)
    }

    pub(crate) fn decide_sensor_request(
        &self,
        req: &DecideRequestFrame,
        workload: Option<&grdr_model::Workload>,
    ) -> Result<DecideVerdictFrame, String> {
        self.decide_request_with_origin(req, None, DecisionOrigin::BuiltInSensor, workload)
    }

    pub(crate) fn decide_request_with_origin(
        &self,
        req: &DecideRequestFrame,
        caller: Option<&CallerPrincipal>,
        origin: DecisionOrigin,
        workload: Option<&grdr_model::Workload>,
    ) -> Result<DecideVerdictFrame, String> {
        // Every step below (engine, Grants, approvals, floor, Receipt) judges this one target.
        let resolved_target = req.with_resolved_target();
        let req: &DecideRequestFrame = &resolved_target;
        if origin == DecisionOrigin::Interactive
            && req.control_point == WireControlPoint::Sensor as i32
        {
            return Err(
                "GRDR-DAEM-0004: sensor decisions require the dedicated sensor path".into(),
            );
        }
        let now = now_wall_checked()?;
        let attempt_id = if req.request_id.is_empty() {
            uuid::Uuid::now_v7().to_string()
        } else {
            req.request_id.clone()
        };
        let principal = caller.cloned().unwrap_or_else(default_principal);
        let (
            epoch,
            device_id,
            resolved,
            effective_req,
            pre_kill_reason,
            pre_frozen,
            eligible_grant_ids,
        ) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            if origin == DecisionOrigin::Interactive {
                crate::session_lineage::validate_decide_control_point(&guard, req, &principal)?;
            }
            let resolved = crate::session_lineage::resolve_caller_session(
                &mut guard, req, &principal, origin, now,
            );
            let mut effective_req = req.clone();
            effective_req.session_id = resolved.session_id.clone();
            if origin == DecisionOrigin::Interactive {
                crate::approval_streaks::refresh_expired(&mut guard, now)?;
                if let Some(caller) = caller {
                    crate::session_owners::claim_session(
                        &mut guard,
                        &resolved.session_id,
                        caller,
                        now,
                    );
                    if resolved.root_session_id != resolved.session_id {
                        crate::session_owners::claim_session(
                            &mut guard,
                            &resolved.root_session_id,
                            caller,
                            now,
                        );
                    }
                }
            }
            let ks = crate::session_claims::kill_switch_block_reason(
                &guard.kill_switch,
                &resolved.session_id,
                Some(&resolved.root_session_id),
                resolved.parent_session_id.as_deref(),
                &guard.device_id,
                now,
            );
            let frozen = origin == DecisionOrigin::Interactive
                && (crate::approval_streaks::frozen(&guard, &principal, &resolved.session_id, now)
                    || (resolved.root_session_id != resolved.session_id
                        && crate::approval_streaks::frozen(
                            &guard,
                            &principal,
                            &resolved.root_session_id,
                            now,
                        )));
            let grants =
                eligible_grant_ids(&guard, &effective_req, Some(&resolved), origin, caller, now);
            (
                guard.epoch,
                guard.device_id.clone(),
                resolved,
                effective_req,
                ks,
                frozen,
                grants,
            )
        };

        let approval_retry = eligible_grant_ids
            .iter()
            .any(|id| id.starts_with(grdr_model::Grant::LOCAL_APPROVAL_PREFIX));
        let engine_outcome = if pre_kill_reason.is_some() || pre_frozen {
            Err(EngineMiss::Unavailable("kill-switch".to_string()))
        } else if let Some(reason) = oversized_field(req) {
            Err(EngineMiss::TooLarge(reason))
        } else {
            let internal_req_id = format!("fwd-{}", uuid::Uuid::now_v7().simple());
            let attributes = extract_trusted_proxy_attributes(req);
            let fwd = EngineForwardFrame {
                request_id: internal_req_id.clone(),
                attempt_id: attempt_id.clone(),
                agent: effective_req.agent.clone(),
                control_point: effective_req.control_point,
                action_class: effective_req.action_class,
                session_id: effective_req.session_id.clone(),
                target: effective_req.target.clone(),
                summary: effective_req.summary.clone(),
                command_line: effective_req.command_line.clone(),
                received_mono_ms: effective_req.emitted_mono_ms,
                epoch,
                tool_name: effective_req.tool_name.clone(),
                device_id,
                eligible_grant_ids,
                attributes,
                cwd: effective_req.cwd.clone(),
                resolved_root_session: resolved.root_session_id.clone(),
                claimed_session_id: resolved.claimed_session_id.clone().unwrap_or_default(),
                parent_session_id: resolved.parent_session_id.clone().unwrap_or_default(),
                caller_principal: resolved.caller_principal.clone(),
                os_logon_session_id: principal.logon_session,
                peer_pid: principal.process_key.map(|k| k.pid),
                peer_started_at_ticks: principal.process_key.map(|k| k.started_at_ticks),
                peer_boot_id: resolved.peer_boot_id.clone(),
                session_claim_mismatch: resolved.claim_mismatch,
            };
            forward_to_engine_slot(&self.engine, fwd)
        };

        let (frame, spent_grants) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let now = now_wall_checked()?;
            let live_ks = crate::session_claims::kill_switch_block_reason(
                &guard.kill_switch,
                &resolved.session_id,
                Some(&resolved.root_session_id),
                resolved.parent_session_id.as_deref(),
                &guard.device_id,
                now,
            )
            .or(pre_kill_reason);
            let engine_epoch = engine_outcome
                .as_ref()
                .ok()
                .map(|result| result.epoch)
                .filter(|engine_epoch| *engine_epoch != epoch);
            if let Some(engine_epoch) = engine_epoch {
                tracing::warn!(
                    engine_epoch,
                    decision_epoch = epoch,
                    daemon_epoch = guard.epoch,
                    "engine answered a decision at another policy epoch; refusing it"
                );
            }
            if guard.epoch != epoch
                || engine_epoch.is_some()
                || (approval_retry
                    && matches!(engine_outcome, Err(EngineMiss::Unavailable(_)))
                    && live_ks.is_none()
                    && !pre_frozen)
            {
                return Err("GRDR-DAEM-0004: current policy unavailable for the action".into());
            }
            if origin == DecisionOrigin::Interactive {
                crate::approval_streaks::refresh_expired(&mut guard, now)?;
            }
            let frozen = pre_frozen
                || (origin == DecisionOrigin::Interactive
                    && (crate::approval_streaks::frozen(
                        &guard,
                        &principal,
                        &resolved.session_id,
                        now,
                    ) || (resolved.root_session_id != resolved.session_id
                        && crate::approval_streaks::frozen(
                            &guard,
                            &principal,
                            &resolved.root_session_id,
                            now,
                        ))));
            let out = crate::decision_outcome::resolve_outcome_with_lineage(
                &mut guard,
                &effective_req,
                Some(&resolved),
                live_ks
                    .map(DecisionFreeze::KillSwitch)
                    .or_else(|| frozen.then_some(DecisionFreeze::ApprovalStreak)),
                engine_outcome,
                now,
                origin,
                caller,
            );
            commit_outcome_and_queue_with_lineage(
                &mut guard,
                &attempt_id,
                &effective_req,
                Some(&resolved),
                out,
                now,
                principal,
                origin,
                workload,
            )?
        };
        // The verdict, receipt and spend are committed; the engine is only offered spent grants
        // the daemon still holds, and supervision sends a missed bundle again.
        if spent_grants && let Err(err) = self.push_bundle_to_engine_slot() {
            tracing::warn!(error = %err, "grant spend saved; engine update pending");
        }
        Ok(frame)
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_outcome_and_queue(
    guard: &mut DaemonData,
    attempt_id: &str,
    req: &DecideRequestFrame,
    out: crate::decision_outcome::EngineOutcome,
    now: jiff::Timestamp,
    principal: CallerPrincipal,
    origin: DecisionOrigin,
    workload: Option<&grdr_model::Workload>,
) -> Result<(DecideVerdictFrame, bool), String> {
    commit_outcome_and_queue_with_lineage(
        guard, attempt_id, req, None, out, now, principal, origin, workload,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_outcome_and_queue_with_lineage(
    guard: &mut DaemonData,
    attempt_id: &str,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    mut out: crate::decision_outcome::EngineOutcome,
    now: jiff::Timestamp,
    principal: CallerPrincipal,
    origin: DecisionOrigin,
    workload: Option<&grdr_model::Workload>,
) -> Result<(DecideVerdictFrame, bool), String> {
    let before_grants = (
        guard.grants.clone(),
        guard.revoked_grant_ids.clone(),
        guard.local_grant_owners.clone(),
    );
    let before_queue = (
        guard.approvals.clone(),
        guard.approval_streaks.clone(),
        guard.approval_targets.clone(),
    );
    let approval_requirement = out.approval.take();
    if origin == DecisionOrigin::Interactive
        && (out.verdict == WireVerdict::Ask || approval_requirement.is_some())
        && let Some(reason) = guard.lifecycle.recovery_reason_string()
    {
        return Err(reason);
    }
    let spent_grants = origin != DecisionOrigin::ExternalSensor
        && stage_grant_spends(guard, &out.consumed_grant_ids);
    let receipt_id = format!("rcp-{}", uuid::Uuid::now_v7().simple());
    let mut queued_approval = None;
    if origin == DecisionOrigin::Interactive
        && let Some(requirement) = approval_requirement
    {
        let scrubbed_reason = crate::p8_scrub::scrub_p8_text(&out.reason);
        match crate::approvals::queue(
            guard,
            req,
            &receipt_id,
            &out.rule_id,
            &scrubbed_reason,
            &principal,
            requirement,
            now,
            false,
        ) {
            Ok(approval) => queued_approval = Some(approval),
            Err(err) => {
                (
                    guard.grants,
                    guard.revoked_grant_ids,
                    guard.local_grant_owners,
                ) = before_grants;
                (
                    guard.approvals,
                    guard.approval_streaks,
                    guard.approval_targets,
                ) = before_queue;
                return Err(err);
            }
        }
    }
    let mut frame = match crate::receipt_audit::record_decision_audit_with_lineage(
        guard, attempt_id, receipt_id, req, resolved, out, now, principal, workload,
    ) {
        Ok(frame) => frame,
        Err(err) => {
            (
                guard.grants,
                guard.revoked_grant_ids,
                guard.local_grant_owners,
            ) = before_grants;
            (
                guard.approvals,
                guard.approval_streaks,
                guard.approval_targets,
            ) = before_queue;
            return Err(err);
        }
    };
    if (spent_grants || queued_approval.is_some())
        && let Err(err) = persist_snapshot(guard)
    {
        (
            guard.grants,
            guard.revoked_grant_ids,
            guard.local_grant_owners,
        ) = before_grants;
        (
            guard.approvals,
            guard.approval_streaks,
            guard.approval_targets,
        ) = before_queue;
        return Err(err);
    }
    if let Some(approval) = queued_approval {
        frame.approval_request_id = Some(approval.request.id);
        frame.required_grade = Some(
            grdr_wire::approval_frames::grade_name(approval.request.required_grade).to_owned(),
        );
        frame.retry_token = Some(approval.retry_token);
        frame.binding_code = Some(approval.binding_code);
    }
    Ok((frame, spent_grants))
}

fn stage_grant_spends(data: &mut DaemonData, used_ids: &[String]) -> bool {
    let mut spent = false;
    for id in used_ids {
        if consume_grant(&mut data.grants, &mut data.revoked_grant_ids, id) {
            spent = true;
            if data.revoked_grant_ids.contains(id) {
                data.local_grant_owners.remove(id);
            }
        }
    }
    spent
}

fn forward_to_engine_slot(
    slot_mutex: &Mutex<ChildSlot>,
    fwd: EngineForwardFrame,
) -> Result<EngineResultFrame, EngineMiss> {
    crate::child_loop::live_link(slot_mutex)
        .ok_or_else(|| EngineMiss::Unavailable("overload".to_string()))?
        .forward_to_engine(fwd)
        .map_err(|err| match err {
            SupervisorError::TooLarge { .. } => EngineMiss::TooLarge(err.to_string()),
            other => EngineMiss::Unavailable(other.to_string()),
        })
}

/// The first decision field over `decide_field_max_bytes`, named with its size only. Checked
/// for every caller, not only the hook, so no request reaches the engine larger than the
/// budget the engine is sized for (`contracts/limits.toml`).
fn oversized_field(req: &DecideRequestFrame) -> Option<String> {
    let field_max = match grdr_wire::limits::embedded_limits() {
        Ok(limits) => limits.decide_field_max_bytes,
        Err(err) => return Some(format!("decision limits unavailable: {err}")),
    };
    [
        ("target", &req.target),
        ("command line", &req.command_line),
        ("working directory", &req.cwd),
        ("summary", &req.summary),
        ("tool name", &req.tool_name),
    ]
    .into_iter()
    .find(|(_, value)| value.len() > field_max)
    .map(|(field, value)| {
        SupervisorError::TooLarge {
            role: ChildRole::Engine.name(),
            detail: format!(
                "the {field} is {} bytes, over the {field_max}-byte field limit",
                value.len()
            ),
        }
        .to_string()
    })
}

#[cfg(test)]
pub(crate) fn persist_grant_spends(
    data: &mut DaemonData,
    used_ids: &[String],
) -> Result<bool, String> {
    if used_ids.is_empty() {
        return Ok(false);
    }
    let previous_grants = data.grants.clone();
    let previous_revoked = data.revoked_grant_ids.clone();
    let previous_owners = data.local_grant_owners.clone();
    let spent = stage_grant_spends(data, used_ids);
    if spent && let Err(error) = persist_snapshot(data) {
        data.grants = previous_grants;
        data.revoked_grant_ids = previous_revoked;
        data.local_grant_owners = previous_owners;
        return Err(error);
    }
    Ok(spent)
}

fn extract_trusted_proxy_attributes(req: &DecideRequestFrame) -> BTreeMap<String, String> {
    const ALLOWED_KEYS: &[&str] = &[
        "content.secret",
        "content.secret.rule",
        "cloud.verified",
        "cloud.provider",
        "cloud.account",
        "cloud.project",
        "tenant.verified",
        "tenant.provider",
        "tenant.id",
        "github.owner",
    ];
    let mut out = BTreeMap::new();
    if req.control_point != WireControlPoint::Proxy as i32 || req.raw_payload.is_empty() {
        return out;
    }
    let Ok(attempt) = serde_json::from_slice::<grdr_model::ActionAttempt>(&req.raw_payload) else {
        return out;
    };
    if attempt.control_point != ControlPoint::Proxy
        || attempt.provenance != ProvenanceSource::Mediated
    {
        return out;
    }
    for (k, v) in attempt.attributes {
        if ALLOWED_KEYS.contains(&k.as_str()) && v.len() <= 256 {
            out.insert(k, v);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision_outcome::EngineOutcome;
    use grdr_model::InstallProfile;
    use grdr_wire::messages::WireActionClass;

    fn engine_loss_state(
        tag: &str,
        engine_required: bool,
        packs: Vec<grdr_model::PolicyPack>,
    ) -> DaemonState {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-decision-{tag}-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .unwrap();
        {
            let mut guard = state.inner.lock().unwrap();
            guard.packs.extend(packs);
            let floor = crate::floor_compiler::CompiledFloorCache::compile_and_write(
                &guard.packs,
                &[],
                &guard.forced_deny_rule_ids,
                engine_required,
                guard.epoch,
                1_900_000_000,
                &guard.state_dir,
                &guard.signing_key,
            )
            .unwrap();
            guard.floor = floor;
        }
        state
    }

    fn request(id: &str, class: WireActionClass, target: &str) -> DecideRequestFrame {
        DecideRequestFrame {
            request_id: id.to_owned(),
            agent: "claude-code".to_owned(),
            session_id: "sess-engine-loss".to_owned(),
            control_point: WireControlPoint::Hook as i32,
            action_class: class as i32,
            target: target.to_owned(),
            command_line: if class == WireActionClass::Exec {
                target.to_owned()
            } else {
                String::new()
            },
            ..Default::default()
        }
    }

    #[test]
    fn without_an_engine_verdict_block_enforced_classes_are_denied_at_agent_control_points() {
        let state = engine_loss_state("engine-loss", true, Vec::new());
        let lost = state
            .decide_request(&request("loss-1", WireActionClass::Exec, "ls -la"), None)
            .unwrap();
        assert_eq!(lost.verdict, WireVerdict::Block as i32);
        assert_eq!(lost.rule_id, "system.engine-unavailable.exec");
        assert!(lost.reason.starts_with("GRDR-DAEM-0019"), "{}", lost.reason);
        assert!(lost.floor_fallback);

        let ask_only = state
            .decide_request(
                &request("loss-2", WireActionClass::FileRead, "/work/README.md"),
                None,
            )
            .unwrap();
        assert_eq!(
            (ask_only.verdict, ask_only.rule_id.as_str()),
            (WireVerdict::Allow as i32, "FLOOR-OVERLOAD-ALLOW"),
            "an Ask-only class has no approver without the engine and stays allowed"
        );

        let sensor = DecideRequestFrame {
            control_point: WireControlPoint::Sensor as i32,
            ..request("loss-3", WireActionClass::Exec, "ls -la")
        };
        let person = state.decide_sensor_request(&sensor, None).unwrap();
        assert_eq!(
            (person.verdict, person.rule_id.as_str()),
            (WireVerdict::Allow as i32, "FLOOR-OVERLOAD-ALLOW"),
            "the OS sensor also sees a person's own shell"
        );
    }

    #[test]
    fn an_install_without_a_required_engine_has_no_engine_unavailable_rows() {
        let state = engine_loss_state("no-engine", false, Vec::new());
        let verdict = state
            .decide_request(&request("none-1", WireActionClass::Exec, "ls -la"), None)
            .unwrap();
        assert_eq!(
            (verdict.verdict, verdict.rule_id.as_str()),
            (WireVerdict::Allow as i32, "FLOOR-OVERLOAD-ALLOW")
        );
    }

    #[test]
    fn a_field_over_the_decision_budget_is_blocked_whole_without_degrading() {
        let state = engine_loss_state("too-large", true, Vec::new());
        let field_max = grdr_wire::limits::embedded_limits()
            .unwrap()
            .decide_field_max_bytes;
        let huge = format!("echo {}", "a".repeat(field_max));
        let verdict = state
            .decide_request(&request("big-1", WireActionClass::Exec, &huge), None)
            .unwrap();
        assert_eq!(verdict.verdict, WireVerdict::Block as i32);
        assert_eq!(
            verdict.rule_id,
            crate::decision_outcome::RULE_REQUEST_TOO_LARGE
        );
        assert!(
            verdict.reason.contains("GRDR-DAEM-0018"),
            "{}",
            verdict.reason
        );
        assert!(!verdict.reason.contains("aaaa"));
        assert!(!verdict.floor_fallback);
        assert!(verdict.degraded_reason.is_empty());
    }

    #[test]
    fn a_relative_file_target_is_judged_and_recorded_as_the_resolved_path() {
        let mut vault = grdr_model::eval::essentials_pack();
        vault.id = "pack.vault".to_owned();
        vault.rules.truncate(1);
        if let Some(rule) = vault.rules.first_mut() {
            rule.id = "vault.read".to_owned();
            rule.mode = grdr_model::Mode::Block;
            rule.matcher.action_classes = vec![grdr_model::ActionClass::FileRead];
            rule.matcher.target_prefixes = vec!["/srv/vault/".to_owned()];
            rule.matcher.target_contains = Vec::new();
            rule.matcher.agents = Vec::new();
        }
        let state = engine_loss_state("resolve", false, vec![vault]);
        let req = DecideRequestFrame {
            cwd: "/srv/app".to_owned(),
            ..request("rel-1", WireActionClass::FileRead, "../vault/key.pem")
        };
        let verdict = state.decide_request(&req, None).unwrap();
        assert_eq!(
            (verdict.verdict, verdict.rule_id.as_str()),
            (WireVerdict::Block as i32, "vault.read"),
            "the floor must judge /srv/vault/key.pem, not the relative text"
        );
        let unresolved = state
            .decide_request(
                &request("rel-2", WireActionClass::FileRead, "../vault/key.pem"),
                None,
            )
            .unwrap();
        assert_eq!(unresolved.verdict, WireVerdict::Allow as i32);
    }

    #[test]
    fn commit_outcome_and_queue_writes_no_ask_receipt_when_queueing_fails() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-decision-b2-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        let state =
            DaemonState::initialize(data_dir.clone(), state_dir, InstallProfile::User).unwrap();
        let caller = CallerPrincipal {
            uid: Some(501),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let now = now_wall_checked().unwrap();
        let req = DecideRequestFrame {
            request_id: "b2-bad-session".to_owned(),
            session_id: String::new(),
            action_class: WireActionClass::FileRead as i32,
            target: "/work/secret.txt".to_owned(),
            ..Default::default()
        };
        let out = EngineOutcome {
            verdict: WireVerdict::Ask,
            rule_id: "local.review".to_owned(),
            reason: "Review required.".to_owned(),
            labels: Vec::new(),
            floor_fallback: false,
            degraded_reason: String::new(),
            consumed_grant_ids: Vec::new(),
            authored_records: Vec::new(),
            approval: Some(ApprovalRequirement {
                min_grade: Some(ApprovalGrade::G0),
                retry_token: None,
                policy_context: Some("a".repeat(64)),
            }),
        };
        {
            let mut guard = state.inner.lock().unwrap();
            let err = commit_outcome_and_queue(
                &mut guard,
                "att-b2",
                &req,
                out,
                now,
                caller.clone(),
                DecisionOrigin::Interactive,
                None,
            )
            .unwrap_err();
            assert!(err.contains("GRDR-DAEM-0004"));
            assert_eq!(guard.receipts_total, 0);
            assert!(guard.recent_receipts.is_empty());
            assert!(guard.approvals.is_empty());
        }
        assert!(!data_dir.join("receipts.wal.jsonl").exists());

        // H5: Receipt signing scrubs P8 paths/secrets in session_id and agent_name.
        {
            let mut guard = state.inner.lock().unwrap();
            let p8_req = DecideRequestFrame {
                request_id: "h5-scrub".to_owned(),
                session_id: "/Users/alice/secret".to_owned(),
                agent: format!("agent-{}{}", "ghp_", "SecretToken99999"),
                action_class: WireActionClass::FileRead as i32,
                target: "/work/h5.txt".to_owned(),
                ..Default::default()
            };
            let p8_out = EngineOutcome {
                verdict: WireVerdict::Block,
                rule_id: "local.block".to_owned(),
                reason: "Blocked.".to_owned(),
                labels: Vec::new(),
                floor_fallback: false,
                degraded_reason: String::new(),
                consumed_grant_ids: Vec::new(),
                authored_records: Vec::new(),
                approval: None,
            };
            commit_outcome_and_queue(
                &mut guard,
                "att-h5",
                &p8_req,
                p8_out,
                now,
                caller.clone(),
                DecisionOrigin::Interactive,
                None,
            )
            .unwrap();
            let last_rcp = guard.recent_receipts.last().unwrap();
            assert!(!last_rcp.session_id.contains("alice"));
            assert!(!last_rcp.agent_name.contains("ghp_"));
        }

        // H3: Obstructed/failing receipt WAL rolls back both consumed grants and queued approvals.
        drop(state);
        let wal_base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-decision-h3-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let wal_data = wal_base.join("data");
        let wal_state = DaemonState::initialize(
            wal_data.clone(),
            wal_base.join("state"),
            InstallProfile::User,
        )
        .unwrap();
        let grant_id = "grant-h3-once".to_owned();
        {
            let mut guard = wal_state.inner.lock().unwrap();
            let first_generation = guard.local_store.snapshot_generation();
            let device_id = guard.device_id.clone();
            guard.grants.push(grdr_model::Grant {
                grant_id: grant_id.clone(),
                rule_id: "local.review".to_owned(),
                session_id: "sess-h3".to_owned(),
                device_id,
                action_class: grdr_model::ActionClass::FileRead,
                target_pattern: "/work/*".to_owned(),
                scope: grdr_model::GrantScope::Once,
                grade: ApprovalGrade::G0,
                granted_at: now,
                expires_at: Some(
                    now.checked_add(jiff::SignedDuration::from_secs(60))
                        .unwrap(),
                ),
                remaining_uses: Some(1),
                note: String::new(),
                key_id: None,
                signature: None,
            });
            std::fs::create_dir_all(wal_data.join("snapshot-store/receipts.wal.jsonl")).unwrap();
            let prior_head = guard
                .spool
                .head_state(grdr_store_local::spool_io::SpoolLane::Decision);
            let req_h3 = DecideRequestFrame {
                request_id: "h3-wal-fail".to_owned(),
                session_id: "sess-h3".to_owned(),
                action_class: WireActionClass::FileRead as i32,
                target: "/work/h3.txt".to_owned(),
                ..Default::default()
            };
            let out_h3 = EngineOutcome {
                verdict: WireVerdict::Ask,
                rule_id: "local.review".to_owned(),
                reason: "Review required.".to_owned(),
                labels: Vec::new(),
                floor_fallback: false,
                degraded_reason: String::new(),
                consumed_grant_ids: vec![grant_id.clone()],
                authored_records: Vec::new(),
                approval: Some(ApprovalRequirement {
                    min_grade: Some(ApprovalGrade::G0),
                    retry_token: None,
                    policy_context: Some("d".repeat(64)),
                }),
            };
            let err = commit_outcome_and_queue(
                &mut guard,
                "att-h3",
                &req_h3,
                out_h3,
                now,
                caller.clone(),
                DecisionOrigin::Interactive,
                None,
            )
            .unwrap_err();
            assert!(err.contains("append receipt WAL"));
            assert_eq!(guard.grants.len(), 1);
            assert_eq!(guard.grants[0].grant_id, grant_id);
            assert!(guard.approvals.is_empty());
            assert!(guard.approval_streaks.is_empty());
            assert!(guard.approval_targets.is_empty());
            assert_eq!(guard.receipts_total, 0);
            assert!(guard.recent_receipts.is_empty());
            assert_eq!(
                guard
                    .spool
                    .head_state(grdr_store_local::spool_io::SpoolLane::Decision),
                prior_head
            );
            assert_eq!(guard.local_store.snapshot_generation(), first_generation);
            assert!(
                guard
                    .local_store
                    .load_snapshot()
                    .unwrap()
                    .unwrap()
                    .grants
                    .is_empty()
            );

            // H1 (dedup changed == true path): staged grade escalation never persists state.json when WAL fails.
            let _ = std::fs::remove_dir_all(wal_data.join("snapshot-store/receipts.wal.jsonl"));
            guard.grants.clear();
            let dedup_req = DecideRequestFrame {
                request_id: "h1-dedup-1".to_owned(),
                session_id: "sess-h1-dedup".to_owned(),
                action_class: WireActionClass::FileRead as i32,
                target: "/work/dedup.txt".to_owned(),
                ..Default::default()
            };
            let initial_out = EngineOutcome {
                verdict: WireVerdict::Ask,
                rule_id: "local.review".to_owned(),
                reason: "Review required.".to_owned(),
                labels: Vec::new(),
                floor_fallback: false,
                degraded_reason: String::new(),
                consumed_grant_ids: Vec::new(),
                authored_records: Vec::new(),
                approval: Some(ApprovalRequirement {
                    min_grade: Some(ApprovalGrade::G0),
                    retry_token: None,
                    policy_context: None,
                }),
            };
            commit_outcome_and_queue(
                &mut guard,
                "att-dedup-1",
                &dedup_req,
                initial_out,
                now,
                caller.clone(),
                DecisionOrigin::Interactive,
                None,
            )
            .unwrap();
            assert_eq!(
                guard.approvals[0].approval.request.required_grade,
                ApprovalGrade::G0
            );
            std::fs::remove_file(wal_data.join("snapshot-store/receipts.wal.jsonl")).unwrap();
            std::fs::create_dir_all(wal_data.join("snapshot-store/receipts.wal.jsonl")).unwrap();
            let escalated_out = EngineOutcome {
                verdict: WireVerdict::Ask,
                rule_id: "local.review".to_owned(),
                reason: "Review required.".to_owned(),
                labels: Vec::new(),
                floor_fallback: false,
                degraded_reason: String::new(),
                consumed_grant_ids: Vec::new(),
                authored_records: Vec::new(),
                approval: Some(ApprovalRequirement {
                    min_grade: Some(ApprovalGrade::G1),
                    retry_token: None,
                    policy_context: None,
                }),
            };
            assert!(
                commit_outcome_and_queue(
                    &mut guard,
                    "att-dedup-2",
                    &dedup_req,
                    escalated_out,
                    now,
                    caller,
                    DecisionOrigin::Interactive,
                    None,
                )
                .is_err()
            );
            assert_eq!(
                guard.approvals[0].approval.request.required_grade,
                ApprovalGrade::G0
            );
            let persisted = guard.local_store.load_snapshot().unwrap().unwrap();
            assert_eq!(
                persisted.approvals[0].approval.request.required_grade,
                ApprovalGrade::G0
            );
        }
        drop(wal_state);
        std::fs::remove_dir_all(wal_base).unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn commit_outcome_and_queue_attaches_workload_to_spine_action_attempt() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-decision-wl-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        let state = DaemonState::initialize(data_dir, state_dir, InstallProfile::User).unwrap();
        let now = now_wall_checked().unwrap();
        let workload = grdr_model::Workload {
            cluster: "prod-us-east".to_owned(),
            cluster_uid: "cls-uid-9".to_owned(),
            node: "node-7".to_owned(),
            namespace: "payments".to_owned(),
            pod: "worker-abc".to_owned(),
            pod_uid: "pod-uid-7".to_owned(),
            container_name: "agent".to_owned(),
            container_id: "containerd://cid-123".to_owned(),
            image_digest: "sha256:deadbeef".to_owned(),
            runtime_class: "gvisor".to_owned(),
            spiffe_id: Some("spiffe://cluster.local/ns/payments/sa/worker".to_owned()),
            exec_id: Some("exec-42".to_owned()),
        };
        let req = DecideRequestFrame {
            request_id: "wl-sensor-1".to_owned(),
            session_id: "sess-node-wl".to_owned(),
            control_point: WireControlPoint::Sensor as i32,
            action_class: WireActionClass::FileRead as i32,
            target: "/usr/bin/curl".to_owned(),
            ..Default::default()
        };
        let raw_attempt = grdr_model::ActionAttempt {
            id: "att-wl-1".to_owned(),
            session_id: "sess-node-wl".to_owned(),
            device_id: "dev-node-7".to_owned(),
            device_name: "node-7".to_owned(),
            agent_name: "sensor".to_owned(),
            action_class: grdr_model::ActionClass::Exec,
            control_point: grdr_model::ControlPoint::Sensor,
            target: "/usr/bin/curl".to_owned(),
            summary: "exec".to_owned(),
            timestamp: now,
            span_kind: grdr_model::SpanKind::OsEffect,
            provenance: grdr_model::ProvenanceSource::Observed,
            ..grdr_model::ActionAttempt::default()
        };
        let attempt_payload = serde_json::to_vec(&raw_attempt).unwrap();
        let make_outcome = |payload: Vec<u8>| EngineOutcome {
            verdict: WireVerdict::Allow,
            rule_id: "local.allow".to_owned(),
            reason: "allowed".to_owned(),
            labels: Vec::new(),
            floor_fallback: false,
            degraded_reason: String::new(),
            consumed_grant_ids: Vec::new(),
            authored_records: vec![grdr_wire::messages::EngineAuthoredRecord {
                lane: "spine".to_owned(),
                record_type: "action_attempt".to_owned(),
                session_id: "sess-node-wl".to_owned(),
                payload,
            }],
            approval: None,
        };
        let out_with_wl = make_outcome(attempt_payload.clone());
        let out_without_wl = make_outcome(attempt_payload);

        {
            let mut guard = state.inner.lock().unwrap();
            commit_outcome_and_queue(
                &mut guard,
                "att-wl-1",
                &req,
                out_with_wl,
                now,
                crate::dir_guard::default_principal(),
                DecisionOrigin::BuiltInSensor,
                Some(&workload),
            )
            .unwrap();
            commit_outcome_and_queue(
                &mut guard,
                "att-wl-2",
                &req,
                out_without_wl,
                now,
                crate::dir_guard::default_principal(),
                DecisionOrigin::BuiltInSensor,
                None,
            )
            .unwrap();

            let spine = guard
                .spool
                .read_lane_records(grdr_store_local::spool_io::SpoolLane::Spine)
                .unwrap();
            assert_eq!(spine.len(), 2);
            let with_wl: grdr_model::ActionAttempt =
                serde_json::from_slice(&spine[0].payload).unwrap();
            assert_eq!(with_wl.workload.as_deref(), Some(&workload));
            let without_wl: grdr_model::ActionAttempt =
                serde_json::from_slice(&spine[1].payload).unwrap();
            assert!(without_wl.workload.is_none());
        }
        assert!(state.decide_request(&req, None).is_err());

        drop(state);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn extract_trusted_proxy_attributes_enforces_proxy_mediated_provenance_and_allowlist() {
        let mut attrs = BTreeMap::new();
        attrs.insert("content.secret".into(), "true".into());
        attrs.insert("cloud.verified".into(), "true".into());
        attrs.insert("tenant.verified".into(), "true".into());
        attrs.insert("cloud.provider".into(), "aws".into());
        attrs.insert("evil.spoof".into(), "admin".into());

        let mediated_attempt = grdr_model::ActionAttempt {
            id: "att-1".into(),
            session_id: "sess-1".into(),
            device_id: "dev-1".into(),
            device_name: "host-1".into(),
            agent_name: "codex".into(),
            action_class: grdr_model::ActionClass::LlmRequest,
            control_point: ControlPoint::Proxy,
            target: "https://api.anthropic.com/v1/messages".into(),
            summary: "llm".into(),
            timestamp: jiff::Timestamp::from_second(1_700_000_000).unwrap(),
            provenance: ProvenanceSource::Mediated,
            attributes: attrs.clone(),
            ..Default::default()
        };
        let proxy_req = DecideRequestFrame {
            request_id: "r1".into(),
            session_id: "sess-1".into(),
            control_point: WireControlPoint::Proxy as i32,
            raw_payload: serde_json::to_vec(&mediated_attempt).unwrap(),
            ..Default::default()
        };
        let extracted = extract_trusted_proxy_attributes(&proxy_req);
        assert_eq!(
            extracted.get("content.secret").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            extracted.get("cloud.verified").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            extracted.get("tenant.verified").map(String::as_str),
            Some("true")
        );
        assert!(!extracted.contains_key("evil.spoof"));

        let spoof_cp = DecideRequestFrame {
            control_point: WireControlPoint::Hook as i32,
            ..proxy_req.clone()
        };
        assert!(extract_trusted_proxy_attributes(&spoof_cp).is_empty());

        let mut unmediated_attempt = mediated_attempt;
        unmediated_attempt.provenance = ProvenanceSource::Claimed;
        let spoof_prov = DecideRequestFrame {
            raw_payload: serde_json::to_vec(&unmediated_attempt).unwrap(),
            ..proxy_req
        };
        assert!(extract_trusted_proxy_attributes(&spoof_prov).is_empty());
    }
}
