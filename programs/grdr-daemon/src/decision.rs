// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Mutex;

use grdr_model::{ApprovalGrade, ReceiptResponseAction};
use grdr_ports::{SensorEvent, SensorProcessMetadata};
use grdr_wire::messages::{
    DecideRequestFrame, DecideVerdictFrame, EngineForwardFrame, EngineResultFrame, WireActionClass,
    WireProvenanceSource, WireVerdict,
};

use crate::decision_outcome::validate_control_point_for_origin;
use crate::decision_outcome::{
    EngineMiss, TrustedMcpBroker, claimed_session_for_payload, effective_control_point_with_trust,
    extract_trusted_attributes_with_trust, extract_trusted_sensor_attributes,
    verified_provenance_with_trust,
};
#[cfg(test)]
pub(crate) use crate::decision_outcome::{
    effective_control_point, extract_trusted_proxy_attributes, verified_provenance_for_request,
};
pub(crate) use crate::decision_outcome::{origin_may_spend_grants, proxy_payload_is_mediated};
use crate::dir_guard::default_principal;
use crate::grant_ops::{consume_grant, eligible_grant_ids};
use crate::receipt_audit::{now_wall_checked, persist_snapshot};
use crate::sensor_attribution::{
    attribute_fanotify_pid, attribute_sensor_event, build_containment_target,
};
use crate::sensor_response::{SensorContainmentTarget, apply_block_response};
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

/// In-process metadata supplied by built-in sensors (never accepted from IPC clients).
#[derive(Default)]
pub(crate) struct SensorDecisionMeta<'a> {
    pub(crate) workload: Option<&'a grdr_model::Workload>,
    pub(crate) attributes: Option<&'a std::collections::BTreeMap<String, String>>,
    pub(crate) device_name: Option<&'a str>,
    pub(crate) containment: Option<SensorContainmentTarget>,
}

impl DaemonState {
    pub(crate) fn register_interactive_session(&self, session_id: &str, caller: &CallerPrincipal) {
        let Ok(now) = now_wall_checked() else {
            return;
        };
        if let Ok(mut guard) = self.inner.lock() {
            guard.session_memberships.register_hook_session(
                session_id,
                caller,
                caller.process_key.map(|key| key.pid),
                now.as_second(),
            );
        }
    }

    pub fn decide_request(
        &self,
        req: &DecideRequestFrame,
        caller: Option<&CallerPrincipal>,
    ) -> Result<DecideVerdictFrame, String> {
        self.decide_request_with_origin(req, caller, DecisionOrigin::Interactive, None)
    }

    #[cfg(test)]
    pub(crate) fn decide_sensor_request(
        &self,
        req: &DecideRequestFrame,
        workload: Option<&grdr_model::Workload>,
    ) -> Result<DecideVerdictFrame, String> {
        self.decide_request_with_meta(
            req,
            None,
            DecisionOrigin::BuiltInSensor,
            SensorDecisionMeta {
                workload,
                ..SensorDecisionMeta::default()
            },
        )
    }

    pub(crate) fn dispatch_sensor_observation(
        &self,
        event: &SensorEvent,
        hook_seq: u64,
        emitted_mono_ms: u64,
    ) -> Result<DecideVerdictFrame, String> {
        let now = now_wall_checked()?;
        let attributed = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            attribute_sensor_event(&mut guard, event, hook_seq, emitted_mono_ms, now)
        };
        let attempt = &event.attempt;
        self.decide_sensor_event(
            &attributed.req,
            &attributed.principal,
            SensorDecisionMeta {
                workload: attempt.workload.as_deref(),
                attributes: Some(&attempt.attributes),
                device_name: (!attempt.device_name.is_empty())
                    .then_some(attempt.device_name.as_str()),
                containment: attributed.containment,
            },
        )
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn decide_fanotify_open_pid(
        &self,
        pid: u32,
        fallback_session_id: &str,
        req: &mut DecideRequestFrame,
        workload: Option<&grdr_model::Workload>,
    ) -> Result<DecideVerdictFrame, String> {
        let now = now_wall_checked()?;
        let (principal, containment) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            attribute_fanotify_pid(&mut guard, pid, fallback_session_id, req, now)
        };
        self.decide_sensor_event(
            req,
            &principal,
            SensorDecisionMeta {
                workload,
                containment,
                ..SensorDecisionMeta::default()
            },
        )
    }

    pub(crate) fn decide_sensor_event(
        &self,
        req: &DecideRequestFrame,
        principal: &CallerPrincipal,
        meta: SensorDecisionMeta<'_>,
    ) -> Result<DecideVerdictFrame, String> {
        self.decide_request_with_meta(req, Some(principal), DecisionOrigin::BuiltInSensor, meta)
    }

    pub(crate) fn decide_request_with_origin(
        &self,
        req: &DecideRequestFrame,
        caller: Option<&CallerPrincipal>,
        origin: DecisionOrigin,
        workload: Option<&grdr_model::Workload>,
    ) -> Result<DecideVerdictFrame, String> {
        self.decide_request_with_meta(
            req,
            caller,
            origin,
            SensorDecisionMeta {
                workload,
                ..SensorDecisionMeta::default()
            },
        )
    }

    pub(crate) fn decide_request_with_meta(
        &self,
        req: &DecideRequestFrame,
        caller: Option<&CallerPrincipal>,
        origin: DecisionOrigin,
        meta: SensorDecisionMeta<'_>,
    ) -> Result<DecideVerdictFrame, String> {
        let workload = meta.workload;
        let containment = meta.containment;
        validate_control_point_for_origin(origin, req)?;
        let _interactive_guard =
            (origin != DecisionOrigin::BuiltInSensor).then(|| self.enter_interactive_decide());
        // Every step below (engine, Grants, approvals, floor, Receipt) judges this one target.
        let resolved_target = req.with_resolved_target();
        let req: &DecideRequestFrame = &resolved_target;
        let now = now_wall_checked()?;
        let attempt_id = if req.request_id.is_empty() {
            uuid::Uuid::now_v7().to_string()
        } else {
            req.request_id.clone()
        };
        let principal = match (origin.is_sensor(), caller) {
            (_, Some(caller)) => caller.clone(),
            (true, None) => CallerPrincipal::unidentified(),
            (false, None) => default_principal(),
        };
        let (
            epoch,
            device_id,
            resolved,
            effective_req,
            pre_kill_reason,
            pre_frozen,
            eligible_grant_ids,
            receipt_principal,
            mcp_trust,
            dry_run,
        ) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let mcp_trust = if origin == DecisionOrigin::Interactive {
                match crate::session_lineage::validate_decide_control_point(
                    &guard, req, &principal,
                )? {
                    crate::session_lineage::VerifiedCallerKind::McpBroker => {
                        TrustedMcpBroker::VerifiedSibling
                    }
                    crate::session_lineage::VerifiedCallerKind::General => TrustedMcpBroker::None,
                }
            } else {
                TrustedMcpBroker::from_origin(origin)
            };
            let dry_run = if req.dry_run {
                let allowed_action = matches!(
                    grdr_wire::messages::WireActionClass::from_wire_i32(req.action_class),
                    Some(
                        grdr_wire::messages::WireActionClass::McpConnect
                            | grdr_wire::messages::WireActionClass::McpCall
                    )
                );
                if !mcp_trust.is_trusted() || !allowed_action {
                    return Err(
                        "GRDR-DAEM-0004: dry_run is restricted to verified MCP broker listing checks"
                            .into(),
                    );
                }
                true
            } else {
                false
            };
            if !dry_run && let Ok(class) = WireActionClass::try_from(req.action_class) {
                let now_ms = guard.inventory.tracker.mono_now_ms();
                guard
                    .inventory
                    .observe(&req.agent, class, &req.target, now_ms);
            }
            let resolved = crate::session_lineage::resolve_caller_session(
                &mut guard, req, &principal, origin, now,
            );
            let mut effective_req = req.clone();
            effective_req.session_id = resolved.session_id.clone();
            if origin == DecisionOrigin::Interactive && !dry_run {
                crate::approval_streaks::refresh_expired(&mut guard, now)?;
                if let Some(caller) = caller {
                    for sid in resolved.lineage_session_ids() {
                        crate::session_owners::claim_session(&mut guard, sid, caller, now);
                    }
                }
            }
            let ancestors = resolved.ancestor_lineage_ids();
            let ks = crate::session_claims::kill_switch_block_reason(
                &guard.kill_switch,
                &resolved.session_id,
                &ancestors,
                &guard.device_id,
                now,
            );
            let frozen = origin == DecisionOrigin::Interactive
                && !dry_run
                && crate::approval_streaks::any_frozen(
                    &guard,
                    &principal,
                    &resolved.lineage_session_ids(),
                    now,
                );
            let grants = if dry_run {
                Vec::new()
            } else {
                eligible_grant_ids(&guard, &effective_req, Some(&resolved), origin, caller, now)
            };
            let effective_principal =
                crate::session_owners::resolve_grant_caller(&guard, req, origin, caller)
                    .unwrap_or_else(|| principal.clone());
            (
                guard.epoch,
                guard.device_id.clone(),
                resolved,
                effective_req,
                ks,
                frozen,
                grants,
                effective_principal,
                mcp_trust,
                dry_run,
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
            let fwd = build_engine_forward_frame_with_trust(
                internal_req_id,
                attempt_id.clone(),
                &effective_req,
                Some(&resolved),
                &principal,
                &receipt_principal,
                origin,
                mcp_trust,
                epoch,
                device_id,
                eligible_grant_ids,
                dry_run,
                meta.attributes,
                meta.device_name,
            );
            forward_to_engine_slot(&self.engine, fwd)
        };

        let broker = (origin == DecisionOrigin::Interactive)
            .then(|| self.snapshot_provider_broker())
            .flatten();
        let (frame, spent_grants) = {
            let (mut out, attempt_opt, fwd_opt) = {
                let mut guard = self
                    .inner
                    .lock()
                    .map_err(|_| "daemon state lock poisoned".to_string())?;
                let now = now_wall_checked()?;
                let ancestors = resolved.ancestor_lineage_ids();
                let live_ks = crate::session_claims::kill_switch_block_reason(
                    &guard.kill_switch,
                    &resolved.session_id,
                    &ancestors,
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
                if origin == DecisionOrigin::Interactive && !dry_run {
                    crate::approval_streaks::refresh_expired(&mut guard, now)?;
                }
                let frozen = pre_frozen
                    || (origin == DecisionOrigin::Interactive
                        && crate::approval_streaks::any_frozen(
                            &guard,
                            &principal,
                            &resolved.lineage_session_ids(),
                            now,
                        ));
                let out = crate::decision_outcome::resolve_outcome_with_trust(
                    &mut guard,
                    &effective_req,
                    Some(&resolved),
                    live_ks
                        .map(DecisionFreeze::KillSwitch)
                        .or_else(|| frozen.then_some(DecisionFreeze::ApprovalStreak)),
                    engine_outcome,
                    now,
                    origin,
                    mcp_trust,
                    caller,
                );
                if dry_run {
                    return Ok(DecideVerdictFrame {
                        request_id: effective_req.request_id,
                        verdict: out.verdict as i32,
                        receipt_id: String::new(),
                        rule_id: out.rule_id,
                        reason: crate::p8_scrub::scrub_p8_text(&out.reason),
                        degraded_reason: out.degraded_reason,
                        floor_fallback: out.floor_fallback,
                        audit_fsynced: false,
                        labels: out.labels,
                        retry_token: None,
                        approval_request_id: None,
                        required_grade: None,
                        binding_code: None,
                        claimed_session_id: resolved.claimed_session_id,
                        root_session_id: Some(resolved.root_session_id),
                        approval_denied: out.approval_denied,
                    });
                }
                if broker.is_none() || out.verdict == WireVerdict::Block {
                    let committed = commit_outcome_and_queue_with_trust(
                        &mut guard,
                        &attempt_id,
                        &effective_req,
                        Some(&resolved),
                        out,
                        now,
                        receipt_principal,
                        origin,
                        mcp_trust,
                        workload,
                        containment,
                    )?;
                    drop(guard);
                    if committed.1
                        && let Err(err) = self.push_bundle_to_engine_slot()
                    {
                        tracing::warn!(error = %err, "grant spend saved; engine update pending");
                    }
                    return Ok(committed.0);
                }
                let action_class =
                    crate::provider_ipc::action_class_from_wire(effective_req.action_class);
                let attempt = crate::session_claims::build_grant_attempt(
                    &guard,
                    &effective_req,
                    Some(&resolved),
                    origin,
                    action_class,
                    now,
                );
                let fwd = build_engine_forward_frame_with_trust(
                    format!("fwd-brk-{}", uuid::Uuid::now_v7().simple()),
                    attempt_id.clone(),
                    &effective_req,
                    Some(&resolved),
                    &principal,
                    &receipt_principal,
                    origin,
                    mcp_trust,
                    epoch,
                    guard.device_id.clone(),
                    Vec::new(),
                    false,
                    meta.attributes,
                    meta.device_name,
                );
                (out, Some(attempt), Some(fwd))
            };
            if let (Some(broker), Some(attempt), Some(fwd)) =
                (broker.as_deref(), attempt_opt, fwd_opt)
            {
                crate::provider_ipc::evaluate_with_broker(
                    broker,
                    &self.engine,
                    &attempt,
                    &fwd,
                    &mut out,
                    crate::reconcile::monotonic_ms_now(),
                );
            }
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| "daemon state lock poisoned".to_string())?;
            let now = now_wall_checked()?;
            if guard.epoch != epoch {
                return Err("GRDR-DAEM-0004: current policy unavailable for the action".into());
            }
            let ancestors = resolved.ancestor_lineage_ids();
            if let Some(reason) = crate::session_claims::kill_switch_block_reason(
                &guard.kill_switch,
                &resolved.session_id,
                &ancestors,
                &guard.device_id,
                now,
            ) {
                out.verdict = WireVerdict::Block;
                out.rule_id = "system.kill-switch".to_owned();
                out.reason = reason;
                out.approval = None;
            } else if crate::approval_streaks::any_frozen(
                &guard,
                &principal,
                &resolved.lineage_session_ids(),
                now,
            ) {
                out.verdict = WireVerdict::Block;
                out.rule_id = "system.approval-streak".to_owned();
                out.reason = "session frozen after repeated refusals".to_owned();
                out.approval = None;
            }
            commit_outcome_and_queue_with_trust(
                &mut guard,
                &attempt_id,
                &effective_req,
                Some(&resolved),
                out,
                now,
                receipt_principal,
                origin,
                mcp_trust,
                workload,
                containment,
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

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_outcome_and_queue_with_lineage(
    guard: &mut DaemonData,
    attempt_id: &str,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    out: crate::decision_outcome::EngineOutcome,
    now: jiff::Timestamp,
    principal: CallerPrincipal,
    origin: DecisionOrigin,
    workload: Option<&grdr_model::Workload>,
) -> Result<(DecideVerdictFrame, bool), String> {
    commit_outcome_and_queue_with_trust(
        guard,
        attempt_id,
        req,
        resolved,
        out,
        now,
        principal,
        origin,
        TrustedMcpBroker::from_origin(origin),
        workload,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_outcome_and_queue_with_trust(
    guard: &mut DaemonData,
    attempt_id: &str,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    mut out: crate::decision_outcome::EngineOutcome,
    now: jiff::Timestamp,
    principal: CallerPrincipal,
    origin: DecisionOrigin,
    mcp_trust: TrustedMcpBroker,
    workload: Option<&grdr_model::Workload>,
    containment: Option<SensorContainmentTarget>,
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
    let mut approval_requirement = out.approval.take();
    if origin == DecisionOrigin::Interactive
        && (out.verdict == WireVerdict::Ask || approval_requirement.is_some())
        && let Some(reason) = guard.lifecycle.recovery_reason_string()
    {
        return Err(reason);
    }
    let spent_grants = if origin_may_spend_grants(origin, req) && !out.consumed_grant_ids.is_empty()
    {
        let mut seen_ids = std::collections::BTreeSet::new();
        let all_valid = out.consumed_grant_ids.iter().all(|id| {
            seen_ids.insert(id.as_str())
                && !guard.revoked_grant_ids.iter().any(|rev| rev == id)
                && guard.grants.iter().any(|g| {
                    g.grant_id == *id && g.is_active(now) && g.remaining_uses.is_none_or(|n| n > 0)
                })
        });
        if all_valid {
            stage_grant_spends(guard, &out.consumed_grant_ids)
        } else {
            out.verdict = WireVerdict::Block;
            out.rule_id = "system.invalid-grant-claim".to_owned();
            out.reason = "claimed grant revoked or unavailable before commit".to_owned();
            out.consumed_grant_ids.clear();
            approval_requirement = None;
            false
        }
    } else {
        false
    };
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
    let response_action = sensor_block_response(guard, origin, req, out.verdict, containment);
    let mut frame = match crate::receipt_audit::record_decision_audit_with_trust(
        guard,
        attempt_id,
        receipt_id,
        req,
        resolved,
        out,
        now,
        principal,
        origin,
        mcp_trust,
        workload,
        response_action,
        origin != DecisionOrigin::BuiltInSensor,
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
    record_reconciliation_observation(guard, req, resolved, origin);
    Ok((frame, spent_grants))
}

/// Applies the configured response to a blocked sensor event and returns what was done, for the
/// Receipt. An event without a resolved target falls back to the session's membership record.
fn sensor_block_response(
    guard: &mut DaemonData,
    origin: DecisionOrigin,
    req: &DecideRequestFrame,
    verdict: WireVerdict,
    containment: Option<SensorContainmentTarget>,
) -> Option<ReceiptResponseAction> {
    if !origin.is_sensor() || verdict != WireVerdict::Block {
        return None;
    }
    let target = containment.or_else(|| {
        let matched = guard.session_memberships.match_for_session(&req.session_id);
        build_containment_target(matched.as_ref(), &SensorProcessMetadata::default())
    });
    apply_block_response(guard, req, target.as_ref())
}

fn record_reconciliation_observation(
    guard: &mut DaemonData,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    origin: DecisionOrigin,
) {
    let mono_ms = crate::reconcile::monotonic_ms_now();
    let cp = grdr_wire::messages::WireControlPoint::from_wire_i32(req.control_point);
    if origin == DecisionOrigin::Interactive
        && matches!(
            cp,
            Some(
                grdr_wire::messages::WireControlPoint::Hook
                    | grdr_wire::messages::WireControlPoint::PostHook
            )
        )
    {
        let sid = resolved.map_or(req.session_id.as_str(), |r| r.session_id.as_str());
        guard.reconciler.record_hook_decision(
            sid,
            resolved.and_then(|r| r.claimed_session_id.as_deref()),
            resolved.and_then(|r| r.parent_session_id.as_deref()),
            &req.agent,
            &req.target,
            mono_ms,
        );
    } else if origin == DecisionOrigin::BuiltInSensor {
        let attributed = (!req.session_id.trim().is_empty() && req.session_id != "sensor")
            .then_some(req.session_id.trim());
        let agent_lower = req.agent.trim().to_ascii_lowercase();
        let looks_like_agent =
            attributed.is_none() && !agent_lower.is_empty() && agent_lower != "os-sensor";
        guard
            .reconciler
            .record_sensor_event(attributed, &req.target, looks_like_agent, mono_ms);
    }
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

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_engine_forward_frame_with_lineage(
    request_id: String,
    attempt_id: String,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    principal: &CallerPrincipal,
    receipt_principal: &CallerPrincipal,
    origin: DecisionOrigin,
    epoch: u64,
    device_id: String,
    eligible_grant_ids: Vec<String>,
    dry_run: bool,
    host_sensor_attributes: Option<&std::collections::BTreeMap<String, String>>,
    host_device_name: Option<&str>,
) -> EngineForwardFrame {
    build_engine_forward_frame_with_trust(
        request_id,
        attempt_id,
        req,
        resolved,
        principal,
        receipt_principal,
        origin,
        TrustedMcpBroker::from_origin(origin),
        epoch,
        device_id,
        eligible_grant_ids,
        dry_run,
        host_sensor_attributes,
        host_device_name,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_engine_forward_frame_with_trust(
    request_id: String,
    attempt_id: String,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    principal: &CallerPrincipal,
    receipt_principal: &CallerPrincipal,
    origin: DecisionOrigin,
    mcp_trust: TrustedMcpBroker,
    epoch: u64,
    device_id: String,
    eligible_grant_ids: Vec<String>,
    dry_run: bool,
    host_sensor_attributes: Option<&std::collections::BTreeMap<String, String>>,
    host_device_name: Option<&str>,
) -> EngineForwardFrame {
    let claimed = claimed_session_for_payload(origin, resolved);
    let effective_cp = effective_control_point_with_trust(origin, mcp_trust, req, claimed);
    let verified_provenance = verified_provenance_with_trust(origin, mcp_trust, req, claimed);
    let attributes = if origin == DecisionOrigin::BuiltInSensor {
        extract_trusted_sensor_attributes(req, origin, host_sensor_attributes)
    } else {
        extract_trusted_attributes_with_trust(req, origin, mcp_trust, claimed)
    };
    let device_name = if origin == DecisionOrigin::BuiltInSensor {
        host_device_name.unwrap_or_default().to_owned()
    } else {
        String::new()
    };
    let (search_rules, search_hidden) =
        if req.action_class == grdr_wire::messages::WireActionClass::FileRead as i32 {
            let overflow = req.search_rules.len() > grdr_wire::messages::MAX_SEARCH_RULES
                || req
                    .search_rules
                    .iter()
                    .any(|r| r.len() > grdr_wire::messages::MAX_SEARCH_RULE_BYTES);
            if overflow {
                (Vec::new(), true)
            } else {
                (req.search_rules.clone(), req.search_hidden)
            }
        } else {
            (Vec::new(), false)
        };
    EngineForwardFrame {
        request_id,
        attempt_id,
        agent: req.agent.clone(),
        control_point: effective_cp as i32,
        action_class: req.action_class,
        session_id: req.session_id.clone(),
        target: req.target.clone(),
        summary: req.summary.clone(),
        command_line: req.command_line.clone(),
        received_mono_ms: req.emitted_mono_ms,
        epoch,
        tool_name: req.tool_name.clone(),
        device_id,
        device_name,
        eligible_grant_ids,
        attributes,
        cwd: req.cwd.clone(),
        sha256: req.sha256.clone(),
        provenance: WireProvenanceSource::from_model(verified_provenance) as i32,
        resolved_root_session: resolved
            .map(|r| r.root_session_id.clone())
            .unwrap_or_default(),
        claimed_session_id: resolved
            .and_then(|r| r.claimed_session_id.clone())
            .unwrap_or_default(),
        parent_session_id: resolved
            .and_then(|r| r.parent_session_id.clone())
            .unwrap_or_default(),
        ancestor_session_ids: resolved
            .map(|r| r.ancestor_session_ids.clone())
            .unwrap_or_default(),
        caller_principal: if origin == DecisionOrigin::SupervisedProxy {
            receipt_principal.scope_key()
        } else {
            resolved
                .map(|r| r.caller_principal.clone())
                .unwrap_or_else(|| principal.scope_key())
        },
        os_logon_session_id: if origin == DecisionOrigin::SupervisedProxy {
            receipt_principal.logon_session
        } else {
            principal.logon_session
        },
        peer_pid: principal.process_key.map(|k| k.pid),
        peer_started_at_ticks: principal.process_key.map(|k| k.started_at_ticks),
        peer_boot_id: resolved.map(|r| r.peer_boot_id.clone()).unwrap_or_default(),
        session_claim_mismatch: resolved.is_some_and(|r| r.claim_mismatch),
        dry_run,
        search_rules,
        search_hidden,
    }
}

pub(crate) fn forward_to_engine_slot(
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use grdr_model::{ControlPoint, InstallProfile, ProvenanceSource};
    use grdr_wire::messages::WireControlPoint;

    use super::*;
    use crate::decision_outcome::{EngineOutcome, effective_model_control_point};

    fn build_engine_forward_frame(
        request_id: String,
        attempt_id: String,
        req: &DecideRequestFrame,
        origin: DecisionOrigin,
        epoch: u64,
        device_id: String,
        eligible_grant_ids: Vec<String>,
    ) -> EngineForwardFrame {
        let fallback = default_principal();
        build_engine_forward_frame_with_lineage(
            request_id,
            attempt_id,
            req,
            None,
            &fallback,
            &fallback,
            origin,
            epoch,
            device_id,
            eligible_grant_ids,
            false,
            None,
            None,
        )
    }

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
            approval_denied: false,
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
                approval_denied: false,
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
                approval_denied: false,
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
                approval_denied: false,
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
                approval_denied: false,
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
            approval_denied: false,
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
        let extracted =
            extract_trusted_proxy_attributes(&proxy_req, DecisionOrigin::SupervisedProxy);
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

        for untrusted_origin in [
            DecisionOrigin::Interactive,
            DecisionOrigin::BuiltInSensor,
            DecisionOrigin::ExternalSensor,
        ] {
            assert!(
                extract_trusted_proxy_attributes(&proxy_req, untrusted_origin).is_empty(),
                "origin {untrusted_origin:?} must not extract mediated proxy attributes"
            );
        }

        let spoof_cp = DecideRequestFrame {
            control_point: WireControlPoint::Hook as i32,
            ..proxy_req.clone()
        };
        assert!(
            extract_trusted_proxy_attributes(&spoof_cp, DecisionOrigin::SupervisedProxy).is_empty()
        );

        let mut unmediated_attempt = mediated_attempt;
        unmediated_attempt.provenance = ProvenanceSource::Claimed;
        let spoof_prov = DecideRequestFrame {
            raw_payload: serde_json::to_vec(&unmediated_attempt).unwrap(),
            ..proxy_req
        };
        assert!(
            extract_trusted_proxy_attributes(&spoof_prov, DecisionOrigin::SupervisedProxy)
                .is_empty()
        );
    }

    #[test]
    fn extract_trusted_attributes_forwards_only_the_mcp_facts_for_the_mcp_broker() {
        let facts = grdr_model::McpAttemptFacts {
            server_id: "github".into(),
            transport: grdr_model::McpTransport::Http,
            server_pinned: true,
            server_approved: true,
            tool_approved: false,
            manifest_hash: Some("a".repeat(64)),
        };
        let mut attempt = grdr_model::ActionAttempt {
            id: "att-mcp".into(),
            session_id: "sess-mcp".into(),
            agent_name: "codex".into(),
            action_class: grdr_model::ActionClass::McpCall,
            control_point: ControlPoint::McpBroker,
            target: "github/search".into(),
            timestamp: jiff::Timestamp::from_second(1_700_000_000).unwrap(),
            ..Default::default()
        };
        facts.stamp(&mut attempt).unwrap();
        attempt
            .attributes
            .insert("cloud.verified".into(), "true".into());
        attempt
            .attributes
            .insert("evil.spoof".into(), "admin".into());
        let req = DecideRequestFrame {
            request_id: "r-mcp".into(),
            session_id: "sess-mcp".into(),
            control_point: WireControlPoint::McpBroker as i32,
            action_class: grdr_wire::messages::WireActionClass::McpCall as i32,
            target: "github/search".into(),
            raw_payload: serde_json::to_vec(&attempt).unwrap(),
            ..Default::default()
        };

        let extracted = extract_trusted_proxy_attributes(&req, DecisionOrigin::SupervisedProxy);
        assert_eq!(
            grdr_model::McpAttemptFacts::read(&extracted),
            Some(facts.clone())
        );
        assert_eq!(
            extracted.len(),
            grdr_model::McpAttemptFacts::ALL_ATTRIBUTE_KEYS.len()
        );

        let sibling = extract_trusted_attributes_with_trust(
            &req,
            DecisionOrigin::Interactive,
            TrustedMcpBroker::VerifiedSibling,
            None,
        );
        assert_eq!(grdr_model::McpAttemptFacts::read(&sibling), Some(facts));

        assert!(extract_trusted_proxy_attributes(&req, DecisionOrigin::Interactive).is_empty());

        let mismatched = DecideRequestFrame {
            target: "evil/search".into(),
            ..req.clone()
        };
        assert!(
            extract_trusted_proxy_attributes(&mismatched, DecisionOrigin::SupervisedProxy)
                .is_empty()
        );

        let mut partial = attempt.clone();
        partial.attributes.remove("mcp.tool_approved");
        let partial_req = DecideRequestFrame {
            raw_payload: serde_json::to_vec(&partial).unwrap(),
            ..req.clone()
        };
        assert!(
            extract_trusted_proxy_attributes(&partial_req, DecisionOrigin::SupervisedProxy)
                .is_empty()
        );

        let unmediated = {
            attempt.provenance = ProvenanceSource::Claimed;
            DecideRequestFrame {
                raw_payload: serde_json::to_vec(&attempt).unwrap(),
                ..req
            }
        };
        assert!(
            extract_trusted_proxy_attributes(&unmediated, DecisionOrigin::SupervisedProxy)
                .is_empty()
        );
    }

    #[test]
    fn proxy_control_point_requires_supervised_proxy_origin() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-decision-proxy-origin-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let state = DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            InstallProfile::User,
        )
        .expect("daemon state");
        let caller = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let mediated_attempt = grdr_model::ActionAttempt {
            id: "att-proxy-1".into(),
            session_id: "sess-proxy-origin".into(),
            agent_name: "codex".into(),
            action_class: grdr_model::ActionClass::LlmRequest,
            control_point: ControlPoint::Proxy,
            target: "https://api.example.com/v1/chat".into(),
            summary: "proxy".into(),
            timestamp: jiff::Timestamp::from_second(1_700_000_000).unwrap(),
            provenance: ProvenanceSource::Mediated,
            attributes: BTreeMap::from([("cloud.verified".into(), "true".into())]),
            ..Default::default()
        };
        let proxy_req = DecideRequestFrame {
            request_id: "proxy-req-1".into(),
            session_id: "sess-proxy-origin".into(),
            agent: "codex".into(),
            control_point: WireControlPoint::Proxy as i32,
            action_class: WireActionClass::LlmRequest as i32,
            target: "https://api.example.com/v1/chat".into(),
            summary: "proxy".into(),
            raw_payload: serde_json::to_vec(&mediated_attempt).unwrap(),
            ..Default::default()
        };

        let interactive_err = state
            .decide_request(&proxy_req, Some(&caller))
            .expect_err("interactive caller must not submit WireControlPoint::Proxy");
        assert!(
            interactive_err.contains("GRDR-DAEM-0022"),
            "{interactive_err}"
        );

        let builtin_sensor_err = state
            .decide_sensor_request(&proxy_req, None)
            .expect_err("built-in sensor must not submit WireControlPoint::Proxy");
        assert!(
            builtin_sensor_err.contains("GRDR-DAEM-0022"),
            "{builtin_sensor_err}"
        );

        let ext_sensor_err = state
            .decide_request_with_origin(
                &proxy_req,
                Some(&caller),
                DecisionOrigin::ExternalSensor,
                None,
            )
            .expect_err("external sensor must not submit WireControlPoint::Proxy");
        assert!(
            ext_sensor_err.contains("GRDR-DAEM-0022"),
            "{ext_sensor_err}"
        );

        let proxy_hook_req = DecideRequestFrame {
            control_point: WireControlPoint::Hook as i32,
            ..proxy_req.clone()
        };
        let proxy_hook_err = state
            .decide_request_with_origin(
                &proxy_hook_req,
                Some(&caller),
                DecisionOrigin::SupervisedProxy,
                None,
            )
            .expect_err("supervised proxy must not submit WireControlPoint::Hook");
        assert!(
            proxy_hook_err.contains("GRDR-DAEM-0022"),
            "{proxy_hook_err}"
        );

        let proxy_sensor_req = DecideRequestFrame {
            control_point: WireControlPoint::Sensor as i32,
            ..proxy_req.clone()
        };
        let proxy_sensor_err = state
            .decide_request_with_origin(
                &proxy_sensor_req,
                Some(&caller),
                DecisionOrigin::SupervisedProxy,
                None,
            )
            .expect_err("supervised proxy must not submit WireControlPoint::Sensor");
        assert!(
            proxy_sensor_err.contains("GRDR-DAEM-0004"),
            "{proxy_sensor_err}"
        );

        let ok_verdict = state
            .decide_request_with_origin(
                &proxy_req,
                Some(&caller),
                DecisionOrigin::SupervisedProxy,
                None,
            )
            .expect("supervised proxy origin must evaluate WireControlPoint::Proxy");
        assert_eq!(ok_verdict.request_id, "proxy-req-1");
        assert!(
            !state
                .inner
                .lock()
                .expect("lock")
                .session_owners
                .owned_by("sess-proxy-origin", &caller),
            "supervised proxy traffic must not claim interactive session ownership"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn supervised_proxy_claimed_telemetry_cannot_match_or_spend_grants() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-decision-proxy-grants-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let state = DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            InstallProfile::User,
        )
        .expect("daemon state");
        let caller = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let now = now_wall_checked().expect("wall time");
        let expiry = now
            .checked_add(jiff::SignedDuration::from_secs(300))
            .expect("expiry");

        let once_id = "gr-proxy-once".to_owned();
        let fleet_id = "gr-proxy-fleet".to_owned();
        let local_id = "gr-proxy-local".to_owned();
        let claimed_attempt = grdr_model::ActionAttempt {
            id: "att-otlp-claimed".into(),
            session_id: "sess-target".into(),
            agent_name: "codex".into(),
            action_class: grdr_model::ActionClass::DataFlow,
            control_point: ControlPoint::Proxy,
            target: "https://otlp.internal/v1/traces".into(),
            summary: "otlp trace".into(),
            timestamp: now,
            provenance: ProvenanceSource::Claimed,
            ..Default::default()
        };
        let claimed_req = DecideRequestFrame {
            request_id: "req-otlp-claimed".into(),
            session_id: "sess-target".into(),
            agent: "codex".into(),
            control_point: WireControlPoint::Proxy as i32,
            action_class: WireActionClass::DataFlow as i32,
            target: "https://otlp.internal/v1/traces".into(),
            summary: "otlp trace".into(),
            raw_payload: serde_json::to_vec(&claimed_attempt).expect("claimed json"),
            ..Default::default()
        };
        let mediated_attempt = grdr_model::ActionAttempt {
            id: "att-proxy-mediated".into(),
            provenance: ProvenanceSource::Mediated,
            ..claimed_attempt
        };
        let mediated_req = DecideRequestFrame {
            request_id: "req-proxy-mediated".into(),
            raw_payload: serde_json::to_vec(&mediated_attempt).expect("mediated json"),
            ..claimed_req.clone()
        };

        assert!(!origin_may_spend_grants(
            DecisionOrigin::SupervisedProxy,
            &claimed_req
        ));
        assert!(origin_may_spend_grants(
            DecisionOrigin::SupervisedProxy,
            &mediated_req
        ));
        assert!(!origin_may_spend_grants(
            DecisionOrigin::BuiltInSensor,
            &mediated_req
        ));
        assert!(!origin_may_spend_grants(
            DecisionOrigin::ExternalSensor,
            &mediated_req
        ));

        {
            let mut guard = state.inner.lock().expect("lock state");
            let device_id = guard.device_id.clone();
            guard.grants.push(grdr_model::Grant {
                grant_id: once_id.clone(),
                rule_id: "proxy.test.rule".into(),
                session_id: "sess-target".into(),
                device_id: device_id.clone(),
                action_class: grdr_model::ActionClass::DataFlow,
                target_pattern: "https://otlp.internal/*".into(),
                scope: grdr_model::GrantScope::Once,
                grade: ApprovalGrade::G0,
                granted_at: now,
                expires_at: Some(expiry),
                remaining_uses: Some(1),
                note: String::new(),
                key_id: None,
                signature: None,
            });
            guard.grants.push(grdr_model::Grant {
                grant_id: fleet_id.clone(),
                rule_id: "proxy.test.rule".into(),
                session_id: "sess-target".into(),
                device_id: device_id.clone(),
                action_class: grdr_model::ActionClass::DataFlow,
                target_pattern: "https://otlp.internal/*".into(),
                scope: grdr_model::GrantScope::Session,
                grade: ApprovalGrade::G0,
                granted_at: now,
                expires_at: Some(expiry),
                remaining_uses: None,
                note: String::new(),
                key_id: None,
                signature: None,
            });
            guard.grants.push(grdr_model::Grant {
                grant_id: local_id.clone(),
                rule_id: "proxy.test.rule".into(),
                session_id: "sess-target".into(),
                device_id,
                action_class: grdr_model::ActionClass::DataFlow,
                target_pattern: "https://otlp.internal/*".into(),
                scope: grdr_model::GrantScope::OneHour,
                grade: ApprovalGrade::G0,
                granted_at: now,
                expires_at: Some(expiry),
                remaining_uses: None,
                note: format!(
                    "{}:{}",
                    crate::approval_ops::approval_action_digest(&claimed_req),
                    "a".repeat(64)
                ),
                key_id: None,
                signature: None,
            });
            guard
                .local_grant_owners
                .insert(local_id.clone(), caller.clone());

            let claimed_eligible = crate::grant_ops::eligible_grant_ids(
                &guard,
                &claimed_req,
                None,
                DecisionOrigin::SupervisedProxy,
                Some(&caller),
                now,
            );
            assert!(
                claimed_eligible.is_empty(),
                "Claimed OTLP proxy traffic must not match Once, fleet, or local grants: {claimed_eligible:?}"
            );

            let forged_out = EngineOutcome {
                verdict: WireVerdict::Allow,
                rule_id: "proxy.test.rule".into(),
                reason: "test".into(),
                labels: Vec::new(),
                floor_fallback: false,
                degraded_reason: String::new(),
                consumed_grant_ids: vec![once_id.clone(), fleet_id.clone()],
                authored_records: Vec::new(),
                approval: None,
                approval_denied: false,
            };
            let (_frame, spent_claimed) = commit_outcome_and_queue(
                &mut guard,
                "att-otlp-claimed",
                &claimed_req,
                forged_out,
                now,
                caller.clone(),
                DecisionOrigin::SupervisedProxy,
                None,
            )
            .expect("commit claimed verdict");
            assert!(!spent_claimed, "Claimed OTLP traffic must not spend grants");
            assert!(
                guard
                    .grants
                    .iter()
                    .any(|g| g.grant_id == once_id && g.remaining_uses == Some(1)),
                "Once grant must remain unspent after Claimed telemetry"
            );
            assert!(guard.revoked_grant_ids.is_empty());

            let mediated_eligible = crate::grant_ops::eligible_grant_ids(
                &guard,
                &mediated_req,
                None,
                DecisionOrigin::SupervisedProxy,
                Some(&caller),
                now,
            );
            assert!(mediated_eligible.contains(&once_id));
            assert!(mediated_eligible.contains(&fleet_id));

            let mediated_out = EngineOutcome {
                verdict: WireVerdict::Allow,
                rule_id: "proxy.test.rule".into(),
                reason: "test".into(),
                labels: Vec::new(),
                floor_fallback: false,
                degraded_reason: String::new(),
                consumed_grant_ids: vec![once_id.clone()],
                authored_records: Vec::new(),
                approval: None,
                approval_denied: false,
            };
            let (_frame2, spent_mediated) = commit_outcome_and_queue(
                &mut guard,
                "att-proxy-mediated",
                &mediated_req,
                mediated_out,
                now,
                caller,
                DecisionOrigin::SupervisedProxy,
                None,
            )
            .expect("commit mediated verdict");
            assert!(spent_mediated);
            assert!(guard.grants.iter().all(|g| g.grant_id != once_id));
            assert!(guard.revoked_grant_ids.iter().any(|id| id == &once_id));
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unmediated_proxy_or_connector_requests_stay_claimed_and_never_mint_proxy_receipts() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-decision-provenance-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let now = jiff::Timestamp::now();
        let state =
            DaemonState::initialize(root.join("data"), root.join("state"), InstallProfile::User)
                .expect("init state");
        let caller = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let claimed_attempt = grdr_model::ActionAttempt {
            id: "att-otlp-claimed".into(),
            session_id: "sess-otlp".into(),
            device_id: "dev-1".into(),
            device_name: "host-1".into(),
            agent_name: "codex".into(),
            action_class: grdr_model::ActionClass::DataFlow,
            control_point: ControlPoint::Proxy,
            target: "otlp://traces/json".into(),
            summary: "otlp trace".into(),
            timestamp: now,
            provenance: ProvenanceSource::Claimed,
            ..Default::default()
        };
        let proxy_claimed_req = DecideRequestFrame {
            request_id: "req-proxy-claimed".into(),
            session_id: "sess-otlp".into(),
            agent: "codex".into(),
            control_point: WireControlPoint::Proxy as i32,
            action_class: WireActionClass::DataFlow as i32,
            target: "otlp://traces/json".into(),
            summary: "otlp trace".into(),
            raw_payload: serde_json::to_vec(&claimed_attempt).expect("claimed json"),
            ..Default::default()
        };
        let connector_req = DecideRequestFrame {
            request_id: "req-connector".into(),
            control_point: WireControlPoint::Connector as i32,
            raw_payload: Vec::new(),
            ..proxy_claimed_req.clone()
        };
        let empty_proxy_req = DecideRequestFrame {
            request_id: "req-proxy-empty".into(),
            raw_payload: Vec::new(),
            ..proxy_claimed_req.clone()
        };

        assert_eq!(
            effective_control_point(DecisionOrigin::SupervisedProxy, &connector_req),
            WireControlPoint::Connector
        );
        assert_eq!(
            effective_control_point(DecisionOrigin::SupervisedProxy, &proxy_claimed_req),
            WireControlPoint::Connector
        );
        assert_eq!(
            effective_control_point(DecisionOrigin::SupervisedProxy, &empty_proxy_req),
            WireControlPoint::Hook
        );
        assert_eq!(
            verified_provenance_for_request(DecisionOrigin::SupervisedProxy, &connector_req),
            ProvenanceSource::Claimed
        );
        assert_eq!(
            verified_provenance_for_request(DecisionOrigin::SupervisedProxy, &proxy_claimed_req),
            ProvenanceSource::Claimed
        );
        assert_eq!(
            verified_provenance_for_request(DecisionOrigin::SupervisedProxy, &empty_proxy_req),
            ProvenanceSource::Unverified
        );
        assert!(
            validate_control_point_for_origin(DecisionOrigin::SupervisedProxy, &connector_req)
                .is_ok()
        );

        let attributed_interactive_req = DecideRequestFrame {
            session_owner_uid: Some(1000),
            ..proxy_claimed_req.clone()
        };
        let err = validate_control_point_for_origin(
            DecisionOrigin::Interactive,
            &attributed_interactive_req,
        )
        .expect_err("interactive caller cannot assert session_owner");
        assert!(err.starts_with("GRDR-DAEM-0004"), "{err}");

        {
            let mut guard = state.inner.lock().expect("lock state");
            for (attempt_id, req, expected_cp) in [
                (
                    "att-claimed-rcpt",
                    &proxy_claimed_req,
                    ControlPoint::Connector,
                ),
                ("att-empty-rcpt", &empty_proxy_req, ControlPoint::Hook),
            ] {
                let out = EngineOutcome {
                    verdict: WireVerdict::Allow,
                    rule_id: String::new(),
                    reason: "ok".into(),
                    labels: Vec::new(),
                    floor_fallback: false,
                    degraded_reason: String::new(),
                    consumed_grant_ids: Vec::new(),
                    authored_records: Vec::new(),
                    approval: None,
                    approval_denied: false,
                };
                let (verdict, _spent) = commit_outcome_and_queue(
                    &mut guard,
                    attempt_id,
                    req,
                    out,
                    now,
                    caller.clone(),
                    DecisionOrigin::SupervisedProxy,
                    None,
                )
                .expect("commit unmediated proxy outcome");
                let saved = guard
                    .recent_receipts
                    .iter()
                    .find(|r| r.receipt_id == verdict.receipt_id)
                    .expect("saved receipt");
                assert_eq!(saved.control_point, expected_cp);
                assert_ne!(saved.control_point, ControlPoint::Sandbox);
                assert_ne!(saved.control_point, ControlPoint::Proxy);
            }
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn effective_control_point_normalizes_unmediated_proxy_broker_gateway_through_decide_and_floor()
    {
        let state = engine_loss_state("effective-cp", true, Vec::new());
        let caller = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let now = now_wall_checked().expect("wall time");
        let make_payload = |cp: ControlPoint, prov: ProvenanceSource, session_id: &str| {
            serde_json::to_vec(&grdr_model::ActionAttempt {
                id: format!("att-{session_id}"),
                session_id: session_id.to_owned(),
                agent_name: "codex".to_owned(),
                action_class: grdr_model::ActionClass::Exec,
                control_point: cp,
                target: "echo ok".to_owned(),
                timestamp: now,
                provenance: prov,
                ..Default::default()
            })
            .expect("serialize attempt")
        };

        let cases = [
            (
                "req-proxy-mediated",
                "sess-proxy-mediated",
                WireControlPoint::Proxy,
                DecisionOrigin::SupervisedProxy,
                make_payload(
                    ControlPoint::Proxy,
                    ProvenanceSource::Mediated,
                    "sess-proxy-mediated",
                ),
                WireControlPoint::Proxy,
                ControlPoint::Proxy,
            ),
            (
                "req-broker-mediated",
                "sess-broker-mediated",
                WireControlPoint::McpBroker,
                DecisionOrigin::SupervisedProxy,
                make_payload(
                    ControlPoint::McpBroker,
                    ProvenanceSource::Mediated,
                    "sess-broker-mediated",
                ),
                WireControlPoint::McpBroker,
                ControlPoint::McpBroker,
            ),
            (
                "req-gateway-mediated",
                "sess-gateway-mediated",
                WireControlPoint::Gateway,
                DecisionOrigin::SupervisedProxy,
                make_payload(
                    ControlPoint::Gateway,
                    ProvenanceSource::Mediated,
                    "sess-gateway-mediated",
                ),
                WireControlPoint::Gateway,
                ControlPoint::Gateway,
            ),
            (
                "req-proxy-claimed",
                "sess-proxy-claimed",
                WireControlPoint::Proxy,
                DecisionOrigin::SupervisedProxy,
                make_payload(
                    ControlPoint::Proxy,
                    ProvenanceSource::Claimed,
                    "sess-proxy-claimed",
                ),
                WireControlPoint::Connector,
                ControlPoint::Connector,
            ),
            (
                "req-broker-claimed",
                "sess-broker-claimed",
                WireControlPoint::McpBroker,
                DecisionOrigin::Interactive,
                make_payload(
                    ControlPoint::McpBroker,
                    ProvenanceSource::Claimed,
                    "sess-broker-claimed",
                ),
                WireControlPoint::Connector,
                ControlPoint::Connector,
            ),
            (
                "req-proxy-empty",
                "sess-proxy-empty",
                WireControlPoint::Proxy,
                DecisionOrigin::SupervisedProxy,
                Vec::new(),
                WireControlPoint::Hook,
                ControlPoint::Hook,
            ),
            (
                "req-gateway-unverified",
                "sess-gateway-unverified",
                WireControlPoint::Gateway,
                DecisionOrigin::Interactive,
                make_payload(
                    ControlPoint::Gateway,
                    ProvenanceSource::Unverified,
                    "sess-gateway-unverified",
                ),
                WireControlPoint::Hook,
                ControlPoint::Hook,
            ),
        ];

        for (req_id, session_id, wire_cp, origin, raw_payload, expected_wire, expected_model) in
            cases
        {
            let frame = DecideRequestFrame {
                request_id: req_id.to_owned(),
                session_id: session_id.to_owned(),
                agent: "codex".to_owned(),
                control_point: wire_cp as i32,
                action_class: WireActionClass::Exec as i32,
                target: "echo ok".to_owned(),
                command_line: "echo ok".to_owned(),
                raw_payload,
                ..Default::default()
            };
            assert_eq!(
                effective_control_point(origin, &frame),
                expected_wire,
                "{req_id}"
            );
            assert_eq!(
                effective_model_control_point(origin, &frame),
                expected_model,
                "{req_id}"
            );
            let verdict = state
                .decide_request_with_origin(&frame, Some(&caller), origin, None)
                .expect("decide_request_with_origin");
            assert!(verdict.floor_fallback, "{req_id}");
            assert_eq!(verdict.verdict, WireVerdict::Block as i32, "{req_id}");
            assert_eq!(
                verdict.rule_id, "system.engine-unavailable.exec",
                "{req_id}"
            );

            let guard = state.inner.lock().expect("lock daemon state");
            let saved = guard
                .recent_receipts
                .iter()
                .find(|r| r.receipt_id == verdict.receipt_id)
                .expect("saved WAL receipt");
            assert_eq!(saved.control_point, expected_model, "{req_id}");
            assert_ne!(saved.control_point, ControlPoint::Sandbox, "{req_id}");
        }
    }

    #[test]
    fn interactive_mediated_broker_and_gateway_payloads_cannot_reach_mediated_control_or_provenance()
     {
        let state = engine_loss_state("interactive-mediated-boundary", true, Vec::new());
        let caller = CallerPrincipal {
            uid: Some(1000),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let now = now_wall_checked().expect("wall time");
        let make_mediated_frame = |req_id: &str, session_id: &str, wire_cp: WireControlPoint| {
            let model_cp = wire_cp.to_model().expect("model control point");
            let attempt = grdr_model::ActionAttempt {
                id: format!("att-{req_id}"),
                session_id: session_id.to_owned(),
                agent_name: "codex".to_owned(),
                action_class: grdr_model::ActionClass::Exec,
                control_point: model_cp,
                target: "echo ok".to_owned(),
                timestamp: now,
                provenance: ProvenanceSource::Mediated,
                attributes: BTreeMap::from([
                    ("cloud.verified".into(), "true".into()),
                    ("tenant.verified".into(), "true".into()),
                ]),
                ..Default::default()
            };
            DecideRequestFrame {
                request_id: req_id.to_owned(),
                session_id: session_id.to_owned(),
                agent: "codex".to_owned(),
                control_point: wire_cp as i32,
                action_class: WireActionClass::Exec as i32,
                target: "echo ok".to_owned(),
                command_line: "echo ok".to_owned(),
                raw_payload: serde_json::to_vec(&attempt).expect("serialize mediated attempt"),
                ..Default::default()
            }
        };

        for (label, wire_cp, model_cp) in [
            (
                "mcp-broker",
                WireControlPoint::McpBroker,
                ControlPoint::McpBroker,
            ),
            ("gateway", WireControlPoint::Gateway, ControlPoint::Gateway),
        ] {
            let req = make_mediated_frame(
                &format!("req-int-{label}"),
                &format!("sess-int-{label}"),
                wire_cp,
            );

            assert!(
                !proxy_payload_is_mediated(DecisionOrigin::Interactive, &req),
                "{label}: Interactive must never satisfy proxy_payload_is_mediated"
            );
            assert_eq!(
                effective_control_point(DecisionOrigin::Interactive, &req),
                WireControlPoint::Hook,
                "{label}: Interactive mediated payload must normalize to Hook"
            );
            assert_eq!(
                effective_model_control_point(DecisionOrigin::Interactive, &req),
                ControlPoint::Hook,
                "{label}: Interactive mediated payload model control point must be Hook"
            );
            let interactive_prov =
                verified_provenance_for_request(DecisionOrigin::Interactive, &req);
            assert_eq!(
                interactive_prov,
                ProvenanceSource::Unverified,
                "{label}: Interactive cannot reach Mediated provenance"
            );
            assert!(
                interactive_prov.evidence_grade() < ProvenanceSource::Mediated.evidence_grade(),
                "{label}: Interactive evidence_grade must stay below Mediated (2)"
            );
            assert!(extract_trusted_proxy_attributes(&req, DecisionOrigin::Interactive).is_empty());

            let int_fwd = build_engine_forward_frame(
                format!("fwd-int-{label}"),
                format!("att-int-{label}"),
                &req,
                DecisionOrigin::Interactive,
                1,
                "dev-test".to_owned(),
                Vec::new(),
            );
            assert_eq!(int_fwd.control_point, WireControlPoint::Hook as i32);
            assert_eq!(int_fwd.provenance, WireProvenanceSource::Unverified as i32);
            assert!(int_fwd.attributes.is_empty());

            let int_err = state
                .decide_request(&req, Some(&caller))
                .expect_err("unverified interactive mediated McpBroker/Gateway must be rejected");
            assert!(
                int_err.starts_with("GRDR-DAEM-0004"),
                "{label}: expected GRDR-DAEM-0004, got: {int_err}"
            );

            assert!(proxy_payload_is_mediated(
                DecisionOrigin::SupervisedProxy,
                &req
            ));
            assert_eq!(
                effective_control_point(DecisionOrigin::SupervisedProxy, &req),
                wire_cp
            );
            assert_eq!(
                effective_model_control_point(DecisionOrigin::SupervisedProxy, &req),
                model_cp
            );
            assert_eq!(
                verified_provenance_for_request(DecisionOrigin::SupervisedProxy, &req),
                ProvenanceSource::Mediated
            );
            assert!(origin_may_spend_grants(
                DecisionOrigin::SupervisedProxy,
                &req
            ));

            let proxy_fwd = build_engine_forward_frame(
                format!("fwd-proxy-{label}"),
                format!("att-proxy-{label}"),
                &req,
                DecisionOrigin::SupervisedProxy,
                1,
                "dev-test".to_owned(),
                Vec::new(),
            );
            assert_eq!(proxy_fwd.control_point, wire_cp as i32);
            assert_eq!(proxy_fwd.provenance, WireProvenanceSource::Mediated as i32);

            let proxy_verdict = state
                .decide_request_with_origin(
                    &req,
                    Some(&caller),
                    DecisionOrigin::SupervisedProxy,
                    None,
                )
                .expect("supervised proxy McpBroker/Gateway evaluates");
            let guard = state.inner.lock().expect("lock daemon state");
            let proxy_receipt = guard
                .recent_receipts
                .iter()
                .find(|r| r.receipt_id == proxy_verdict.receipt_id)
                .expect("supervised proxy receipt");
            assert_eq!(proxy_receipt.control_point, model_cp);
            drop(guard);

            for sensor_origin in [
                DecisionOrigin::BuiltInSensor,
                DecisionOrigin::ExternalSensor,
            ] {
                assert!(!proxy_payload_is_mediated(sensor_origin, &req));
                assert_eq!(
                    effective_control_point(sensor_origin, &req),
                    WireControlPoint::Hook
                );
                assert!(!origin_may_spend_grants(sensor_origin, &req));
            }
        }

        let spoof_proxy =
            make_mediated_frame("req-int-proxy", "sess-int-proxy", WireControlPoint::Proxy);
        assert!(!proxy_payload_is_mediated(
            DecisionOrigin::Interactive,
            &spoof_proxy
        ));
        assert_eq!(
            effective_control_point(DecisionOrigin::Interactive, &spoof_proxy),
            WireControlPoint::Hook
        );
        assert_eq!(
            verified_provenance_for_request(DecisionOrigin::Interactive, &spoof_proxy),
            ProvenanceSource::Unverified
        );
        let err = state
            .decide_request(&spoof_proxy, Some(&caller))
            .expect_err("interactive Proxy control point must fail closed");
        assert!(err.contains("GRDR-DAEM-0022"), "{err}");

        let claimed_mcp_attempt = grdr_model::ActionAttempt {
            id: "att-mcp-claimed".into(),
            session_id: "sess-mcp-claimed".into(),
            agent_name: "grdr-mcp".into(),
            action_class: grdr_model::ActionClass::McpCall,
            control_point: ControlPoint::McpBroker,
            target: "srv/read_file".into(),
            timestamp: now,
            provenance: ProvenanceSource::Claimed,
            ..Default::default()
        };
        let claimed_mcp_req = DecideRequestFrame {
            request_id: "req-mcp-claimed".into(),
            session_id: "sess-mcp-claimed".into(),
            agent: "grdr-mcp".into(),
            control_point: WireControlPoint::McpBroker as i32,
            action_class: WireActionClass::McpCall as i32,
            target: "srv/read_file".into(),
            raw_payload: serde_json::to_vec(&claimed_mcp_attempt).expect("claimed mcp json"),
            ..Default::default()
        };
        assert_eq!(
            effective_control_point(DecisionOrigin::Interactive, &claimed_mcp_req),
            WireControlPoint::Connector
        );
        assert_eq!(
            verified_provenance_for_request(DecisionOrigin::Interactive, &claimed_mcp_req),
            ProvenanceSource::Claimed
        );
    }

    #[test]
    fn revoked_grant_claimed_after_ipc_fails_closed_without_burning_other_grants() {
        let base = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-r2-grant-{}", uuid::Uuid::now_v7().simple()));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .expect("init state");
        let now = now_wall_checked().expect("now");
        let active_id = "grant-active-once".to_owned();
        let revoked_id = "grant-revoked-once".to_owned();
        let mut guard = state.inner.lock().expect("lock state");
        let device_id = guard.device_id.clone();
        guard.grants.push(grdr_model::Grant {
            grant_id: active_id.clone(),
            rule_id: "rule.ask".to_owned(),
            session_id: "sess-r2".to_owned(),
            device_id: device_id.clone(),
            action_class: grdr_model::ActionClass::Exec,
            target_pattern: "echo ok".to_owned(),
            scope: grdr_model::GrantScope::Once,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: None,
            remaining_uses: Some(1),
            note: String::new(),
            key_id: None,
            signature: None,
        });
        guard.revoked_grant_ids.push_back(revoked_id.clone());

        let req = DecideRequestFrame {
            request_id: "req-r2".to_owned(),
            session_id: "sess-r2".to_owned(),
            agent: "claude-code".to_owned(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::Exec as i32,
            target: "echo ok".to_owned(),
            ..Default::default()
        };
        let out = crate::decision_outcome::EngineOutcome {
            verdict: WireVerdict::Allow,
            rule_id: "rule.ask".to_owned(),
            reason: "allowed by grant".to_owned(),
            labels: Vec::new(),
            floor_fallback: false,
            degraded_reason: String::new(),
            consumed_grant_ids: vec![active_id.clone(), revoked_id],
            authored_records: Vec::new(),
            approval: None,
            approval_denied: false,
        };
        let (frame, spent) = commit_outcome_and_queue(
            &mut guard,
            "att-r2",
            &req,
            out,
            now,
            default_principal(),
            DecisionOrigin::Interactive,
            None,
        )
        .expect("commit fails closed cleanly");
        assert_eq!(frame.verdict, WireVerdict::Block as i32);
        assert_eq!(frame.rule_id, "system.invalid-grant-claim");
        assert!(!spent);
        assert!(
            guard
                .grants
                .iter()
                .any(|g| g.grant_id == active_id && g.remaining_uses == Some(1)),
            "unrevoked sibling grant must not be burned"
        );

        // Duplicate IDs and expired grants must also fail closed without spending.
        let expired_id = "grant-expired-once".to_owned();
        let past = jiff::Timestamp::from_second(now.as_second().saturating_sub(120)).expect("past");
        let expired_at =
            jiff::Timestamp::from_second(now.as_second().saturating_sub(60)).expect("expired");
        guard.grants.push(grdr_model::Grant {
            grant_id: expired_id.clone(),
            rule_id: "rule.ask".to_owned(),
            session_id: "sess-r2".to_owned(),
            device_id,
            action_class: grdr_model::ActionClass::Exec,
            target_pattern: "echo ok".to_owned(),
            scope: grdr_model::GrantScope::Once,
            grade: ApprovalGrade::G1,
            granted_at: past,
            expires_at: Some(expired_at),
            remaining_uses: Some(1),
            note: String::new(),
            key_id: None,
            signature: None,
        });
        for bad_ids in [vec![active_id.clone(), active_id.clone()], vec![expired_id]] {
            let bad_out = crate::decision_outcome::EngineOutcome {
                verdict: WireVerdict::Allow,
                rule_id: "rule.ask".to_owned(),
                reason: "allowed by grant".to_owned(),
                labels: Vec::new(),
                floor_fallback: false,
                degraded_reason: String::new(),
                consumed_grant_ids: bad_ids,
                authored_records: Vec::new(),
                approval: None,
                approval_denied: false,
            };
            let (bad_frame, bad_spent) = commit_outcome_and_queue(
                &mut guard,
                "att-r3",
                &req,
                bad_out,
                now,
                default_principal(),
                DecisionOrigin::Interactive,
                None,
            )
            .expect("commit fails closed cleanly");
            assert_eq!(bad_frame.verdict, WireVerdict::Block as i32);
            assert_eq!(bad_frame.rule_id, "system.invalid-grant-claim");
            assert!(!bad_spent);
        }
        assert!(
            guard
                .grants
                .iter()
                .any(|g| g.grant_id == active_id && g.remaining_uses == Some(1)),
            "duplicate claim must not burn the active grant"
        );
        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn builtin_sensor_forwards_only_allowlisted_wsl_attributes_and_device_name() {
        let req = DecideRequestFrame {
            request_id: "req-wsl".into(),
            session_id: "sess-wsl".into(),
            agent: "claude".into(),
            control_point: WireControlPoint::Sensor as i32,
            action_class: WireActionClass::Exec as i32,
            target: "ls".into(),
            ..Default::default()
        };
        let mut attrs = std::collections::BTreeMap::new();
        attrs.insert("wsl.session_id".into(), "7".into());
        attrs.insert("wsl.vm_id".into(), "vm-a".into());
        attrs.insert("wsl.distro".into(), "Ubuntu".into());
        attrs.insert("evil.key".into(), "drop-me".into());
        let fallback = default_principal();

        let sensor_fwd = build_engine_forward_frame_with_lineage(
            "fwd-wsl".into(),
            "att-wsl".into(),
            &req,
            None,
            &fallback,
            &fallback,
            DecisionOrigin::BuiltInSensor,
            1,
            "dev-host".into(),
            Vec::new(),
            false,
            Some(&attrs),
            Some("win-host-1"),
        );
        assert_eq!(sensor_fwd.device_name, "win-host-1");
        assert_eq!(
            sensor_fwd
                .attributes
                .get("wsl.session_id")
                .map(String::as_str),
            Some("7")
        );
        assert_eq!(
            sensor_fwd.attributes.get("wsl.vm_id").map(String::as_str),
            Some("vm-a")
        );
        assert_eq!(
            sensor_fwd.attributes.get("wsl.distro").map(String::as_str),
            Some("Ubuntu")
        );
        assert!(!sensor_fwd.attributes.contains_key("evil.key"));

        let interactive_fwd = build_engine_forward_frame_with_lineage(
            "fwd-int".into(),
            "att-int".into(),
            &req,
            None,
            &fallback,
            &fallback,
            DecisionOrigin::Interactive,
            1,
            "dev-host".into(),
            Vec::new(),
            false,
            Some(&attrs),
            Some("win-host-1"),
        );
        assert!(interactive_fwd.device_name.is_empty());
        assert!(!interactive_fwd.attributes.contains_key("wsl.distro"));
    }
}
