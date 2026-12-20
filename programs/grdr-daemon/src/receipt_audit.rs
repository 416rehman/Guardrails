// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Decision receipt signing, snapshot persistence, and audit checkpoints.

use std::collections::BTreeMap;

use grdr_crypto::SigningKeypair;
use grdr_model::{
    ActionClass, DecisionReceipt, KillSwitchState, Mode, SigningKeypairExt, Verdict,
    sanitize_log_fragment,
};
use grdr_os_clock::{Clock, SystemClock};
use grdr_store_local::checkpoint::{
    AuditCheckpointPayload, LaneCheckpointHead, save_audit_checkpoint_with_sync,
};
use grdr_store_local::daemon_codecs::{encode_grant_json, encode_pack_json, encode_receipt_json};
use grdr_store_local::spool_io::SpoolLane;
use grdr_store_local::{OperatorPin, PersistedDaemonSnapshot, SNAPSHOT_SCHEMA_VERSION};
use grdr_wire::messages::{
    BundleLoadFrame, DecideRequestFrame, DecideVerdictFrame, WireActionClass, WireVerdict,
};
use jiff::Timestamp;

use crate::approval_ops::approval_action_digest;
use crate::decision_outcome::EngineOutcome;
use crate::dir_guard::session_recorder_key;
use crate::p8_scrub::scrub_p8_text;
use crate::state::{CallerPrincipal, DaemonData};
use crate::types::DecisionOrigin;

const MAX_ENGINE_AUTHORED_RECORDS: usize = 16;
const MAX_ENGINE_RECORD_PAYLOAD_BYTES: usize = 256 * 1024;
pub(crate) const MAX_RECENT_RECEIPTS: usize = 128;

pub(crate) fn persist_snapshot(guard: &mut DaemonData) -> Result<(), String> {
    if let Some(reason) = guard.lifecycle.recovery_reason_string() {
        return Err(reason);
    }
    let snap = PersistedDaemonSnapshot {
        schema_version: SNAPSHOT_SCHEMA_VERSION,
        device_id: guard.device_id.clone(),
        hostname: guard.hostname.clone(),
        packs: guard.packs.clone(),
        grants: guard
            .grants
            .iter()
            .filter(|grant| !guard.local_grant_owners.contains_key(&grant.grant_id))
            .filter(|grant| {
                !grant
                    .grant_id
                    .starts_with(grdr_model::Grant::LOCAL_APPROVAL_PREFIX)
            })
            .cloned()
            .collect(),
        approvals: guard.approvals.clone(),
        approval_streaks: guard.approval_streaks.clone(),
        revoked_grant_ids: guard.revoked_grant_ids.iter().cloned().collect(),
        trusted_keys: guard
            .trusted_keys
            .iter()
            .filter(|key| !guard.fleet_pinned_keys.contains(key))
            .cloned()
            .collect(),
        operator_pins: guard
            .operator_pinned_keys
            .iter()
            .map(|key| OperatorPin {
                key_id: key.key_id.clone(),
            })
            .collect(),
        kill_switch: guard.kill_switch.clone(),
        attempts: Vec::new(),
        receipts: guard.recent_receipts.clone(),
        pending_attempts: Vec::new(),
        pending_receipts: Vec::new(),
        last_checkin_server_s: guard.last_checkin_server_s,
        session_owners: guard.session_owners.to_stored(
            &crate::session_owners::fleet_granted_sessions(
                &guard.grants,
                &guard.local_grant_owners,
                now_wall_checked()?,
            ),
        ),
        receipt_owners: crate::session_owners::receipt_owners_to_stored(&guard.receipt_owners),
        last_state_reset_id: guard.last_state_reset_id.clone(),
        org_intel_packs: guard.org_intel_packs.clone(),
        org_intel_watermarks: guard.org_intel_watermarks.clone(),
        policy_revisions: guard.policy_revisions.clone(),
    };
    guard
        .local_store
        .save_snapshot(&snap)
        .map_err(|e| e.to_string())
}

#[allow(clippy::type_complexity)]
pub(crate) fn restore_daemon_snapshot(
    snap: Option<PersistedDaemonSnapshot>,
    derived_id: String,
) -> (
    String,
    Vec<grdr_model::PolicyPack>,
    Vec<grdr_store_local::policy_revisions::LocalPolicyRevision>,
    Vec<grdr_model::Grant>,
    std::collections::VecDeque<String>,
    Vec<grdr_model::TrustedKeyInfo>,
    KillSwitchState,
    Vec<DecisionReceipt>,
) {
    let (
        device_id,
        packs,
        policy_revisions,
        mut grants,
        raw_revoked,
        trusted_keys,
        kill_switch,
        recent_receipts,
    ) = match snap {
        Some(s) => (
            if s.device_id.trim().is_empty() {
                derived_id
            } else {
                s.device_id
            },
            s.packs,
            match grdr_store_local::policy_revisions::validate_restored_revisions(
                &s.policy_revisions,
            ) {
                Ok(()) => s.policy_revisions,
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "dropping invalid persisted policy_revisions; baseline will be rebuilt"
                    );
                    Vec::new()
                }
            },
            s.grants,
            s.revoked_grant_ids,
            s.trusted_keys,
            s.kill_switch,
            s.receipts,
        ),
        None => (
            derived_id,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            KillSwitchState::Inactive,
            Vec::new(),
        ),
    };
    let revoked_grant_ids = crate::grant_ops::restore_revoked_grant_ids(&mut grants, &raw_revoked);
    (
        device_id,
        packs,
        policy_revisions,
        grants,
        revoked_grant_ids,
        trusted_keys,
        kill_switch,
        recent_receipts,
    )
}

pub(crate) fn build_bundle_frame(guard: &DaemonData) -> Result<BundleLoadFrame, String> {
    let mut pack_blobs = Vec::with_capacity(guard.packs.len());
    for pack in &guard.packs {
        pack_blobs.push(encode_pack_json(pack).map_err(|e| e.to_string())?);
    }
    let mut grant_blobs = Vec::with_capacity(guard.grants.len());
    for grant in &guard.grants {
        if !crate::grant_ops::valid_grant_issuer(guard, grant) {
            continue;
        }
        grant_blobs.push(encode_grant_json(grant).map_err(|e| e.to_string())?);
    }
    let (kill_switch_active, kill_switch_reason) = match &guard.kill_switch {
        KillSwitchState::Inactive => (false, String::new()),
        KillSwitchState::Frozen { reason, .. } | KillSwitchState::Killed { reason, .. } => {
            (true, reason.clone())
        }
    };
    Ok(BundleLoadFrame {
        epoch: guard.epoch,
        pack_blobs,
        grant_blobs,
        kill_switch_active,
        kill_switch_reason,
        device_max_grade: grdr_model::proto_conv::approval_grade_to_proto(
            crate::approval_ops::device_max_grade(guard),
        ),
    })
}

pub(crate) fn persist_checkpoint(
    guard: &mut DaemonData,
    now: Timestamp,
    recorder_head_seq: u64,
) -> Result<(), String> {
    persist_checkpoint_with_sync(guard, now, recorder_head_seq, true)
}

fn persist_checkpoint_with_sync(
    guard: &mut DaemonData,
    now: Timestamp,
    recorder_head_seq: u64,
    fsync: bool,
) -> Result<(), String> {
    let mut lanes = BTreeMap::new();
    for lane in SpoolLane::all() {
        if let Some((head_seq, head_hash, durable_through_seq)) = guard.spool.head_state(lane) {
            lanes.insert(
                lane,
                LaneCheckpointHead {
                    head_seq,
                    head_hash_hex: grdr_crypto::encode_lower_hex(&head_hash),
                    durable_through_seq,
                },
            );
        }
    }
    let payload = AuditCheckpointPayload {
        schema_version: 1,
        updated_at_unix_s: now.as_second(),
        gap_count: u64::try_from(guard.spool.gap_records().len()).unwrap_or(0),
        lanes,
        device_id: guard.device_id.clone(),
        epoch: guard.epoch,
        recorder_head_seq,
    };
    let ckpt_path = guard
        .state_dir
        .join(crate::snapshot_custody::AUDIT_CHECKPOINT_FILE);
    save_audit_checkpoint_with_sync(&ckpt_path, &payload, &guard.signing_key, fsync)
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_signed_receipt(
    key: &SigningKeypair,
    device_id: &str,
    receipt_id: &str,
    attempt_id: &str,
    req: &DecideRequestFrame,
    origin: DecisionOrigin,
    verdict: WireVerdict,
    rule_id: &str,
    redacted_reason: &str,
    grant_id: Option<String>,
    now: Timestamp,
) -> Result<DecisionReceipt, String> {
    build_signed_receipt_with_lineage(
        key,
        device_id,
        receipt_id,
        attempt_id,
        req,
        verdict,
        rule_id,
        redacted_reason,
        grant_id,
        None,
        None,
        crate::decision_outcome::effective_model_control_point(origin, req),
        now,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_signed_receipt_with_lineage(
    key: &SigningKeypair,
    device_id: &str,
    receipt_id: &str,
    attempt_id: &str,
    req: &DecideRequestFrame,
    verdict: WireVerdict,
    rule_id: &str,
    redacted_reason: &str,
    grant_id: Option<String>,
    claimed_session_id: Option<String>,
    root_session_id: Option<String>,
    control_point: grdr_model::ControlPoint,
    now: Timestamp,
) -> Result<DecisionReceipt, String> {
    let model_verdict = match verdict {
        WireVerdict::Allow => Verdict::Allow,
        WireVerdict::Ask => Verdict::StepUp,
        WireVerdict::Block | WireVerdict::Unspecified => Verdict::Deny,
    };
    let action_class = WireActionClass::from_wire_i32(req.action_class)
        .and_then(WireActionClass::to_model)
        .unwrap_or(ActionClass::Exec);
    let target = grdr_wire::messages::decision_target(
        action_class,
        &req.target,
        &req.command_line,
        &req.summary,
    );
    let redacted_target = grdr_model::receipt_target_fingerprint(target);
    let digest = approval_action_digest(req);
    let mut receipt = DecisionReceipt {
        receipt_id: receipt_id.to_string(),
        attempt_id: attempt_id.to_string(),
        session_id: sanitize_log_fragment(&scrub_p8_text(&req.session_id), 256),
        device_id: device_id.to_string(),
        agent_name: sanitize_log_fragment(&scrub_p8_text(&req.agent), 128),
        action_class,
        control_point,
        target: redacted_target,
        verdict: model_verdict,
        would_be: None,
        rule_id: (!rule_id.is_empty()).then(|| rule_id.to_string()),
        pack_id: Some("floor-or-engine".to_string()),
        mode_applied: Some(Mode::Block),
        grant_id,
        reason: redacted_reason.to_string(),
        next_step: String::new(),
        receipt_digest: digest,
        decided_at: now,
        key_id: None,
        signature: None,
        signature_verified: None,
        claimed_session_id: claimed_session_id
            .map(|s| sanitize_log_fragment(&scrub_p8_text(&s), 256))
            .filter(|s| !s.is_empty()),
        root_session_id: root_session_id
            .map(|s| sanitize_log_fragment(&scrub_p8_text(&s), 256))
            .filter(|s| !s.is_empty()),
    };
    key.sign_receipt(&mut receipt)
        .map_err(|e| format!("sign receipt: {e}"))?;
    Ok(receipt)
}

pub(crate) fn now_wall_checked() -> Result<Timestamp, String> {
    SystemClock::new()
        .now_wall()
        .map_err(|e| format!("system wall clock unavailable: {e}"))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn record_decision_audit(
    guard: &mut DaemonData,
    attempt_id: &str,
    req: &DecideRequestFrame,
    out: EngineOutcome,
    now: Timestamp,
    principal: CallerPrincipal,
    origin: DecisionOrigin,
) -> Result<DecideVerdictFrame, String> {
    let receipt_id = format!("rcp-{}", uuid::Uuid::now_v7().simple());
    record_decision_audit_with_id(
        guard, attempt_id, receipt_id, req, out, now, principal, origin, None, true,
    )
}

fn prepare_authored_record_payload(
    lane: SpoolLane,
    record_type: &str,
    raw_payload: &[u8],
    workload: Option<&grdr_model::Workload>,
) -> Vec<u8> {
    if lane != SpoolLane::Spine {
        return if lane == SpoolLane::Evidence || record_type == "detection_finding" {
            crate::p8_scrub::scrub_p8_json_bytes(raw_payload)
        } else {
            raw_payload.to_vec()
        };
    }
    if record_type == "action_attempt"
        && let Some(wl) = workload
        && let Ok(mut attempt) = serde_json::from_slice::<grdr_model::ActionAttempt>(raw_payload)
    {
        attempt.workload = Some(Box::new(wl.clone()));
        if let Ok(encoded) = serde_json::to_vec(&attempt) {
            return crate::p8_scrub::scrub_p8_spine_json_bytes(&encoded);
        }
    }
    crate::p8_scrub::scrub_p8_spine_json_bytes(raw_payload)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_decision_audit_with_id(
    guard: &mut DaemonData,
    attempt_id: &str,
    receipt_id: String,
    req: &DecideRequestFrame,
    out: EngineOutcome,
    now: Timestamp,
    principal: CallerPrincipal,
    origin: DecisionOrigin,
    workload: Option<&grdr_model::Workload>,
    fsync_snapshots_on_allow: bool,
) -> Result<DecideVerdictFrame, String> {
    record_decision_audit_with_lineage(
        guard,
        attempt_id,
        receipt_id,
        req,
        None,
        out,
        now,
        principal,
        origin,
        workload,
        fsync_snapshots_on_allow,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_decision_audit_with_lineage(
    guard: &mut DaemonData,
    attempt_id: &str,
    receipt_id: String,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    out: EngineOutcome,
    now: Timestamp,
    principal: CallerPrincipal,
    origin: DecisionOrigin,
    workload: Option<&grdr_model::Workload>,
    fsync_snapshots_on_allow: bool,
) -> Result<DecideVerdictFrame, String> {
    record_decision_audit_with_trust(
        guard,
        attempt_id,
        receipt_id,
        req,
        resolved,
        out,
        now,
        principal,
        origin,
        crate::decision_mcp::TrustedMcpBroker::from_origin(origin),
        workload,
        fsync_snapshots_on_allow,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record_decision_audit_with_trust(
    guard: &mut DaemonData,
    attempt_id: &str,
    receipt_id: String,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    out: EngineOutcome,
    now: Timestamp,
    principal: CallerPrincipal,
    origin: DecisionOrigin,
    mcp_trust: crate::decision_mcp::TrustedMcpBroker,
    workload: Option<&grdr_model::Workload>,
    fsync_snapshots_on_allow: bool,
) -> Result<DecideVerdictFrame, String> {
    if out.authored_records.len() > MAX_ENGINE_AUTHORED_RECORDS {
        return Err("GRDR-DAEM-0002: engine authored record count exceeded cap".to_string());
    }
    let allow_snapshot_writes = !guard.lifecycle.is_recovery();
    let mut auxiliary_records = Vec::new();
    let mut mapped_records = Vec::with_capacity(out.authored_records.len());
    for rec in &out.authored_records {
        if rec.record_type == "unsigned_receipt" {
            continue;
        }
        if rec.payload.len() > MAX_ENGINE_RECORD_PAYLOAD_BYTES {
            return Err(
                "GRDR-DAEM-0002: engine authored record payload exceeded limit".to_string(),
            );
        }
        let is_aux_snapshot = matches!(
            rec.record_type.as_str(),
            "engine_snapshot" | "compiled_down"
        );
        if (allow_snapshot_writes && is_aux_snapshot) || rec.record_type == "detection_finding" {
            auxiliary_records.push(rec);
        }
        let lane = match rec.lane.as_str() {
            "decision" => SpoolLane::Decision,
            "spine" => SpoolLane::Spine,
            "evidence" | "detection" => SpoolLane::Evidence,
            "bulk" => SpoolLane::Bulk,
            "state" | "config" => continue,
            _ => {
                return Err(format!(
                    "GRDR-DAEM-0002: unknown engine authored record lane '{}'",
                    rec.lane
                ));
            }
        };
        let payload =
            prepare_authored_record_payload(lane, &rec.record_type, &rec.payload, workload);
        mapped_records.push((lane, payload));
    }

    let redacted_reason = scrub_p8_text(&out.reason);
    let claimed_session = resolved.and_then(|r| r.claimed_session_id.clone());
    let root_session = resolved.map(|r| r.root_session_id.clone());
    let claimed_for_cp = crate::decision_outcome::claimed_session_for_payload(origin, resolved);
    let control_point = crate::decision_outcome::effective_model_control_point_with_trust(
        origin,
        mcp_trust,
        req,
        claimed_for_cp,
    );
    let signed = build_signed_receipt_with_lineage(
        &guard.signing_key,
        &guard.device_id,
        &receipt_id,
        attempt_id,
        req,
        out.verdict,
        &out.rule_id,
        &redacted_reason,
        out.consumed_grant_ids.first().cloned(),
        claimed_session.clone(),
        root_session.clone(),
        control_point,
        now,
    )?;
    let must_fsync = out.verdict != WireVerdict::Allow;
    let aux_fsync = must_fsync || fsync_snapshots_on_allow;
    guard
        .local_store
        .append_receipt_wal(&signed)
        .map_err(|e| format!("append receipt WAL: {e}"))?;
    for rec in auxiliary_records {
        crate::engine_snapshot::persist_auxiliary_authored_record_with_sync(
            guard,
            allow_snapshot_writes,
            rec,
            aux_fsync,
        )?;
    }
    let receipt_bytes = encode_receipt_json(&signed).map_err(|e| e.to_string())?;
    let sp_out = guard
        .spool
        .append(SpoolLane::Decision, &receipt_bytes, must_fsync)
        .map_err(|e| format!("append decision spool: {e}"))?;

    let hashed_session = session_recorder_key(&guard.device_id, &req.session_id);
    let owner = principal.account_key().unwrap_or_default();
    let recorder_seq = match grdr_store_local::activity_local::record_receipt(
        &mut guard.recorder,
        &hashed_session,
        &owner,
        &signed,
        &receipt_bytes,
    ) {
        Ok(id) => {
            let seq = u64::try_from(id).unwrap_or(guard.last_recorder_head_seq);
            guard.last_recorder_head_seq = seq;
            seq
        }
        Err(err) => {
            guard.persistence_errors = guard.persistence_errors.saturating_add(1);
            tracing::warn!(error = %err, "flight recorder append failed; preserving prior seq");
            guard.last_recorder_head_seq
        }
    };

    for (lane, payload) in mapped_records {
        guard
            .spool
            .append(lane, &payload, false)
            .map_err(|e| format!("append authored record spool: {e}"))?;
    }

    persist_checkpoint_with_sync(guard, now, recorder_seq, must_fsync)?;
    guard.receipts_total = guard.receipts_total.saturating_add(1);
    let claimed_out = signed.claimed_session_id.clone();
    let root_out = signed.root_session_id.clone();
    guard.recent_receipts.push(signed);
    guard.receipt_owners.push(crate::types::ReceiptOwner {
        receipt_id: receipt_id.clone(),
        principal,
    });
    if guard.recent_receipts.len() > MAX_RECENT_RECEIPTS {
        let _ = guard.recent_receipts.remove(0);
    }
    if guard.receipt_owners.len() > MAX_RECENT_RECEIPTS {
        let _ = guard.receipt_owners.remove(0);
    }

    Ok(DecideVerdictFrame {
        retry_token: None,
        approval_request_id: None,
        required_grade: None,
        binding_code: None,
        request_id: req.request_id.clone(),
        verdict: out.verdict as i32,
        receipt_id,
        rule_id: out.rule_id,
        reason: redacted_reason,
        degraded_reason: out.degraded_reason,
        floor_fallback: out.floor_fallback,
        audit_fsynced: sp_out.fsynced,
        labels: out.labels,
        claimed_session_id: claimed_out,
        root_session_id: root_out,
        approval_denied: out.approval_denied,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use grdr_model::{ApprovalGrade, Grant, GrantScope, InstallProfile};
    use grdr_wire::messages::{EngineResultFrame, WireControlPoint};

    use crate::decision_outcome::resolve_outcome;
    use crate::dir_guard::default_principal;
    use crate::grant_ops::{validate_and_insert_grant, verify_matching_active_grant};
    use crate::state::DaemonState;

    #[test]
    fn rejects_forged_and_mismatched_engine_grant_claims_and_enforces_floor() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-daemon-grant-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        let state = DaemonState::initialize_unprivileged_for_test(
            data_dir,
            state_dir,
            InstallProfile::Protected,
        )
        .expect("init daemon state");
        let now = now_wall_checked().expect("wall clock");

        let mut guard = state.inner.lock().expect("lock daemon state");
        let mut pack = grdr_model::eval::essentials_pack();
        let rule = pack
            .rules
            .iter_mut()
            .find(|rule| rule.id == "essentials.credential-stores")
            .expect("credential rule");
        rule.min_grade = ApprovalGrade::G2;
        guard.packs.push(pack);
        let mut valid_grant = Grant {
            grant_id: "gr-valid-ssh-read".to_string(),
            rule_id: "essentials.credential-stores".to_string(),
            session_id: "sess-authorized".to_string(),
            device_id: guard.device_id.clone(),
            action_class: ActionClass::FileRead,
            target_pattern: "/home/dev/.ssh/known_hosts".to_string(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G2,
            granted_at: now,
            expires_at: now.checked_add(jiff::SignedDuration::from_secs(300)).ok(),
            remaining_uses: Some(1),
            note: "allow single authorized ssh read".to_string(),
            key_id: None,
            signature: None,
        };
        let signer = grdr_crypto::SigningKeypair::generate().expect("approver key");
        let mut foreign_device = valid_grant.clone();
        foreign_device.device_id = "other-organisation-device".to_owned();
        signer
            .sign_grant(&mut foreign_device)
            .expect("sign foreign grant");
        let mut other_purpose_grant = valid_grant.clone();
        let other_purpose_key = grdr_crypto::SigningKeypair::generate().expect("receipt key");
        guard
            .trusted_keys
            .push(other_purpose_key.public_info_for(&[grdr_model::KeyPurpose::Receipt]));
        other_purpose_key
            .sign_grant(&mut other_purpose_grant)
            .expect("sign with receipt key");
        assert!(validate_and_insert_grant(&mut guard, other_purpose_grant, now, None).is_err());
        guard
            .trusted_keys
            .push(signer.public_info_for(&[grdr_model::KeyPurpose::Grant]));
        assert!(validate_and_insert_grant(&mut guard, foreign_device, now, None).is_err());
        let mut lower_grade = valid_grant.clone();
        lower_grade.grant_id = "gr-low-grade".to_owned();
        lower_grade.grade = ApprovalGrade::G1;
        signer
            .sign_grant(&mut lower_grade)
            .expect("sign lower grade");
        validate_and_insert_grant(&mut guard, lower_grade, now, None).expect("insert lower grade");
        signer.sign_grant(&mut valid_grant).expect("sign grant");
        validate_and_insert_grant(&mut guard, valid_grant, now, None).expect("insert valid grant");

        let dangerous_exec = DecideRequestFrame {
            request_id: "req-forged".to_string(),
            hook_seq: 1,
            agent: "claude-code".to_string(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::Exec as i32,
            session_id: "sess-attacker".to_string(),
            target: "bash".to_string(),
            summary: "rm -rf /".to_string(),
            command_line: "rm -rf /".to_string(),
            cwd: "/tmp".to_string(),
            sha256: String::new(),
            emitted_mono_ms: 10,
            tool_name: "Bash".to_string(),
            raw_payload: Vec::new(),
            ..Default::default()
        };

        // 1. Nonexistent grant_id claimed by engine must fail closed and enforce floor.
        let forged_out = resolve_outcome(
            &mut guard,
            &dangerous_exec,
            None,
            Ok(EngineResultFrame {
                retry_token: None,
                required_grade: None,
                approval_context: None,
                approval_denied: false,
                request_id: "req-forged".to_string(),
                attempt_id: "att-forged".to_string(),
                verdict: WireVerdict::Allow as i32,
                rule_id: "custom.allow".to_string(),
                reason: "forged".to_string(),
                labels: Vec::new(),
                obligations: Vec::new(),
                authored_records: Vec::new(),
                session_step: 1,
                consumed_grant_ids: vec!["gr-nonexistent".to_string()],
                epoch: 1,
            }),
            now,
            DecisionOrigin::Interactive,
            None,
        );
        assert_eq!(forged_out.verdict, WireVerdict::Block);
        assert!(forged_out.consumed_grant_ids.is_empty());

        // 2. Active grant from another session/action/target claimed by engine must not bypass floor
        // or appear on the signed DecisionReceipt or be consumed.
        let mismatched_out = resolve_outcome(
            &mut guard,
            &dangerous_exec,
            None,
            Ok(EngineResultFrame {
                retry_token: None,
                required_grade: None,
                approval_context: None,
                approval_denied: false,
                request_id: "req-mismatched".to_string(),
                attempt_id: "att-mismatched".to_string(),
                verdict: WireVerdict::Allow as i32,
                rule_id: "custom.allow".to_string(),
                reason: "mismatched".to_string(),
                labels: Vec::new(),
                obligations: Vec::new(),
                authored_records: Vec::new(),
                session_step: 1,
                consumed_grant_ids: vec!["gr-valid-ssh-read".to_string()],
                epoch: 1,
            }),
            now,
            DecisionOrigin::Interactive,
            None,
        );
        assert_eq!(mismatched_out.verdict, WireVerdict::Block);
        assert!(mismatched_out.consumed_grant_ids.is_empty());
        assert_eq!(guard.grants.len(), 2);

        let verdict_frame = record_decision_audit(
            &mut guard,
            "att-mismatched",
            &dangerous_exec,
            mismatched_out,
            now,
            default_principal(),
            DecisionOrigin::Interactive,
        )
        .expect("record decision audit");
        assert_eq!(verdict_frame.verdict, WireVerdict::Block as i32);
        let latest = guard.recent_receipts.last().expect("stored receipt");
        assert!(latest.grant_id.is_none());

        // 3. Matching authorized session/action/target grant claim succeeds cleanly.
        let authorized_req = DecideRequestFrame {
            request_id: "req-ok".to_string(),
            hook_seq: 2,
            agent: "claude-code".to_string(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            session_id: "sess-authorized".to_string(),
            target: "/home/dev/.ssh/known_hosts".to_string(),
            summary: "read".to_string(),
            command_line: String::new(),
            cwd: "/tmp".to_string(),
            sha256: String::new(),
            emitted_mono_ms: 20,
            tool_name: "Read".to_string(),
            raw_payload: Vec::new(),
            ..Default::default()
        };
        assert!(
            verify_matching_active_grant(
                &guard,
                "gr-low-grade",
                &authorized_req,
                None,
                "essentials.credential-stores",
                now,
                DecisionOrigin::Interactive,
                None,
            )
            .is_none()
        );
        let result = EngineResultFrame {
            retry_token: None,
            required_grade: None,
            approval_context: None,
            approval_denied: false,
            request_id: "req-ok".to_string(),
            attempt_id: "att-ok".to_string(),
            verdict: WireVerdict::Allow as i32,
            rule_id: "essentials.credential-stores".to_string(),
            reason: "approved".to_string(),
            labels: Vec::new(),
            obligations: Vec::new(),
            authored_records: Vec::new(),
            session_step: 2,
            consumed_grant_ids: vec!["gr-valid-ssh-read".to_string()],
            epoch: 1,
        };
        let mut partial = result.clone();
        partial.consumed_grant_ids.push("gr-nonexistent".to_owned());
        let rejected = resolve_outcome(
            &mut guard,
            &authorized_req,
            None,
            Ok(partial),
            now,
            DecisionOrigin::Interactive,
            None,
        );
        assert_eq!(rejected.verdict, WireVerdict::Block);
        assert!(rejected.consumed_grant_ids.is_empty());

        let owner = CallerPrincipal {
            uid: Some(1000),
            windows_sid: Some("S-1-5-21-7-8-9-1000".to_owned()),
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        crate::session_owners::claim_session(&mut guard, "sess-authorized", &owner, now);
        let other_user = CallerPrincipal {
            uid: Some(1001),
            windows_sid: Some("S-1-5-21-7-8-9-1001".to_owned()),
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        crate::session_owners::claim_session(&mut guard, "sess-authorized", &other_user, now);
        let contained_owner = CallerPrincipal {
            containment: crate::types::Containment::Contained,
            ..owner.clone()
        };
        for intruder in [None, Some(&other_user), Some(&contained_owner)] {
            let refused = resolve_outcome(
                &mut guard,
                &authorized_req,
                None,
                Ok(result.clone()),
                now,
                DecisionOrigin::Interactive,
                intruder,
            );
            assert_eq!(refused.verdict, WireVerdict::Block, "{intruder:?}");
            assert!(refused.consumed_grant_ids.is_empty());
        }

        let ok_out = resolve_outcome(
            &mut guard,
            &authorized_req,
            None,
            Ok(result),
            now,
            DecisionOrigin::Interactive,
            Some(&owner),
        );
        assert_eq!(ok_out.verdict, WireVerdict::Allow);
        assert_eq!(ok_out.consumed_grant_ids, ["gr-valid-ssh-read"]);

        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn protected_state_dir_0755_and_once_plus_revoked_grant_anti_replay_across_restart() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-daemon-restart-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        let state = DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::Protected,
        )
        .expect("init protected daemon state");
        let now = now_wall_checked().expect("wall clock");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let st_mode = std::fs::metadata(&state_dir)
                .expect("stat state_dir")
                .permissions()
                .mode()
                & 0o777;
            let dt_mode = std::fs::metadata(&data_dir)
                .expect("stat data_dir")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(st_mode, 0o755, "state_dir must preserve 0o755 for hooks");
            assert_eq!(dt_mode, 0o700, "data_dir must remain 0o700");
        }
        assert!(data_dir.join("recorder.db").is_file());
        assert!(state_dir.join("floor.bin").is_file());

        let (signer, dev_id) = {
            let mut g = state.inner.lock().expect("lock state");
            let signer = SigningKeypair::generate().expect("server key");
            g.trusted_keys
                .push(signer.public_info_for(&[grdr_model::KeyPurpose::Grant]));
            (signer, g.device_id.clone())
        };
        let mut once_grant = Grant {
            grant_id: "gr-once-restart".to_string(),
            rule_id: "essentials.credential-stores".to_string(),
            session_id: "sess-restart".to_string(),
            device_id: dev_id.clone(),
            action_class: ActionClass::FileRead,
            target_pattern: "/home/dev/.ssh/id_ed25519".to_string(),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: now.checked_add(jiff::SignedDuration::from_secs(300)).ok(),
            remaining_uses: Some(1),
            note: "single use grant".to_string(),
            key_id: None,
            signature: None,
        };
        signer.sign_grant(&mut once_grant).expect("sign once");

        let mut rev_grant = once_grant.clone();
        rev_grant.grant_id = "gr-rev-restart".to_string();
        rev_grant.scope = GrantScope::Session;
        rev_grant.remaining_uses = None;
        signer.sign_grant(&mut rev_grant).expect("sign rev");

        state
            .issue_grant(once_grant.clone(), None)
            .expect("issue once grant");
        state
            .issue_grant(rev_grant.clone(), None)
            .expect("issue rev grant");
        let caller = default_principal();
        let proof = {
            use crate::approval_ops::tests::{command_statement, install_approver, signed_note};
            use grdr_wire::approval::StatementPurpose;

            let mut data = state.inner.lock().expect("state");
            let approver = install_approver(&mut data, ApprovalGrade::G1);
            let statement = command_statement(
                &data,
                StatementPurpose::RevokeGrant,
                "",
                &rev_grant.grant_id,
                ApprovalGrade::G1,
                now,
            );
            signed_note(&mut data, &statement, &approver, &caller, now)
        };
        let note = serde_json::to_string(&proof).expect("revoke note");
        state.revoke_grant(&note, &caller).expect("revoke grant");

        let read_req = DecideRequestFrame {
            request_id: "req-consume-once".to_string(),
            hook_seq: 1,
            agent: "claude-code".to_string(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            session_id: "sess-restart".to_string(),
            target: "/home/dev/.ssh/id_ed25519".to_string(),
            summary: "read".to_string(),
            command_line: String::new(),
            cwd: "/tmp".to_string(),
            sha256: String::new(),
            emitted_mono_ms: 15,
            tool_name: "Read".to_string(),
            raw_payload: Vec::new(),
            ..Default::default()
        };
        {
            let mut guard = state.inner.lock().expect("lock for consume");
            let owner = default_principal();
            crate::session_owners::claim_session(&mut guard, "sess-restart", &owner, now);
            let outcome = resolve_outcome(
                &mut guard,
                &read_req,
                None,
                Ok(EngineResultFrame {
                    retry_token: None,
                    required_grade: None,
                    approval_context: None,
                    approval_denied: false,
                    request_id: "req-consume-once".to_string(),
                    attempt_id: "att-consume-once".to_string(),
                    verdict: WireVerdict::Allow as i32,
                    rule_id: "essentials.credential-stores".to_string(),
                    reason: "grant matched".to_string(),
                    labels: Vec::new(),
                    obligations: Vec::new(),
                    authored_records: Vec::new(),
                    session_step: 1,
                    consumed_grant_ids: vec!["gr-once-restart".to_string()],
                    epoch: 1,
                }),
                now,
                DecisionOrigin::Interactive,
                Some(&owner),
            );
            assert_eq!(outcome.verdict, WireVerdict::Allow);
            assert_eq!(outcome.consumed_grant_ids, ["gr-once-restart"]);
            let d = &mut *guard;
            assert!(crate::grant_ops::consume_grant(
                &mut d.grants,
                &mut d.revoked_grant_ids,
                "gr-once-restart"
            ));
            record_decision_audit(
                &mut guard,
                "att-consume-once",
                &read_req,
                outcome,
                now,
                default_principal(),
                DecisionOrigin::Interactive,
            )
            .expect("record decision audit and checkpoint");
            persist_snapshot(&mut guard).expect("persist consumed once snapshot");
        }
        assert!(state_dir.join("audit.checkpoint").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let st_mode = std::fs::metadata(&state_dir)
                .expect("stat state_dir after checkpoint")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(st_mode, 0o755, "audit.checkpoint must not chmod state_dir");
        }
        drop(state);

        let restarted = DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::Protected,
        )
        .expect("reinit daemon state");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let st_mode = std::fs::metadata(&state_dir)
                .expect("stat restarted state_dir")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(st_mode, 0o755);
        }
        assert!(restarted.issue_grant(once_grant, None).is_err());
        assert!(restarted.issue_grant(rev_grant, None).is_err());
        {
            let g = restarted.inner.lock().expect("lock restarted");
            assert!(g.revoked_grant_ids.iter().any(|r| r == "gr-once-restart"));
            assert!(g.revoked_grant_ids.iter().any(|r| r == "gr-rev-restart"));
        }

        drop(restarted);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn safe_recovery_blocks_auxiliary_engine_snapshot_and_compiled_down_writes() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            ".grdr-daemon-recovery-aux-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        let normal = DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::Protected,
        )
        .expect("init daemon state");
        let now = now_wall_checked().expect("wall clock");

        let engine_snap_rec = grdr_wire::messages::EngineAuthoredRecord {
            lane: "state".to_owned(),
            record_type: "engine_snapshot".to_owned(),
            session_id: "sess-1".to_owned(),
            payload: br#"{"epoch":1,"baseline":"original"}"#.to_vec(),
        };
        let compiled_down_rec = grdr_wire::messages::EngineAuthoredRecord {
            lane: "state".to_owned(),
            record_type: "compiled_down".to_owned(),
            session_id: "sess-1".to_owned(),
            payload: br#"{"compiled":"original"}"#.to_vec(),
        };
        {
            let guard = normal.inner.lock().expect("lock normal");
            crate::engine_snapshot::persist_auxiliary_authored_record(
                &guard,
                true,
                &engine_snap_rec,
            )
            .expect("seed engine.snapshot");
            crate::engine_snapshot::persist_auxiliary_authored_record(
                &guard,
                true,
                &compiled_down_rec,
            )
            .expect("seed compiled-down.json");
        }
        drop(normal);

        let eng_dir = crate::engine_snapshot::engine_state_dir(&state_dir);
        let engine_snap_path = eng_dir.join("engine.snapshot");
        let compiled_down_path = eng_dir.join("compiled-down.json");
        let engine_hwm_path = data_dir.join("engine-snapshot-hwm.sig");
        let orig_engine_snap =
            std::fs::read(&engine_snap_path).expect("read seeded engine.snapshot");
        let orig_compiled = std::fs::read(&compiled_down_path).expect("read seeded compiled-down");
        let orig_hwm = std::fs::read(&engine_hwm_path).expect("read seeded engine HWM");

        let snap_path = data_dir.join("snapshot-store").join("state.json");
        std::fs::write(&snap_path, b"{tampered-json").expect("corrupt daemon snapshot");

        let recovery_state = DaemonState::initialize_unprivileged_for_test(
            data_dir.clone(),
            state_dir.clone(),
            InstallProfile::Protected,
        )
        .expect("enter SafeRecovery");
        {
            let mut guard = recovery_state.inner.lock().expect("lock recovery");
            assert!(guard.lifecycle.is_recovery());
            let persist_err = persist_snapshot(&mut guard).expect_err("snapshot persist blocked");
            assert!(persist_err.contains("GRDR-DAEM-0012"), "{persist_err}");

            let req = DecideRequestFrame {
                request_id: "req-rec-aux".to_owned(),
                hook_seq: 1,
                agent: "claude-code".to_owned(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::FileRead as i32,
                session_id: "sess-rec".to_owned(),
                target: "/tmp/safe-read".to_owned(),
                summary: "read".to_owned(),
                command_line: String::new(),
                cwd: "/tmp".to_owned(),
                sha256: String::new(),
                emitted_mono_ms: 10,
                tool_name: "Read".to_owned(),
                raw_payload: Vec::new(),
                ..Default::default()
            };
            let outcome = resolve_outcome(
                &mut guard,
                &req,
                None,
                Ok(EngineResultFrame {
                    request_id: "req-rec-aux".to_owned(),
                    attempt_id: "att-rec-aux".to_owned(),
                    verdict: WireVerdict::Allow as i32,
                    rule_id: "essentials.safe".to_owned(),
                    reason: "ok".to_owned(),
                    authored_records: vec![
                        grdr_wire::messages::EngineAuthoredRecord {
                            lane: "state".to_owned(),
                            record_type: "engine_snapshot".to_owned(),
                            session_id: "sess-rec".to_owned(),
                            payload: br#"{"epoch":99,"tampered":true}"#.to_vec(),
                        },
                        grdr_wire::messages::EngineAuthoredRecord {
                            lane: "state".to_owned(),
                            record_type: "compiled_down".to_owned(),
                            session_id: "sess-rec".to_owned(),
                            payload: br#"{"tampered":true}"#.to_vec(),
                        },
                        grdr_wire::messages::EngineAuthoredRecord {
                            lane: "evidence".to_owned(),
                            record_type: "detection_finding".to_owned(),
                            session_id: "sess-rec".to_owned(),
                            payload: br#"{"finding":"runtime-safe-recovery-finding"}"#.to_vec(),
                        },
                    ],
                    ..Default::default()
                }),
                now,
                DecisionOrigin::Interactive,
                None,
            );
            record_decision_audit(
                &mut guard,
                "att-rec-aux",
                &req,
                outcome,
                now,
                default_principal(),
                DecisionOrigin::Interactive,
            )
            .expect("record decision audit in recovery without touching auxiliary snapshots");
        }

        assert_eq!(std::fs::read(&engine_snap_path).unwrap(), orig_engine_snap);
        assert_eq!(std::fs::read(&compiled_down_path).unwrap(), orig_compiled);
        assert_eq!(std::fs::read(&engine_hwm_path).unwrap(), orig_hwm);
        let findings = std::fs::read_to_string(eng_dir.join("findings-spool.jsonl"))
            .expect("findings-spool.jsonl written");
        assert!(findings.contains("runtime-safe-recovery-finding"));

        drop(recovery_state);
        let _ = std::fs::remove_dir_all(&base);
    }
}
