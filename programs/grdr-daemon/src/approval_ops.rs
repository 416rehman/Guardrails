// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::time::Instant;

use grdr_crypto::{fill_random, sha256_hex};
use grdr_model::{
    ActionClass, ApprovalGrade, ContainmentRecord, Grant, GrantScope, InstallProfile, holds_equal,
};
use grdr_store_local::daemon_codecs::decode_grant_json;
use grdr_wire::approval::{
    ApprovalStatement, FREEZE_TARGET, RELOAD_TARGET, RESUME_TARGET, SpecialActionClass,
    StatementPurpose, StepUpNote, VerifiedProof, special_action_class, verify_proof,
};
use grdr_wire::messages::{DecideRequestFrame, LocalRequestFrame, LocalResponseFrame, WireVerdict};
use jiff::Timestamp;

use crate::grant_ops::{fresh_grant_time, minimum_grade};
use crate::local_dispatch::{local_err, local_err_for_message, local_ok};
use crate::receipt_audit::now_wall_checked;
use crate::state::{CallerPrincipal, DaemonData, DaemonState, FleetEnrollment};

pub(crate) const MAX_APPROVAL_BYTES: usize = 8 * 1024;
const MAX_PENDING_APPROVALS: usize = 256;
const MAX_PENDING_PER_CALLER: usize = 32;
pub(crate) const INVALID_APPROVAL: &str = "GRDR-DAEM-0004: invalid or unavailable step-up approval";

#[derive(Clone)]
pub(crate) struct PendingApproval {
    statement: ApprovalStatement,
    caller: CallerPrincipal,
    expires_at_s: i64,
    expires_at_mono: Instant,
    not_before: Instant,
    containments: Option<Vec<ContainmentRecord>>,
}

pub(crate) fn approval_action_digest(req: &DecideRequestFrame) -> String {
    let mut hasher = grdr_crypto::Sha256Hasher::new();
    hasher.update(b"grdr.approval-action.v1\0");
    hasher.update(&req.action_class.to_be_bytes());
    hasher.update(&req.control_point.to_be_bytes());
    for field in [
        req.session_id.as_bytes(),
        req.agent.as_bytes(),
        req.tool_name.as_bytes(),
        req.target.as_bytes(),
        req.summary.as_bytes(),
        req.command_line.as_bytes(),
        req.cwd.as_bytes(),
        req.sha256.as_bytes(),
        &req.raw_payload,
    ] {
        let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
        hasher.update(&len.to_be_bytes());
        hasher.update(field);
    }
    hasher.finalize_hex()
}

pub(crate) fn available_step_up(guard: &DaemonData, rule_id: &str) -> WireVerdict {
    if !guard.approvers.is_empty()
        && minimum_grade(guard, rule_id).is_some_and(|grade| grade <= device_max_grade(guard))
    {
        WireVerdict::Ask
    } else {
        WireVerdict::Block
    }
}

pub(crate) fn device_max_grade(guard: &DaemonData) -> ApprovalGrade {
    match guard.install_profile {
        InstallProfile::User => ApprovalGrade::G0,
        InstallProfile::Protected => guard
            .approvers
            .iter()
            .map(|key| key.max_grade)
            .max()
            .unwrap_or(ApprovalGrade::G0),
    }
}

fn parse_note(raw: &str) -> Result<StepUpNote, String> {
    if raw.len() > MAX_APPROVAL_BYTES {
        return Err(INVALID_APPROVAL.to_owned());
    }
    serde_json::from_str(raw).map_err(|_| INVALID_APPROVAL.to_owned())
}

pub(crate) fn prepare_approval(
    guard: &mut DaemonData,
    payload: &[u8],
    caller: &CallerPrincipal,
    now: Timestamp,
) -> Result<Vec<u8>, String> {
    if payload.len() > MAX_APPROVAL_BYTES {
        return Err(INVALID_APPROVAL.to_owned());
    }
    let statement: ApprovalStatement =
        serde_json::from_slice(payload).map_err(|_| INVALID_APPROVAL.to_owned())?;
    if guard.approvers.is_empty()
        || (caller.uid.is_none() && caller.windows_sid.is_none())
        || (guard.install_profile == InstallProfile::Protected
            && caller.containment == crate::types::Containment::Contained)
        || statement.device_id != guard.device_id
        || statement.request_id.is_empty()
        || statement.action_digest.is_empty()
        || statement.grade > device_max_grade(guard)
        || !Timestamp::from_millisecond(
            i64::try_from(statement.issued_at_unix_ms).unwrap_or(i64::MAX),
        )
        .is_ok_and(|issued| fresh_grant_time(issued, now))
    {
        return Err(INVALID_APPROVAL.to_owned());
    }

    if statement.purpose != StatementPurpose::Grant
        && (statement.action_class != ActionClass::ConfigChange
            || statement.scope != GrantScope::Once
            || (guard.install_profile == InstallProfile::Protected
                && statement.grade < ApprovalGrade::G1)
            || statement.expires_at.is_some()
            || statement.remaining_uses.is_some()
            || !statement.receipt_id.is_empty())
    {
        return Err(INVALID_APPROVAL.to_owned());
    }

    let containments = match statement.purpose {
        StatementPurpose::Grant => {
            if !statement.receipt_id.is_empty()
                || statement.action_class != ActionClass::ConfigChange
                || statement.grade < ApprovalGrade::G2
                || statement.scope != GrantScope::Once
            {
                return Err(INVALID_APPROVAL.to_owned());
            }
            None
        }
        StatementPurpose::KillSwitch => {
            if special_action_class(&statement.rule_id) != Some(SpecialActionClass::KillSwitch)
                || !kill_switch_approval_allowed(guard, &statement)
            {
                return Err(INVALID_APPROVAL.to_owned());
            }
            Some(guard.containments.clone())
        }
        StatementPurpose::Reload => {
            if !statement.rule_id.is_empty() || statement.target_pattern != RELOAD_TARGET {
                return Err(INVALID_APPROVAL.to_owned());
            }
            None
        }
        StatementPurpose::RevokeGrant => {
            if !statement.rule_id.is_empty()
                || !crate::approvals::grant_visible(guard, &statement.target_pattern, caller)
                || !guard
                    .grants
                    .iter()
                    .any(|grant| grant.grant_id == statement.target_pattern)
            {
                return Err(INVALID_APPROVAL.to_owned());
            }
            None
        }
        StatementPurpose::JoinTeam => {
            if guard.fleet != FleetEnrollment::Unenrolled
                || special_action_class(&statement.rule_id) != Some(SpecialActionClass::JoinTeam)
                || statement.target_pattern.trim().is_empty()
                || statement.grade < ApprovalGrade::G2
            {
                return Err(INVALID_APPROVAL.to_owned());
            }
            None
        }
    };
    prepare_challenge(guard, statement, caller, now, containments)
}

pub(crate) fn prepare_challenge(
    guard: &mut DaemonData,
    mut statement: ApprovalStatement,
    caller: &CallerPrincipal,
    now: Timestamp,
    containments: Option<Vec<ContainmentRecord>>,
) -> Result<Vec<u8>, String> {
    let monotonic_now = Instant::now();
    guard.pending_approvals.retain(|entry| {
        let same_target = if statement.request_id.is_empty() {
            entry.statement.target_pattern == statement.target_pattern
        } else {
            entry.statement.request_id == statement.request_id
        };
        let same_pending = entry.caller.same_principal(caller)
            && entry.statement.purpose == statement.purpose
            && same_target;
        !same_pending
            && entry.expires_at_s > now.as_second()
            && entry.expires_at_mono > monotonic_now
    });
    while guard
        .pending_approvals
        .iter()
        .filter(|entry| entry.caller.same_principal(caller))
        .count()
        >= MAX_PENDING_PER_CALLER
    {
        if let Some(pos) = guard
            .pending_approvals
            .iter()
            .position(|entry| entry.caller.same_principal(caller))
        {
            guard.pending_approvals.remove(pos);
        } else {
            break;
        }
    }
    if guard.pending_approvals.len() >= MAX_PENDING_APPROVALS {
        return Err(INVALID_APPROVAL.to_owned());
    }
    let mut nonce = [0_u8; 32];
    fill_random(&mut nonce)
        .map_err(|_| "GRDR-DAEM-0002: cannot generate approval challenge".to_owned())?;
    statement.daemon_challenge = sha256_hex(&nonce);
    if statement.receipt_id.is_empty() {
        statement.receipt_id.clone_from(&statement.daemon_challenge);
    }
    let limits = grdr_wire::limits::embedded_limits()
        .map_err(|_| "GRDR-DAEM-0002: limits unavailable".to_owned())?;
    let delay = if statement.purpose == StatementPurpose::KillSwitch
        && statement.target_pattern == RESUME_TARGET
        && guard.install_profile == InstallProfile::User
        && guard.fleet == FleetEnrollment::Unenrolled
    {
        limits.user_widening_timelock_s
    } else {
        0
    };
    let not_before = monotonic_now
        .checked_add(std::time::Duration::from_secs(delay))
        .ok_or_else(|| INVALID_APPROVAL.to_owned())?;
    let lifetime = delay.saturating_add(limits.step_up_timeout_s);
    let expires_at_s = now
        .as_second()
        .saturating_add(i64::try_from(lifetime).unwrap_or(i64::MAX));
    let expires_at_mono = monotonic_now
        .checked_add(std::time::Duration::from_secs(lifetime))
        .ok_or_else(|| INVALID_APPROVAL.to_owned())?;
    let reply = serde_json::to_vec(&statement).map_err(|_| INVALID_APPROVAL.to_owned())?;
    guard.pending_approvals.push(PendingApproval {
        statement,
        caller: caller.clone(),
        expires_at_s,
        expires_at_mono,
        not_before,
        containments,
    });
    Ok(reply)
}

pub(crate) fn kill_switch_approval_allowed(
    guard: &DaemonData,
    statement: &ApprovalStatement,
) -> bool {
    let minimum = match (statement.target_pattern.as_str(), guard.install_profile) {
        (RESUME_TARGET, _) if guard.fleet == FleetEnrollment::Enrolled => return false,
        (RESUME_TARGET, InstallProfile::Protected) => ApprovalGrade::G2,
        (FREEZE_TARGET, InstallProfile::Protected) => ApprovalGrade::G1,
        (FREEZE_TARGET | RESUME_TARGET, InstallProfile::User) => ApprovalGrade::G0,
        _ => return false,
    };
    statement.grade >= minimum
}

pub(crate) fn accept_grant_proof(
    guard: &mut DaemonData,
    grant: &Grant,
    caller: &CallerPrincipal,
    now: Timestamp,
) -> Result<(), String> {
    let note = parse_note(&grant.note)?;
    let statement = ApprovalStatement::for_grant(grant, &note);
    accept_proof(
        guard,
        &note,
        StatementPurpose::Grant,
        caller,
        now,
        Some(&statement),
    )
    .map(|_| ())
}

pub(crate) fn accept_queued_proof(
    guard: &mut DaemonData,
    request_id: &str,
    answer: grdr_wire::approval_frames::QueuedApprovalProof,
    caller: &CallerPrincipal,
    now: Timestamp,
) -> Result<ApprovalStatement, String> {
    let statement = guard
        .pending_approvals
        .iter()
        .find(|entry| {
            entry.statement.request_id == request_id
                && entry.statement.daemon_challenge == answer.daemon_challenge
                && entry.caller.same_principal(caller)
        })
        .map(|entry| entry.statement.clone())
        .ok_or(INVALID_APPROVAL)?;
    let note = StepUpNote {
        summary: statement.summary.clone(),
        action_digest: statement.action_digest.clone(),
        receipt_id: statement.receipt_id.clone(),
        daemon_challenge: answer.daemon_challenge,
        statement: None,
        proof: Some(answer.proof),
    };
    accept_proof(
        guard,
        &note,
        StatementPurpose::Grant,
        caller,
        now,
        Some(&statement),
    )
}

pub(crate) fn grant_action_digest(grant: &Grant) -> Result<String, String> {
    Ok(parse_note(&grant.note)?.action_digest)
}

pub(crate) fn verify_enrolled_grant(
    guard: &DaemonData,
    grant: &Grant,
) -> Result<VerifiedProof, String> {
    let note = parse_note(&grant.note)?;
    let proof = note
        .proof
        .as_ref()
        .ok_or_else(|| INVALID_APPROVAL.to_owned())?;
    verify_proof(
        &ApprovalStatement::for_grant(grant, &note),
        proof,
        &guard.approvers,
    )
    .map_err(|_| INVALID_APPROVAL.to_owned())
}

pub(crate) fn accept_command_proof(
    guard: &mut DaemonData,
    raw: &str,
    purpose: StatementPurpose,
    caller: &CallerPrincipal,
    now: Timestamp,
) -> Result<ApprovalStatement, String> {
    let note = parse_note(raw)?;
    accept_proof(guard, &note, purpose, caller, now, None)
}

fn accept_proof(
    guard: &mut DaemonData,
    note: &StepUpNote,
    purpose: StatementPurpose,
    caller: &CallerPrincipal,
    now: Timestamp,
    grant_statement: Option<&ApprovalStatement>,
) -> Result<ApprovalStatement, String> {
    let proof = note
        .proof
        .as_ref()
        .ok_or_else(|| INVALID_APPROVAL.to_owned())?;
    let monotonic_now = Instant::now();
    let entry = guard
        .pending_approvals
        .iter()
        .position(|entry| {
            let statement = &entry.statement;
            entry.caller.same_principal(caller)
                && statement.purpose == purpose
                && note.daemon_challenge == statement.daemon_challenge
                && note.receipt_id == statement.receipt_id
                && note.action_digest == statement.action_digest
                && note.summary == statement.summary
                && grant_statement.is_none_or(|rebuilt| rebuilt == statement)
                && note
                    .statement
                    .as_ref()
                    .is_none_or(|claimed| claimed == statement)
                && entry.expires_at_s > now.as_second()
                && entry.not_before <= monotonic_now
                && entry.expires_at_mono > monotonic_now
                && entry
                    .containments
                    .as_ref()
                    .is_none_or(|old| holds_equal(old, &guard.containments))
        })
        .ok_or_else(|| INVALID_APPROVAL.to_owned())?;
    let statement = &guard
        .pending_approvals
        .get(entry)
        .ok_or_else(|| INVALID_APPROVAL.to_owned())?
        .statement;
    verify_proof(statement, proof, &guard.approvers).map_err(|_| INVALID_APPROVAL.to_owned())?;
    Ok(guard.pending_approvals.swap_remove(entry).statement)
}

pub(crate) fn accept_reload_proof(
    guard: &mut DaemonData,
    raw: &str,
    caller: &CallerPrincipal,
    now: Timestamp,
    privileged_caller: bool,
) -> Result<StatementPurpose, String> {
    let note = parse_note(raw)?;
    let purpose = match note.statement.as_ref().map(|statement| statement.purpose) {
        Some(StatementPurpose::JoinTeam) if guard.fleet == FleetEnrollment::Unenrolled => {
            StatementPurpose::JoinTeam
        }
        Some(StatementPurpose::Reload) if privileged_caller => StatementPurpose::Reload,
        _ => return Err(INVALID_APPROVAL.to_owned()),
    };
    accept_proof(guard, &note, purpose, caller, now, None)?;
    Ok(purpose)
}

pub(crate) fn invalidate_kill_switch_approvals(guard: &mut DaemonData) {
    guard
        .pending_approvals
        .retain(|approval| approval.statement.purpose != StatementPurpose::KillSwitch);
}

pub(crate) fn purge_grant_challenges(
    guard: &mut DaemonData,
    changed: &std::collections::BTreeSet<String>,
) {
    guard.pending_approvals.retain(|entry| {
        !(entry.statement.purpose == StatementPurpose::Grant
            && changed.contains(&entry.statement.rule_id))
    });
}

pub(crate) fn handle_prepare_approval(
    req: &LocalRequestFrame,
    state: &DaemonState,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    let Ok(mut guard) = state.inner.lock() else {
        return local_err(req, "GRDR-DAEM-0002", "state lock poisoned");
    };
    let result =
        now_wall_checked().and_then(|now| prepare_approval(&mut guard, &req.payload, caller, now));
    match result {
        Ok(payload) => local_ok(req, "approval-prepared", payload, None),
        Err(err) => approval_error(req, &err),
    }
}

fn approval_error(req: &LocalRequestFrame, err: &str) -> LocalResponseFrame {
    local_err_for_message(req, "GRDR-DAEM-0002", err)
}

pub(crate) fn handle_kill_switch(
    req: &LocalRequestFrame,
    state: &DaemonState,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    match state.set_kill_switch(&req.argument, caller) {
        Ok(active) => local_ok(
            req,
            if active {
                "kill-switch-active"
            } else {
                "kill-switch-cleared"
            },
            Vec::new(),
            Some(state.health_summary()),
        ),
        Err(err) => approval_error(req, &err),
    }
}

pub(crate) fn handle_revoke_grant(
    req: &LocalRequestFrame,
    state: &DaemonState,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    match state.revoke_grant(&req.argument, caller) {
        Ok(()) => local_ok(
            req,
            "grant-revoked",
            Vec::new(),
            Some(state.health_summary()),
        ),
        Err(err) => approval_error(req, &err),
    }
}

pub(crate) fn handle_issue_grant(
    req: &LocalRequestFrame,
    state: &DaemonState,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    let Ok(grant) = decode_grant_json(&req.payload) else {
        return local_err(req, "GRDR-DAEM-0004", "invalid Grant JSON payload");
    };
    let id = grant.grant_id.clone();
    let res = state.issue_grant(grant, Some(caller));
    match res {
        Ok(()) => local_ok(
            req,
            &format!("grant-issued:{id}"),
            Vec::new(),
            Some(state.health_summary()),
        ),
        Err(err) => approval_error(req, &err),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use grdr_crypto::approver_test_keys::TestApproverKey;
    use grdr_model::{KeyPurpose, SigningKeypairExt as _};
    use grdr_wire::approval::{EnrolledApprover, ProofAlgorithm, StepUpProof, VerificationMethod};

    fn test_local_freeze(device_id: &str, now: Timestamp) -> grdr_model::ContainmentRecord {
        let mut record = grdr_model::ContainmentRecord::freeze(
            "local-test".to_owned(),
            grdr_model::ContainmentOrigin::Local,
            (grdr_model::KillScope::Device, device_id.to_owned()),
            String::new(),
            now,
            Timestamp::MAX,
        );
        record.state = grdr_model::ContainmentState::InForce { enforced_at: now };
        record
    }

    use crate::grant_ops::{validate_and_insert_grant, verify_matching_active_grant};

    pub(crate) fn has_pending_challenge(
        guard: &DaemonData,
        caller: &CallerPrincipal,
        daemon_challenge: &str,
    ) -> bool {
        guard.pending_approvals.iter().any(|entry| {
            entry.caller.same_principal(caller)
                && entry.statement.daemon_challenge == daemon_challenge
        })
    }

    pub(crate) fn pending_count_for(guard: &DaemonData, caller: &CallerPrincipal) -> usize {
        guard
            .pending_approvals
            .iter()
            .filter(|entry| entry.caller.same_principal(caller))
            .count()
    }

    pub(crate) fn install_approver(
        guard: &mut DaemonData,
        max_grade: ApprovalGrade,
    ) -> TestApproverKey {
        let pair = TestApproverKey::generate_ecdsa().expect("approver key");
        guard.approvers = vec![EnrolledApprover {
            credential_id: "test-approver".to_owned(),
            algorithm: ProofAlgorithm::EcdsaP256Sha256,
            public_key: pair.public_key(),
            max_grade,
        }];
        guard.grant_signer = crate::grant_signer::LocalGrantSigner::open().expect("grant signer");
        pair
    }

    pub(crate) fn signed_note(
        guard: &mut DaemonData,
        statement: &ApprovalStatement,
        pair: &TestApproverKey,
        caller: &CallerPrincipal,
        now: Timestamp,
    ) -> StepUpNote {
        let payload = serde_json::to_vec(statement).expect("proposed statement");
        let bytes =
            if statement.purpose == StatementPurpose::Grant && !statement.receipt_id.is_empty() {
                assert!(prepare_approval(guard, &payload, caller, now).is_err());
                prepare_challenge(guard, statement.clone(), caller, now, None)
            } else {
                prepare_approval(guard, &payload, caller, now)
            }
            .expect("prepared statement");
        let prepared: ApprovalStatement = serde_json::from_slice(&bytes).expect("decode");
        let proof = StepUpProof {
            method: VerificationMethod::WindowsHello,
            algorithm: ProofAlgorithm::EcdsaP256Sha256,
            credential_id: "test-approver".to_owned(),
            signature_b64: pair
                .sign_b64(&prepared.challenge().expect("digest"))
                .expect("signature"),
        };
        StepUpNote {
            receipt_id: prepared.receipt_id.clone(),
            daemon_challenge: prepared.daemon_challenge.clone(),
            summary: prepared.summary.clone(),
            action_digest: prepared.action_digest.clone(),
            statement: Some(prepared),
            proof: Some(proof),
        }
    }

    pub(crate) fn command_statement(
        guard: &DaemonData,
        purpose: StatementPurpose,
        rule_id: &str,
        target: &str,
        grade: ApprovalGrade,
        now: Timestamp,
    ) -> ApprovalStatement {
        ApprovalStatement {
            purpose,
            device_id: guard.device_id.clone(),
            request_id: uuid::Uuid::now_v7().to_string(),
            receipt_id: String::new(),
            daemon_challenge: String::new(),
            rule_id: rule_id.to_owned(),
            session_id: "cli".to_owned(),
            action_class: ActionClass::ConfigChange,
            target_pattern: target.to_owned(),
            scope: GrantScope::Once,
            grade,
            issued_at_unix_ms: u64::try_from(now.as_millisecond()).expect("time"),
            action_digest: "command-digest".to_owned(),
            summary: target.to_owned(),
            expires_at: None,
            remaining_uses: None,
        }
    }

    #[test]
    fn unsigned_and_device_signed_requests_fail_on_both_profiles() {
        use crate::local_dispatch::dispatch_local_command;
        use grdr_store_local::daemon_codecs::encode_grant_json;
        use grdr_wire::messages::LocalCommandKind;

        for profile in [InstallProfile::User, InstallProfile::Protected] {
            let root = crate::dir_guard::private_ephemeral_base_dir()
                .join(format!(".grdr-approval-{}", uuid::Uuid::now_v7().simple()));
            let state = DaemonState::initialize_unprivileged_for_test(
                root.join("data"),
                root.join("state"),
                profile,
            )
            .expect("daemon");
            let caller = crate::dir_guard::default_principal();
            let now = Timestamp::now();
            let mut grant = test_grant(&state.device_id(), now);
            let unsigned = encode_grant_json(&grant).expect("unsigned grant");
            {
                let mut guard = state.inner.lock().expect("lock");
                install_approver(&mut guard, ApprovalGrade::G1);
                guard
                    .signing_key
                    .sign_grant(&mut grant)
                    .expect("device signature");
                let device_key = guard.signing_key.public_info_for(&[KeyPurpose::Grant]);
                guard.trusted_keys.push(device_key);
                let device_id = guard.device_id.clone();
                guard.containments = vec![test_local_freeze(&device_id, now)];
            }
            let signed = encode_grant_json(&grant).expect("device-signed grant");
            for (kind, argument, payload) in [
                (LocalCommandKind::IssueGrant, "", unsigned),
                (LocalCommandKind::IssueGrant, "", signed),
                (
                    LocalCommandKind::RevokeGrant,
                    grant.grant_id.as_str(),
                    Vec::new(),
                ),
                (LocalCommandKind::SetKillSwitch, "freeze", Vec::new()),
                (LocalCommandKind::SetKillSwitch, "off", Vec::new()),
                (LocalCommandKind::Reload, "", Vec::new()),
            ] {
                let response = dispatch_local_command(
                    &LocalRequestFrame {
                        request_id: "direct".to_owned(),
                        kind: kind as i32,
                        argument: argument.to_owned(),
                        payload,
                        limit: 0,
                    },
                    &state,
                    true,
                    &caller,
                );
                assert!(!response.ok, "{profile:?} {kind:?}: {response:?}");
                assert_eq!(response.error_code, "GRDR-DAEM-0004");
            }
            let guard = state.inner.lock().expect("lock");
            assert!(guard.grants.is_empty());
            assert!(
                guard
                    .containments
                    .iter()
                    .any(|r| r.is_enforcing(Timestamp::now()))
            );
            drop(guard);
            drop(state);
            let _ = std::fs::remove_dir_all(root);
        }
    }

    fn test_grant(device: &str, now: Timestamp) -> Grant {
        Grant {
            grant_id: "approved-grant".to_owned(),
            rule_id: "essentials.credential-stores".to_owned(),
            session_id: "cli".to_owned(),
            device_id: device.to_owned(),
            action_class: ActionClass::FileRead,
            target_pattern: grdr_model::receipt_target_fingerprint("/home/dev/.ssh/id_rsa"),
            scope: GrantScope::Once,
            grade: ApprovalGrade::G1,
            granted_at: now,
            expires_at: now.checked_add(jiff::SignedDuration::from_secs(25)).ok(),
            remaining_uses: Some(1),
            note: String::new(),
            key_id: None,
            signature: None,
        }
    }

    #[test]
    fn accepts_a_fresh_enrolled_proof_only_for_its_receipt_and_caller() {
        assert_enrolled_grant(InstallProfile::Protected);
    }

    #[test]
    fn user_grants_require_a_proof_and_are_capped_at_g0() {
        assert_enrolled_grant(InstallProfile::User);
    }

    fn assert_enrolled_grant(profile: InstallProfile) {
        use grdr_wire::messages::{
            DecideRequestFrame, WireActionClass, WireControlPoint, WireVerdict,
        };

        let root = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!(".grdr-approval-{}", uuid::Uuid::now_v7().simple()));
        let state = DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            profile,
        )
        .expect("daemon");
        let caller = CallerPrincipal {
            uid: Some(42),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let other = CallerPrincipal {
            uid: Some(43),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let now = Timestamp::now();
        let mut guard = state.inner.lock().expect("lock");
        let pair = install_approver(&mut guard, ApprovalGrade::G1);
        let mut grant = test_grant(&guard.device_id, now);
        if profile == InstallProfile::User {
            assert_eq!(device_max_grade(&guard), ApprovalGrade::G0);
            assert_eq!(
                available_step_up(&guard, &grant.rule_id),
                WireVerdict::Block
            );
            let mut pack = grdr_model::eval::essentials_pack();
            let rule = pack
                .rules
                .iter_mut()
                .find(|rule| rule.id == grant.rule_id)
                .expect("rule");
            rule.min_grade = ApprovalGrade::G0;
            rule.cedar = None;
            grant.grade = ApprovalGrade::G0;
            guard.packs.push(pack);
        }
        let req = DecideRequestFrame {
            action_class: WireActionClass::FileRead as i32,
            control_point: WireControlPoint::Hook as i32,
            target: "/home/dev/.ssh/id_rsa".to_owned(),
            session_id: grant.session_id.clone(),
            ..Default::default()
        };
        let receipt = crate::receipt_audit::build_signed_receipt(
            &guard.signing_key,
            &guard.device_id,
            "receipt",
            "attempt",
            &req,
            crate::types::DecisionOrigin::Interactive,
            WireVerdict::Ask,
            &grant.rule_id,
            "rule",
            None,
            now,
        )
        .expect("receipt");
        let note = StepUpNote {
            summary: "Read credential store".to_owned(),
            action_digest: receipt.receipt_digest.clone(),
            receipt_id: receipt.receipt_id.clone(),
            daemon_challenge: String::new(),
            statement: None,
            proof: None,
        };
        let statement = ApprovalStatement::for_grant(&grant, &note);
        let mut foreign_device = statement.clone();
        foreign_device.device_id = "other-device".into();
        let proposed = serde_json::to_vec(&foreign_device).expect("other device");
        assert!(prepare_approval(&mut guard, &proposed, &caller, now).is_err());

        let mut above_capability = statement.clone();
        above_capability.grade = match profile {
            InstallProfile::User => ApprovalGrade::G1,
            InstallProfile::Protected => ApprovalGrade::G2,
        };
        let proposed = serde_json::to_vec(&above_capability).expect("higher grade");
        assert!(prepare_approval(&mut guard, &proposed, &caller, now).is_err());

        let prepared = signed_note(&mut guard, &statement, &pair, &caller, now);
        let mut untrusted = prepared.clone();
        untrusted.proof.as_mut().expect("proof").credential_id = "other-key".into();
        let mut untrusted_grant = grant.clone();
        untrusted_grant.note = serde_json::to_string(&untrusted).expect("untrusted note");
        assert_eq!(
            validate_and_insert_grant(&mut guard, untrusted_grant, now, Some(&caller)),
            Err(INVALID_APPROVAL.to_owned())
        );
        grant.note = serde_json::to_string(&prepared).expect("note");
        let mut different = grant.clone();
        different.target_pattern = grdr_model::receipt_target_fingerprint("/other");
        assert!(validate_and_insert_grant(&mut guard, different, now, Some(&caller)).is_err());
        assert!(validate_and_insert_grant(&mut guard, grant.clone(), now, Some(&other)).is_err());
        let later = now
            .checked_add(jiff::SignedDuration::from_secs(61))
            .expect("later");
        assert!(!fresh_grant_time(now, later));
        assert!(!fresh_grant_time(later, now));
        let mut future_grant = grant.clone();
        future_grant.granted_at = later;
        assert!(validate_and_insert_grant(&mut guard, future_grant, now, Some(&caller)).is_err());

        assert!(
            accept_command_proof(
                &mut guard,
                &grant.note,
                StatementPurpose::JoinTeam,
                &caller,
                now
            )
            .is_err()
        );
        validate_and_insert_grant(&mut guard, grant.clone(), now, Some(&caller))
            .expect("verified grant");
        let issued = guard.grants.first().expect("issued grant").clone();
        assert_ne!(issued.key_id.as_deref(), Some(guard.signing_key.key_id()));
        assert!(
            verify_matching_active_grant(
                &guard,
                &grant.grant_id,
                &req,
                None,
                &grant.rule_id,
                now,
                crate::types::DecisionOrigin::Interactive,
                Some(&caller)
            )
            .is_some()
        );
        assert!(
            verify_matching_active_grant(
                &guard,
                &grant.grant_id,
                &req,
                None,
                &grant.rule_id,
                now,
                crate::types::DecisionOrigin::Interactive,
                Some(&other)
            )
            .is_none()
        );
        let mut changed_action = req.clone();
        changed_action.cwd = "/other-directory".to_owned();
        let origin = crate::types::DecisionOrigin::Interactive;
        assert_eq!(
            crate::grant_ops::eligible_grant_ids(&guard, &req, None, origin, Some(&caller), now),
            [grant.grant_id.clone()]
        );
        assert!(
            crate::grant_ops::eligible_grant_ids(&guard, &req, None, origin, Some(&other), now)
                .is_empty()
        );
        assert!(
            crate::grant_ops::eligible_grant_ids(
                &guard,
                &changed_action,
                None,
                origin,
                Some(&caller),
                now
            )
            .is_empty()
        );
        assert!(
            verify_matching_active_grant(
                &guard,
                &grant.grant_id,
                &changed_action,
                None,
                &grant.rule_id,
                now,
                crate::types::DecisionOrigin::Interactive,
                Some(&caller)
            )
            .is_none()
        );
        changed_action = req.clone();
        changed_action.tool_name = "another-tool".to_owned();
        assert!(
            crate::grant_ops::eligible_grant_ids(
                &guard,
                &changed_action,
                None,
                origin,
                Some(&caller),
                now
            )
            .is_empty()
        );
        assert!(validate_and_insert_grant(&mut guard, issued, now, Some(&caller)).is_err());

        let revoke = command_statement(
            &guard,
            StatementPurpose::RevokeGrant,
            "",
            &grant.grant_id,
            grant.grade,
            now,
        );
        let revoke = signed_note(&mut guard, &revoke, &pair, &caller, now);
        let mut mismatched = revoke.clone();
        mismatched
            .statement
            .as_mut()
            .expect("statement")
            .target_pattern = "another-grant".to_owned();
        let mismatched = serde_json::to_string(&mismatched).expect("mismatched revoke note");
        let revoke = serde_json::to_string(&revoke).expect("revoke note");
        drop(guard);
        assert!(state.revoke_grant(&mismatched, &caller).is_err());
        assert!(state.revoke_grant(&grant.grant_id, &caller).is_err());
        assert!(state.revoke_grant(&revoke, &other).is_err());
        state.revoke_grant(&revoke, &caller).expect("revoke grant");
        assert!(state.revoke_grant(&revoke, &caller).is_err());
        let mut guard = state.inner.lock().expect("lock");
        assert!(validate_and_insert_grant(&mut guard, grant, now, Some(&caller)).is_err());
        drop(guard);
        drop(state);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn releasing_a_user_freeze_requires_a_fresh_proof_after_the_daemon_time_lock() {
        let root = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!(".grdr-release-{}", uuid::Uuid::now_v7().simple()));
        let state =
            DaemonState::initialize(root.join("data"), root.join("state"), InstallProfile::User)
                .expect("daemon");
        let caller = crate::dir_guard::default_principal();
        let now = Timestamp::now();
        let (freeze, release) = {
            let mut guard = state.inner.lock().expect("lock");
            let pair = install_approver(&mut guard, ApprovalGrade::G1);
            let freeze = command_statement(
                &guard,
                StatementPurpose::KillSwitch,
                kill_switch_rule(),
                FREEZE_TARGET,
                ApprovalGrade::G0,
                now,
            );
            let freeze = signed_note(&mut guard, &freeze, &pair, &caller, now);
            drop(guard);
            assert!(
                state
                    .set_kill_switch(
                        &serde_json::to_string(&freeze).expect("freeze note"),
                        &caller
                    )
                    .expect("freeze")
            );
            let mut guard = state.inner.lock().expect("lock");
            let release = command_statement(
                &guard,
                StatementPurpose::KillSwitch,
                kill_switch_rule(),
                RESUME_TARGET,
                ApprovalGrade::G0,
                now,
            );
            guard.fleet = FleetEnrollment::Enrolled;
            let payload = serde_json::to_vec(&release).expect("release request");
            assert!(prepare_approval(&mut guard, &payload, &caller, now).is_err());
            guard.fleet = FleetEnrollment::Unenrolled;
            let release = signed_note(&mut guard, &release, &pair, &caller, now);
            (freeze, release)
        };
        let argument = serde_json::to_string(&release).expect("release note");
        assert!(state.set_kill_switch(&argument, &caller).is_err());
        {
            let mut guard = state.inner.lock().expect("lock");
            assert!(
                guard
                    .containments
                    .iter()
                    .any(|r| r.is_enforcing(Timestamp::now()))
            );
            let pending = guard
                .pending_approvals
                .last_mut()
                .expect("release challenge");
            pending.not_before = Instant::now();
            guard.fleet = FleetEnrollment::Enrolled;
        }
        assert!(state.set_kill_switch(&argument, &caller).is_err());
        {
            let mut guard = state.inner.lock().expect("lock");
            assert!(
                guard
                    .containments
                    .iter()
                    .any(|r| r.is_enforcing(Timestamp::now()))
            );
            guard.fleet = FleetEnrollment::Unenrolled;
            let pair = install_approver(&mut guard, ApprovalGrade::G1);
            let release = command_statement(
                &guard,
                StatementPurpose::KillSwitch,
                kill_switch_rule(),
                RESUME_TARGET,
                ApprovalGrade::G0,
                now,
            );
            let release = signed_note(&mut guard, &release, &pair, &caller, now);
            guard
                .pending_approvals
                .last_mut()
                .expect("release challenge")
                .not_before = Instant::now();
            let argument = serde_json::to_string(&release).expect("release note");
            drop(guard);
            assert!(
                !state
                    .set_kill_switch(&argument, &caller)
                    .expect("approved release")
            );
            assert!(state.set_kill_switch(&argument, &caller).is_err());
        }
        assert!(state.set_kill_switch(&argument, &caller).is_err());
        assert!(
            state
                .set_kill_switch(
                    &serde_json::to_string(&freeze).expect("freeze note"),
                    &caller
                )
                .is_err()
        );
        drop(state);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_join_proof_applies_once_to_the_prepared_team() {
        use grdr_wire::messages::LocalCommandKind;

        let root = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!(".grdr-join-{}", uuid::Uuid::now_v7().simple()));
        let state = DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            InstallProfile::Protected,
        )
        .expect("daemon");
        let caller = crate::dir_guard::default_principal();
        let now = Timestamp::now();
        let note = {
            let mut guard = state.inner.lock().expect("lock");
            let pair = install_approver(&mut guard, ApprovalGrade::G2);
            let statement = command_statement(
                &guard,
                StatementPurpose::JoinTeam,
                grdr_wire::approval::rule_id_for_class(SpecialActionClass::JoinTeam)
                    .expect("join rule"),
                "https://team.example",
                ApprovalGrade::G2,
                now,
            );
            signed_note(&mut guard, &statement, &pair, &caller, now)
        };
        let reload = |note: &StepUpNote| {
            crate::rule_ops::handle_local_reload(
                &LocalRequestFrame {
                    request_id: "join".to_owned(),
                    kind: LocalCommandKind::Reload as i32,
                    argument: serde_json::to_string(note).expect("note"),
                    payload: Vec::new(),
                    limit: 0,
                },
                &state,
                &caller,
                false,
            )
        };
        let mut changed = note.clone();
        changed
            .statement
            .as_mut()
            .expect("statement")
            .target_pattern = "https://another-team.example".to_owned();
        assert_eq!(reload(&changed).error_code, "GRDR-DAEM-0004");
        let accepted = reload(&note);
        assert!(accepted.ok);
        assert_eq!(accepted.message, "join-team-confirmed");
        assert_eq!(reload(&note).error_code, "GRDR-DAEM-0004");
        drop(state);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn local_challenge_backed_grant_respects_step_up_window_and_rejects_expired_or_future() {
        let root = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!(".grdr-stepup-{}", uuid::Uuid::now_v7().simple()));
        let state = DaemonState::initialize_unprivileged_for_test(
            root.join("data"),
            root.join("state"),
            InstallProfile::Protected,
        )
        .expect("daemon");
        let caller = CallerPrincipal {
            uid: Some(42),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let t0 = Timestamp::now();
        let limits = grdr_wire::limits::embedded_limits().expect("limits");
        let mut guard = state.inner.lock().expect("lock");
        let pair = install_approver(&mut guard, ApprovalGrade::G1);
        let mut grant = test_grant(&guard.device_id, t0);
        grant.expires_at = t0.checked_add(jiff::SignedDuration::from_secs(600)).ok();
        let note = StepUpNote {
            summary: "Read credential store".to_owned(),
            action_digest: "digest-stepup-window".to_owned(),
            receipt_id: "rcpt-stepup-window".to_owned(),
            daemon_challenge: String::new(),
            statement: None,
            proof: None,
        };
        let statement = ApprovalStatement::for_grant(&grant, &note);
        let prepared_note = signed_note(&mut guard, &statement, &pair, &caller, t0);
        grant.note = serde_json::to_string(&prepared_note).expect("note");

        let timeout_s = i64::try_from(limits.step_up_timeout_s).unwrap_or(120);
        let at_expiry = t0
            .checked_add(jiff::SignedDuration::from_secs(timeout_s))
            .expect("at exact step_up_timeout_s");
        assert_eq!(
            validate_and_insert_grant(&mut guard, grant.clone(), at_expiry, Some(&caller)),
            Err(INVALID_APPROVAL.to_owned())
        );

        let past_max_window = t0
            .checked_add(jiff::SignedDuration::from_secs(
                60_i64.saturating_add(timeout_s).saturating_add(1),
            ))
            .expect("past max step-up window");
        let max_window_err =
            validate_and_insert_grant(&mut guard, grant.clone(), past_max_window, Some(&caller))
                .expect_err("unsigned grant past step-up + skew window must fail");
        assert!(max_window_err.contains("grant issue time outside the allowed window"));

        let mut future_grant = grant.clone();
        future_grant.granted_at = t0
            .checked_add(jiff::SignedDuration::from_secs(61))
            .expect("future granted_at");
        let future_err = validate_and_insert_grant(&mut guard, future_grant, t0, Some(&caller))
            .expect_err("future granted_at must fail window check");
        assert!(future_err.contains("grant issue time outside the allowed window"));

        let past_90 = t0
            .checked_add(jiff::SignedDuration::from_secs(90))
            .expect("90s after t0");
        let mut signed_server_grant = grant.clone();
        signed_server_grant.key_id = Some("server-key-1".to_owned());
        signed_server_grant.signature = Some("server-sig-placeholder".to_owned());
        let signed_err =
            validate_and_insert_grant(&mut guard, signed_server_grant, past_90, Some(&caller))
                .expect_err("signed server grant must keep 60s skew limit");
        assert!(signed_err.contains("grant issue time outside the allowed window"));

        let mut queued_grant = grant.clone();
        queued_grant.grant_id = format!("{}boundary-1", Grant::LOCAL_APPROVAL_PREFIX);
        let queued_err = crate::grant_ops::insert_queued_grant(&mut guard, queued_grant, past_90)
            .expect_err("queued grant must keep 60s skew limit");
        assert!(queued_err.contains("grant issue time outside the allowed window"));

        let just_before_expiry = t0
            .checked_add(jiff::SignedDuration::from_secs(timeout_s.saturating_sub(1)))
            .expect("just before step_up_timeout_s");
        validate_and_insert_grant(&mut guard, grant.clone(), just_before_expiry, Some(&caller))
            .expect("challenge-backed grant at step_up_timeout_s - 1 must succeed");

        assert!(
            validate_and_insert_grant(&mut guard, grant, just_before_expiry, Some(&caller))
                .is_err()
        );
        drop(guard);
        drop(state);
        let _ = std::fs::remove_dir_all(root);
    }

    fn kill_switch_rule() -> &'static str {
        grdr_wire::approval::rule_id_for_class(SpecialActionClass::KillSwitch)
            .expect("kill switch rule")
    }
}
