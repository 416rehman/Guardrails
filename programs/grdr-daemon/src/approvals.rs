// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use grdr_crypto::{encode_lower_hex, random_bytes_16, sha256_hex};
use grdr_model::{
    ApprovalGrade, ApprovalRequest, ApprovalState, Grant, GrantScope, InstallProfile,
    LocalApproval, LocalClickApproval, RequesterContainment, receipt_target_fingerprint,
    sanitize_log_fragment,
};
use grdr_store_local::{StoredContainment, StoredLocalApproval};
use grdr_wire::approval_frames::{
    APPROVAL_BINDING_CODE_LENGTH, QueuedApprovalProof, is_retry_token,
};
use grdr_wire::limits::embedded_limits;
use grdr_wire::messages::{
    ApprovalAnswer, DecideRequestFrame, LocalCommandKind, LocalRequestFrame, LocalResponseFrame,
    WireActionClass, decision_target,
};
use jiff::{SignedDuration, Timestamp};

use crate::approval_ops::{
    MAX_APPROVAL_BYTES, approval_action_digest as action_digest, device_max_grade,
};
use crate::approval_streaks::{
    entry_frozen, evict_for_capacity, record_outcome, refresh_expired,
    refresh_expired_with_persist, reserve_session, save_approvals, stage_approvals_in_memory,
    valid_queue_identity,
};
use crate::decision::ApprovalRequirement;
use crate::grant_ops::{insert_queued_grant, policy_rules};
use crate::local_dispatch::{local_err_for_message, local_ok};
use crate::p8_scrub::scrub_p8_text;
use crate::queued_proofs::{ParsedApprovalCommand, parse_command};
use crate::receipt_audit::now_wall_checked;
use crate::state::{CallerPrincipal, DaemonData, DaemonState, DecisionOrigin};

const APPROVAL_ERROR: &str = "GRDR-DAEM-0004";
const APPROVAL_STORE_ERROR: &str = "GRDR-DAEM-0002";
const APPROVAL_TEXT_MAX_BYTES: usize = 256;
const APPROVAL_IDENTITY_MAX_BYTES: usize = 256;

/// Whether `caller` may see, answer or spend the approval: the owner predicate of every Grant.
fn may_act_for(entry: &StoredLocalApproval, caller: &CallerPrincipal) -> bool {
    caller.may_use_grants_of_stored(&entry.owner)
}

fn grant_note(entry: &StoredLocalApproval) -> Option<String> {
    let context = entry.policy_context.as_deref()?;
    Some(format!("{}:{context}", entry.approval.action_digest))
}

pub(crate) fn grant_visible(data: &DaemonData, id: &str, caller: &CallerPrincipal) -> bool {
    if id.starts_with(Grant::LOCAL_APPROVAL_PREFIX) {
        return data.approvals.iter().any(|entry| {
            matches!(&entry.approval.request.state, ApprovalState::Approved { grant_id, .. } if grant_id == id)
                && may_act_for(entry, caller)
        });
    }
    data.local_grant_owners
        .get(id)
        .is_none_or(|owner| caller.may_use_grants_of(owner))
}

pub(crate) fn matches_grant(
    data: &DaemonData,
    grant_id: &str,
    req: &DecideRequestFrame,
    caller: &CallerPrincipal,
    origin: DecisionOrigin,
) -> bool {
    if !grant_id.starts_with(Grant::LOCAL_APPROVAL_PREFIX) {
        return true;
    }
    origin == DecisionOrigin::Interactive && data.approvals.iter().any(|entry| {
        let approval = &entry.approval;
        matches!(&approval.request.state, ApprovalState::Approved { grant_id: id, .. } if id == grant_id)
            && may_act_for(entry, caller)
            && approval.request.session_id == req.session_id
            && approval.action_digest == action_digest(req)
            && data.grants.iter().any(|grant| {
                grant.grant_id == grant_id && grant_note(entry).as_ref() == Some(&grant.note)
            })
    })
}

fn pending(state: &ApprovalState) -> bool {
    matches!(state, ApprovalState::Pending { .. })
}

fn deadline(now: Timestamp, seconds: u64) -> Result<Timestamp, String> {
    now.checked_add(SignedDuration::from_secs(
        i64::try_from(seconds).unwrap_or(i64::MAX),
    ))
    .map_err(|e| format!("{APPROVAL_STORE_ERROR}: approval deadline: {e}"))
}

fn approval_text(raw: &str) -> String {
    sanitize_log_fragment(&scrub_p8_text(raw), APPROVAL_TEXT_MAX_BYTES)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn queue(
    data: &mut DaemonData,
    req: &DecideRequestFrame,
    receipt_id: &str,
    rule_id: &str,
    reason: &str,
    caller: &CallerPrincipal,
    requirement: ApprovalRequirement,
    now: Timestamp,
    persist: bool,
) -> Result<LocalApproval, String> {
    let limits = embedded_limits().map_err(|e| format!("{APPROVAL_STORE_ERROR}: {e}"))?;
    let action_class = WireActionClass::from_wire_i32(req.action_class)
        .and_then(WireActionClass::to_model)
        .ok_or_else(|| format!("{APPROVAL_ERROR}: invalid approval action class"))?;
    let target = decision_target(action_class, &req.target, &req.command_line, &req.summary);
    if !caller.identified() {
        return Err(format!(
            "{APPROVAL_ERROR}: approval requires a local principal"
        ));
    }
    if !valid_queue_identity(&req.session_id, rule_id, APPROVAL_IDENTITY_MAX_BYTES) {
        return Err(format!(
            "{APPROVAL_ERROR}: approval requires a bounded session and rule identity"
        ));
    }
    refresh_expired_with_persist(data, now, persist)?;
    let action_digest = action_digest(req);
    let rule = policy_rules(data)
        .filter(|rule| rule.enabled && rule.id == rule_id)
        .max_by_key(|rule| rule.min_grade);
    let required_grade = requirement
        .min_grade
        .into_iter()
        .chain(rule.map(|rule| rule.min_grade))
        .chain(
            (data.install_profile == grdr_model::InstallProfile::Protected)
                .then_some(ApprovalGrade::G1),
        )
        .max()
        .unwrap_or(ApprovalGrade::G1);

    let target_preview = approval_text(target);
    let local_grade = match data.install_profile {
        InstallProfile::User => ApprovalGrade::G0,
        InstallProfile::Protected => ApprovalGrade::G1,
    };
    let click_approval = if requirement.policy_context.is_none() {
        LocalClickApproval::RequiresPolicyDecision
    } else if required_grade != local_grade
        || required_grade > device_max_grade(data)
        || data.approvers.is_empty()
        || data.grant_signer.verifier().is_none()
    {
        LocalClickApproval::RequiresHigherGrade
    } else if (req.target.trim().is_empty() && req.command_line.trim().is_empty())
        || target.len() > MAX_APPROVAL_BYTES
    {
        LocalClickApproval::IncompleteTarget
    } else {
        LocalClickApproval::RequiresUserPresence
    };
    let mut approvals = data.approvals.clone();
    if let Some(existing) = approvals.iter_mut().find(|entry| {
        let approval = &entry.approval;
        pending(&approval.request.state)
            && approval.action_digest == action_digest
            && approval.request.session_id == req.session_id
            && approval.request.rule_id == rule_id
            && caller.is_stored_owner(&entry.owner)
    }) {
        if existing.policy_context == requirement.policy_context {
            let grade = existing.approval.request.required_grade.max(required_grade);
            let availability = if grade == required_grade {
                click_approval
            } else {
                LocalClickApproval::RequiresHigherGrade
            };
            let changed = grade != existing.approval.request.required_grade
                || availability != existing.approval.click_approval;
            existing.approval.request.required_grade = grade;
            existing.approval.click_approval = availability;
            let mut approval = existing.approval.clone();
            approval.requested_by = requester_containment(existing.owner.containment);
            if changed {
                if persist {
                    save_approvals(data, approvals, data.approval_streaks.clone(), now)?;
                } else {
                    stage_approvals_in_memory(data, approvals, data.approval_streaks.clone(), now);
                }
            }
            remember_target(data, &approval, target);
            return Ok(approval);
        }
        existing.approval.request.state = ApprovalState::Expired { expired_at: now };
    }

    let retry_token = match requirement
        .retry_token
        .filter(|token| is_retry_token(token))
    {
        Some(token) => token,
        None => {
            let nonce = random_bytes_16().map_err(|e| format!("{APPROVAL_STORE_ERROR}: {e}"))?;
            format!("rty_{}", encode_lower_hex(&nonce))
        }
    };
    let binding_code = sha256_hex(retry_token.as_bytes())
        .chars()
        .take(APPROVAL_BINDING_CODE_LENGTH)
        .collect();
    let approval = LocalApproval {
        request: ApprovalRequest {
            organisation: None,
            requested_by: None,
            id: format!(
                "{}{}",
                Grant::LOCAL_APPROVAL_PREFIX,
                uuid::Uuid::now_v7().simple()
            ),
            receipt_id: receipt_id.to_owned(),
            session_id: req.session_id.clone(),
            device_id: data.device_id.clone(),
            device_name: data.hostname.clone(),
            agent_name: approval_text(&req.agent),
            action_class,
            target: target_preview,
            rule_id: rule_id.to_owned(),
            rule_title: rule.map_or_else(|| approval_text(rule_id), |r| approval_text(&r.title)),
            required_grade,
            reason: approval_text(reason),
            requested_at: now,
            state: ApprovalState::Pending {
                expires_at: deadline(now, limits.local_approval_ttl_s)?,
            },
        },
        action_digest,
        binding_code,
        retry_token,
        click_approval,
        requested_by: RequesterContainment::Standard,
    };
    let entry = StoredLocalApproval {
        approval: approval.clone(),
        owner: caller.to_stored(),
        policy_context: requirement.policy_context,
        target_fingerprint: receipt_target_fingerprint(target),
    };
    let mut visible = approval;
    visible.requested_by = requester_containment(entry.owner.containment);
    let mut streaks = data.approval_streaks.clone();
    evict_for_capacity(
        &mut approvals,
        &data.grants,
        &entry,
        limits.local_approval_queue_max,
        now,
    )?;
    reserve_session(
        &mut streaks,
        &approvals,
        &entry,
        limits.local_approval_sessions_max,
        now,
    )?;
    approvals.push(entry);
    if persist {
        save_approvals(data, approvals, streaks, now)?;
    } else {
        stage_approvals_in_memory(data, approvals, streaks, now);
    }
    remember_target(data, &visible, target);
    Ok(visible)
}

fn requester_containment(containment: StoredContainment) -> RequesterContainment {
    match containment {
        StoredContainment::Standard => RequesterContainment::Standard,
        StoredContainment::Contained => RequesterContainment::Contained,
    }
}

fn remember_target(data: &mut DaemonData, approval: &LocalApproval, target: &str) {
    if approval.click_approval == LocalClickApproval::RequiresUserPresence {
        data.approval_targets
            .entry(approval.request.id.clone())
            .or_insert_with(|| target.to_owned());
    }
}

fn visible_approval(data: &DaemonData, entry: &StoredLocalApproval) -> LocalApproval {
    let mut approval = entry.approval.clone();
    approval.requested_by = requester_containment(entry.owner.containment);
    if pending(&approval.request.state)
        && approval.click_approval == LocalClickApproval::RequiresUserPresence
        && crate::queued_proofs::approval_target(data, entry).is_none()
    {
        approval.click_approval = LocalClickApproval::IncompleteTarget;
    }
    approval
}

fn answer(
    data: &mut DaemonData,
    index: usize,
    decision: ApprovalAnswer,
    proof: Option<QueuedApprovalProof>,
    caller: &CallerPrincipal,
    now: Timestamp,
) -> Result<LocalApproval, String> {
    let mut approvals = data.approvals.clone();
    let entry = approvals
        .get_mut(index)
        .ok_or("Approval request not found.")?;
    let click_approval = entry.approval.click_approval;
    let entry_for_grant = entry.clone();
    let mut streaks = data.approval_streaks.clone();
    if decision == ApprovalAnswer::ApproveOnce && entry_frozen(&streaks, entry, now) {
        return Err("This session is frozen after denied or unanswered approvals.".to_owned());
    }
    let request = &mut entry.approval.request;
    match request.state {
        ApprovalState::Pending { expires_at } if now < expires_at => {}
        ApprovalState::Denied { .. } if decision == ApprovalAnswer::Deny => {
            let mut denied = entry.approval.clone();
            denied.requested_by = requester_containment(entry.owner.containment);
            return Ok(denied);
        }
        _ => return Err("This approval is no longer waiting.".to_owned()),
    }
    if now < request.requested_at {
        return Err("The device clock is earlier than the approval request.".to_owned());
    }
    let mut previous_grant_state = None;
    request.state = match decision {
        ApprovalAnswer::Unspecified => return Err("Select approve once or deny.".to_owned()),
        ApprovalAnswer::Deny => ApprovalState::Denied {
            decided_at: now,
            note: String::new(),
        },
        ApprovalAnswer::ApproveOnce => {
            let proof = proof
                .filter(|_| click_approval == LocalClickApproval::RequiresUserPresence)
                .ok_or("Local approval is unavailable for this request or proof.")?;
            let grant =
                crate::queued_proofs::verified_grant(data, &entry_for_grant, proof, caller, now)?;
            let before = (
                data.grants.clone(),
                data.revoked_grant_ids.clone(),
                data.local_grant_owners.clone(),
            );
            if let Err(error) = insert_queued_grant(data, grant, now) {
                (data.grants, data.revoked_grant_ids, data.local_grant_owners) = before;
                return Err(error);
            }
            previous_grant_state = Some(before);
            ApprovalState::Approved {
                grant_id: request.id.clone(),
                scope: GrantScope::Once,
                decided_at: now,
                note: String::new(),
            }
        }
    };
    let mut updated = entry.approval.clone();
    updated.requested_by = requester_containment(entry.owner.containment);
    record_outcome(&mut streaks, entry, now);
    if let Err(err) = save_approvals(data, approvals, streaks, now) {
        if let Some(before) = previous_grant_state {
            (data.grants, data.revoked_grant_ids, data.local_grant_owners) = before;
        }
        return Err(err);
    }
    Ok(updated)
}

pub(crate) fn grant_for_request(
    entry: &StoredLocalApproval,
    now: Timestamp,
) -> Result<Grant, String> {
    let request = &entry.approval.request;
    let ttl = embedded_limits()
        .map_err(|err| err.to_string())?
        .once_grant_ttl_s;
    Ok(Grant {
        grant_id: request.id.clone(),
        rule_id: request.rule_id.clone(),
        session_id: request.session_id.clone(),
        device_id: request.device_id.clone(),
        action_class: request.action_class,
        target_pattern: entry.target_fingerprint.clone(),
        scope: GrantScope::Once,
        grade: request.required_grade,
        granted_at: now,
        expires_at: Some(deadline(now, ttl)?),
        remaining_uses: Some(1),
        note: grant_note(entry).ok_or("Approval requires a current policy decision.")?,
        key_id: None,
        signature: None,
    })
}

pub(crate) fn dispatch(
    kind: LocalCommandKind,
    frame: &LocalRequestFrame,
    state: &DaemonState,
    caller: &CallerPrincipal,
) -> LocalResponseFrame {
    let result = (|| -> Result<Vec<u8>, String> {
        let parsed = parse_command(kind, frame)?;
        let order =
            matches!(parsed, ParsedApprovalCommand::Answer { .. }).then(|| state.bundle_order());
        let now = now_wall_checked()?;
        let mut data = state
            .inner
            .lock()
            .map_err(|_| "Local approval state is unavailable.")?;
        refresh_expired(&mut data, now)?;
        match parsed {
            ParsedApprovalCommand::List => {
                let waiting: Vec<_> = data
                    .approvals
                    .iter()
                    .filter(|entry| {
                        pending(&entry.approval.request.state) && may_act_for(entry, caller)
                    })
                    .map(|entry| visible_approval(&data, entry))
                    .collect();
                serde_json::to_vec(&waiting).map_err(|e| e.to_string())
            }
            ParsedApprovalCommand::Lookup { id, prepare } => {
                let entry = data
                    .approvals
                    .iter()
                    .find(|entry| entry.approval.request.id == id && may_act_for(entry, caller))
                    .ok_or("Approval request not found.")?;
                if prepare {
                    let entry = entry.clone();
                    crate::queued_proofs::prepare(&mut data, &entry, caller, now)
                } else {
                    serde_json::to_vec(&visible_approval(&data, entry)).map_err(|e| e.to_string())
                }
            }
            ParsedApprovalCommand::Answer {
                id,
                decision,
                proof,
            } => {
                let (index, entry) = data
                    .approvals
                    .iter()
                    .enumerate()
                    .find(|(_, entry)| {
                        entry.approval.request.id == id && may_act_for(entry, caller)
                    })
                    .ok_or("Approval request not found.")?;
                if proof.is_some() && decision != ApprovalAnswer::ApproveOnce {
                    return Err("A proof is only accepted for an approval.".to_owned());
                }
                let was_pending = pending(&entry.approval.request.state);
                let updated = answer(&mut data, index, decision, proof, caller, now)?;
                drop(data);
                if was_pending
                    && matches!(updated.request.state, ApprovalState::Approved { .. })
                    && let Some(order) = order.as_ref()
                {
                    state.push_bundle_in_order(order)?;
                }
                serde_json::to_vec(&updated).map_err(|e| e.to_string())
            }
        }
    })();
    match result {
        Ok(payload) => local_ok(frame, "approval queue", payload, None),
        Err(error) => local_err_for_message(frame, APPROVAL_ERROR, &error),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use grdr_crypto::approver_test_keys::TestApproverKey;
    use grdr_fastpath::{FastActionClass, FastVerdict};
    use grdr_model::{ActionClass, InstallProfile, Mode, PolicyPack, PolicyRule, RuleMatch};
    use grdr_wire::approval::{ProofAlgorithm, StepUpProof, VerificationMethod};
    use grdr_wire::approval_frames::QueuedApprovalChallenge;
    use grdr_wire::floor_bin::{FloorMatchKind, FloorRuleRecord};
    use grdr_wire::messages::{
        AnswerApprovalFrame, DecideVerdictFrame, EngineResultFrame, GetApprovalFrame,
        WireControlPoint, WireVerdict,
    };

    pub(crate) fn queue(
        data: &mut DaemonData,
        req: &DecideRequestFrame,
        frame: &DecideVerdictFrame,
        caller: &CallerPrincipal,
        requirement: ApprovalRequirement,
        now: Timestamp,
    ) -> Result<LocalApproval, String> {
        super::queue(
            data,
            req,
            &frame.receipt_id,
            &frame.rule_id,
            &frame.reason,
            caller,
            requirement,
            now,
            true,
        )
    }

    pub(crate) fn eligible_grants(
        data: &DaemonData,
        req: &DecideRequestFrame,
        caller: &CallerPrincipal,
        now: Timestamp,
        origin: DecisionOrigin,
    ) -> Vec<String> {
        crate::grant_ops::eligible_grant_ids(data, req, None, origin, Some(caller), now)
    }

    pub(crate) fn prove(
        data: &mut DaemonData,
        id: &str,
        caller: &CallerPrincipal,
        target: &str,
        key: &TestApproverKey,
        now: Timestamp,
    ) -> QueuedApprovalProof {
        let entry = data
            .approvals
            .iter()
            .find(|entry| entry.approval.request.id == id)
            .unwrap()
            .clone();
        let bytes = crate::queued_proofs::prepare(data, &entry, caller, now).unwrap();
        let prepared: QueuedApprovalChallenge = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(prepared.target, target);
        QueuedApprovalProof {
            proof: StepUpProof {
                method: VerificationMethod::WindowsHello,
                algorithm: ProofAlgorithm::EcdsaP256Sha256,
                credential_id: "test-approver".to_owned(),
                signature_b64: key
                    .sign_b64(&prepared.statement.challenge().unwrap())
                    .unwrap(),
            },
            daemon_challenge: prepared.statement.daemon_challenge,
        }
    }

    /// The rule that asks for the approval [`approvable`] queues.
    pub(crate) const APPROVABLE_RULE: &str = "local.review";

    /// The request [`approvable`] queues an approval for; retried, it may spend that approval.
    pub(crate) fn approvable_request() -> DecideRequestFrame {
        DecideRequestFrame {
            request_id: "approvable".into(),
            agent: "test-agent".into(),
            session_id: "approvable-session".into(),
            target: "/work/approvable".into(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            ..DecideRequestFrame::default()
        }
    }

    /// Queues an approval `caller` may answer, and returns the answer that approves it with a
    /// valid proof.
    pub(crate) fn approvable(state: &DaemonState, caller: &CallerPrincipal) -> Vec<u8> {
        let now = now_wall_checked().unwrap();
        let req = approvable_request();
        let verdict = DecideVerdictFrame {
            verdict: WireVerdict::Ask as i32,
            rule_id: APPROVABLE_RULE.into(),
            receipt_id: "rcp-approvable".into(),
            ..DecideVerdictFrame::default()
        };
        let mut data = state.inner.lock().unwrap();
        data.floor.doc.rules.push(FloorRuleRecord {
            action_class: FastActionClass::FileRead,
            verdict: FastVerdict::StepUp,
            match_kind: FloorMatchKind::Prefix,
            rule_id: verdict.rule_id.clone(),
            pattern: req.target.clone(),
            agents: vec![],
        });
        data.packs.push(PolicyPack {
            id: "local.approvable".into(),
            name: "Approvable pack".into(),
            description: String::new(),
            version: "1".into(),
            channel: "local".into(),
            rules: vec![PolicyRule {
                id: verdict.rule_id.clone(),
                title: "Review reads".into(),
                description: String::new(),
                mode: Mode::Ask,
                min_grade: ApprovalGrade::G0,
                enabled: true,
                locked: false,
                matcher: RuleMatch {
                    action_classes: vec![ActionClass::FileRead],
                    target_prefixes: vec![req.target.clone()],
                    target_contains: vec![],
                    agents: vec![],
                },
                hits: 0,
                would_ask_hits: 0,
                would_block_hits: 0,
                reason_template: String::new(),
                cedar: None,
            }],
            declared_reads: Default::default(),
            key_id: None,
            signature: None,
        });
        let key = crate::approval_ops::tests::install_approver(&mut data, ApprovalGrade::G1);
        let requirement = ApprovalRequirement {
            min_grade: Some(ApprovalGrade::G0),
            policy_context: Some("a".repeat(64)),
            ..ApprovalRequirement::default()
        };
        let approval = queue(&mut data, &req, &verdict, caller, requirement, now).unwrap();
        let proof = prove(
            &mut data,
            &approval.request.id,
            caller,
            &req.target,
            &key,
            now,
        );
        AnswerApprovalFrame::request_payload_with_proof(
            approval.request.id,
            ApprovalAnswer::ApproveOnce,
            serde_json::to_vec(&proof).unwrap(),
        )
    }

    #[test]
    fn wire_ask_without_a_step_up_grade_cannot_create_an_approval() {
        let mut result = EngineResultFrame {
            verdict: WireVerdict::Ask as i32,
            ..Default::default()
        };
        assert!(ApprovalRequirement::from_engine(&mut result).is_none());
        result.required_grade = Some("G0".to_owned());
        assert!(ApprovalRequirement::from_engine(&mut result).is_some());
        result.verdict = WireVerdict::Block as i32;
        assert!(ApprovalRequirement::from_engine(&mut result).is_none());
    }

    #[test]
    fn restart_requires_a_retry_to_recover_a_redacted_target() {
        let root = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-approval-target-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let initialize = || {
            DaemonState::initialize(root.join("data"), root.join("state"), InstallProfile::User)
                .unwrap()
        };
        let state = initialize();
        let owner = CallerPrincipal {
            uid: Some(101),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let req = DecideRequestFrame {
            session_id: "review-files".into(),
            action_class: WireActionClass::FileRead as i32,
            target: "/home/example/report".into(),
            ..Default::default()
        };
        let verdict = DecideVerdictFrame {
            rule_id: "local.review".into(),
            receipt_id: "receipt-1".into(),
            ..Default::default()
        };
        let requirement = || ApprovalRequirement {
            min_grade: Some(ApprovalGrade::G0),
            policy_context: Some("a".repeat(64)),
            ..Default::default()
        };
        let now = now_wall_checked().unwrap();
        let id = {
            let mut data = state.inner.lock().unwrap();
            crate::approval_ops::tests::install_approver(&mut data, ApprovalGrade::G1);
            let approval = queue(&mut data, &req, &verdict, &owner, requirement(), now).unwrap();
            assert_eq!(approval.request.target, "<redacted-path>");
            let entry = data.approvals.first().unwrap();
            assert_eq!(
                crate::queued_proofs::approval_target(&data, entry),
                Some(req.target.as_str())
            );
            approval.request.id
        };
        drop(state);
        let state = initialize();
        {
            let mut data = state.inner.lock().unwrap();
            let entry = data.approvals.first().unwrap();
            assert_eq!(
                visible_approval(&data, entry).click_approval,
                LocalClickApproval::IncompleteTarget
            );
            crate::approval_ops::tests::install_approver(&mut data, ApprovalGrade::G1);
            let repeated = queue(&mut data, &req, &verdict, &owner, requirement(), now).unwrap();
            assert_eq!(repeated.request.id, id);
            let entry = data.approvals.first().unwrap();
            assert_eq!(
                crate::queued_proofs::approval_target(&data, entry),
                Some(req.target.as_str())
            );
        }
        drop(state);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn queue_persists_and_binds_answers() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-approval-test-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        let state =
            DaemonState::initialize(data_dir.clone(), state_dir.clone(), InstallProfile::User)
                .unwrap();
        let principal = CallerPrincipal {
            uid: Some(101),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let other = CallerPrincipal {
            uid: Some(102),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let now = now_wall_checked().unwrap();
        let mut req = DecideRequestFrame {
            request_id: "first-attempt".into(),
            agent: "test-agent".into(),
            session_id: "session-1".into(),
            target: "/work/report".into(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            ..DecideRequestFrame::default()
        };
        let verdict = DecideVerdictFrame {
            verdict: WireVerdict::Ask as i32,
            rule_id: "local.review".into(),
            receipt_id: "rcp-first".into(),
            ..DecideVerdictFrame::default()
        };
        let (old, strong) = {
            let mut data = state.inner.lock().unwrap();
            let no_session = DecideRequestFrame {
                session_id: String::new(),
                ..req.clone()
            };
            assert!(
                queue(
                    &mut data,
                    &no_session,
                    &verdict,
                    &principal,
                    ApprovalRequirement::default(),
                    now
                )
                .is_err()
            );
            assert!(data.approvals.is_empty());
            data.floor.doc.rules.push(FloorRuleRecord {
                action_class: FastActionClass::FileRead,
                verdict: FastVerdict::StepUp,
                match_kind: FloorMatchKind::Prefix,
                rule_id: verdict.rule_id.clone(),
                pattern: req.target.clone(),
                agents: vec![],
            });
            data.packs.push(PolicyPack {
                id: "local.test".into(),
                name: "Test pack".into(),
                description: String::new(),
                version: "1".into(),
                channel: "local".into(),
                rules: vec![PolicyRule {
                    id: verdict.rule_id.clone(),
                    title: "Review reads".into(),
                    description: String::new(),
                    mode: Mode::Ask,
                    min_grade: ApprovalGrade::G0,
                    enabled: true,
                    locked: false,
                    matcher: RuleMatch {
                        action_classes: vec![ActionClass::FileRead],
                        target_prefixes: vec![req.target.clone()],
                        target_contains: vec![],
                        agents: vec![],
                    },
                    hits: 0,
                    would_ask_hits: 0,
                    would_block_hits: 0,
                    reason_template: String::new(),
                    cedar: None,
                }],
                declared_reads: Default::default(),
                key_id: None,
                signature: None,
            });
            let created = now
                .checked_sub(SignedDuration::from_secs(
                    i64::try_from(embedded_limits().unwrap().local_approval_ttl_s).unwrap(),
                ))
                .unwrap();
            let old = queue(
                &mut data,
                &req,
                &verdict,
                &principal,
                ApprovalRequirement::default(),
                created,
            )
            .unwrap();
            let strong_req = DecideRequestFrame {
                target: "/tmp/stronger".into(),
                ..req.clone()
            };
            let strong = queue(
                &mut data,
                &strong_req,
                &verdict,
                &principal,
                ApprovalRequirement {
                    min_grade: Some(ApprovalGrade::G1),
                    ..ApprovalRequirement::default()
                },
                now,
            )
            .unwrap();
            (old.request.id, strong.request.id)
        };
        let first = state.decide_request(&req, Some(&principal)).unwrap();
        assert_eq!(first.verdict, WireVerdict::Ask as i32);
        assert_eq!(first.required_grade.as_deref(), Some("G0"));
        assert_eq!(first.binding_code.as_ref().map(String::len), Some(6));
        let id = first.approval_request_id.unwrap();
        let token = first.retry_token.unwrap();
        assert!(!token.is_empty());
        req.request_id = "repeat-attempt".into();
        let repeat = state.decide_request(&req, Some(&principal)).unwrap();
        assert_eq!(repeat.approval_request_id.as_deref(), Some(id.as_str()));
        assert_eq!(repeat.retry_token.as_deref(), Some(token.as_str()));
        assert_eq!(repeat.binding_code, first.binding_code);
        let call =
            |state: &DaemonState, kind, payload, caller: &CallerPrincipal, argument: &str| {
                crate::local_dispatch::dispatch_local_command(
                    &LocalRequestFrame {
                        kind: kind as i32,
                        payload,
                        argument: argument.into(),
                        ..LocalRequestFrame::default()
                    },
                    state,
                    true,
                    caller,
                )
            };
        let list = |state: &DaemonState, caller: &CallerPrincipal| -> Vec<LocalApproval> {
            let reply = call(state, LocalCommandKind::ListApprovals, vec![], caller, "");
            assert!(reply.ok);
            serde_json::from_slice(&reply.payload).unwrap()
        };
        let waiting = list(&state, &principal);
        let request = waiting.iter().find(|entry| entry.request.id == id).unwrap();
        assert_eq!(waiting.len(), 2);
        assert_eq!(request.retry_token, token);
        assert_eq!(Some(request.binding_code.clone()), repeat.binding_code);
        assert!(list(&state, &other).is_empty());
        let lookup = GetApprovalFrame::request_payload(id.clone());
        let foreign_lookup = call(&state, LocalCommandKind::GetApproval, lookup, &other, "");
        assert_eq!(foreign_lookup.error_code, APPROVAL_ERROR);
        assert!(foreign_lookup.payload.is_empty());
        let mut data = state.inner.lock().unwrap();
        let protected_index = data
            .approvals
            .iter()
            .position(|entry| entry.approval.request.id == id)
            .unwrap();
        let answered_at = now_wall_checked().unwrap();
        data.install_profile = InstallProfile::Protected;
        assert_eq!(
            answer(
                &mut data,
                protected_index,
                ApprovalAnswer::ApproveOnce,
                None,
                &principal,
                answered_at
            )
            .unwrap_err(),
            "Local approval is unavailable for this request or proof."
        );
        assert!(data.grants.is_empty());
        data.install_profile = InstallProfile::User;
        assert_eq!(
            data.approvals[protected_index].approval.click_approval,
            LocalClickApproval::RequiresPolicyDecision
        );
        assert_eq!(
            answer(
                &mut data,
                protected_index,
                ApprovalAnswer::ApproveOnce,
                None,
                &principal,
                answered_at
            )
            .unwrap_err(),
            "Local approval is unavailable for this request or proof."
        );
        assert!(data.grants.is_empty());
        let key = crate::approval_ops::tests::install_approver(&mut data, ApprovalGrade::G1);
        let eligible = queue(
            &mut data,
            &req,
            &verdict,
            &principal,
            ApprovalRequirement {
                min_grade: Some(ApprovalGrade::G0),
                policy_context: Some("a".repeat(64)),
                ..ApprovalRequirement::default()
            },
            answered_at,
        )
        .unwrap();
        assert_ne!(eligible.request.id, id);
        assert_eq!(
            eligible.click_approval,
            LocalClickApproval::RequiresUserPresence
        );
        assert!(matches!(
            data.approvals[protected_index].approval.request.state,
            ApprovalState::Expired { .. }
        ));
        data.receipt_owners.clear();
        data.recent_receipts.clear();
        let proof = prove(
            &mut data,
            &eligible.request.id,
            &principal,
            &req.target,
            &key,
            answered_at,
        );
        drop(data);
        let approve = |id: &str| {
            AnswerApprovalFrame::request_payload(id.to_owned(), ApprovalAnswer::ApproveOnce)
        };
        let replaced_id = id;
        let id = eligible.request.id;
        let prepare = GetApprovalFrame::request_payload(id.clone());
        let foreign_proof = call(
            &state,
            LocalCommandKind::PrepareQueuedApproval,
            prepare,
            &other,
            "",
        );
        assert_eq!(foreign_proof.error_code, APPROVAL_ERROR);
        assert!(foreign_proof.payload.is_empty());
        let mut altered = approve(&id);
        altered.extend_from_slice(&[0x22, 0x01, b'x']);
        let denied = call(
            &state,
            LocalCommandKind::AnswerApproval,
            altered,
            &principal,
            "",
        );
        assert_eq!(denied.error_code, APPROVAL_ERROR);
        let unauthorised = crate::local_dispatch::dispatch_local_command(
            &LocalRequestFrame {
                kind: LocalCommandKind::AnswerApproval as i32,
                payload: approve(&id),
                ..LocalRequestFrame::default()
            },
            &state,
            false,
            &principal,
        );
        assert_eq!(unauthorised.error_code, APPROVAL_ERROR);
        for (request, caller, argument) in [
            (&id, &principal, "/other-target"),
            (&id, &other, ""),
            (&old, &principal, ""),
            (&replaced_id, &principal, ""),
            (&strong, &principal, ""),
        ] {
            let reply = call(
                &state,
                LocalCommandKind::AnswerApproval,
                approve(request),
                caller,
                argument,
            );
            assert_eq!(reply.error_code, APPROVAL_ERROR);
        }
        let approved = AnswerApprovalFrame::request_payload_with_proof(
            id.clone(),
            ApprovalAnswer::ApproveOnce,
            serde_json::to_vec(&proof).unwrap(),
        );
        assert!(
            call(
                &state,
                LocalCommandKind::AnswerApproval,
                approved.clone(),
                &principal,
                ""
            )
            .ok
        );
        assert_eq!(
            call(
                &state,
                LocalCommandKind::AnswerApproval,
                approved,
                &principal,
                ""
            )
            .error_code,
            APPROVAL_ERROR
        );
        let deny = AnswerApprovalFrame::request_payload(strong, ApprovalAnswer::Deny);
        assert!(
            call(
                &state,
                LocalCommandKind::AnswerApproval,
                deny,
                &principal,
                ""
            )
            .ok
        );
        assert!(list(&state, &principal).is_empty());
        assert!(state.inner.lock().unwrap().approval_targets.is_empty());

        let reply = call(
            &state,
            LocalCommandKind::GetApproval,
            GetApprovalFrame::request_payload(id.clone()),
            &principal,
            "",
        );
        let restored: LocalApproval = serde_json::from_slice(&reply.payload).unwrap();
        {
            let data = state.inner.lock().unwrap();
            let grant = data
                .grants
                .iter()
                .find(|grant| grant.grant_id == id)
                .unwrap();
            assert_eq!(grant.rule_id, restored.request.rule_id);
            assert_eq!(
                grant.target_pattern,
                receipt_target_fingerprint(&restored.request.target)
            );
            assert_eq!(grant.grade, restored.request.required_grade);
            assert_eq!(
                grant.note,
                format!("{}:{}", restored.action_digest, "a".repeat(64))
            );
            assert!(matches_grant(
                &data,
                &id,
                &req,
                &principal,
                DecisionOrigin::Interactive
            ));
            let now = now_wall_checked().unwrap();
            assert_eq!(
                eligible_grants(&data, &req, &principal, now, DecisionOrigin::Interactive),
                vec![id.clone()]
            );
            assert!(
                eligible_grants(&data, &req, &other, now, DecisionOrigin::Interactive).is_empty()
            );
            assert!(
                eligible_grants(&data, &req, &principal, now, DecisionOrigin::ExternalSensor)
                    .is_empty()
            );
            req.session_id.push_str("-other");
            assert!(
                eligible_grants(&data, &req, &principal, now, DecisionOrigin::Interactive)
                    .is_empty()
            );
            req.session_id = restored.request.session_id;
            req.cwd = "/different".into();
            assert!(!matches_grant(
                &data,
                &id,
                &req,
                &principal,
                DecisionOrigin::Interactive
            ));
        }
        drop(state);
        let state = DaemonState::initialize(data_dir, state_dir, InstallProfile::User).unwrap();
        let get = |id: &str| -> LocalApproval {
            let reply = call(
                &state,
                LocalCommandKind::GetApproval,
                GetApprovalFrame::request_payload(id.into()),
                &principal,
                "",
            );
            serde_json::from_slice(&reply.payload).unwrap()
        };
        assert!(matches!(
            get(&old).request.state,
            ApprovalState::Expired { .. }
        ));
        let restored = get(&id);
        assert!(matches!(
            restored.request.state,
            ApprovalState::Approved { .. }
        ));
        assert!(state.inner.lock().unwrap().grants.is_empty());
        drop(state);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn an_approved_relative_read_matches_its_resolved_retry() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-approval-relative-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .unwrap();
        let principal = CallerPrincipal {
            uid: Some(101),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let resolved_target = "/srv/vault/release-notes.txt";
        let relative = DecideRequestFrame {
            request_id: "relative-read".into(),
            agent: "test-agent".into(),
            session_id: "session-relative".into(),
            target: "../vault/release-notes.txt".into(),
            cwd: "/srv/app".into(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            ..DecideRequestFrame::default()
        };
        let rule_id = "local.vault-read";
        {
            let mut data = state.inner.lock().unwrap();
            data.floor.doc.rules.push(FloorRuleRecord {
                action_class: FastActionClass::FileRead,
                verdict: FastVerdict::StepUp,
                match_kind: FloorMatchKind::Prefix,
                rule_id: rule_id.into(),
                pattern: "/srv/vault/".into(),
                agents: vec![],
            });
            data.packs.push(PolicyPack {
                id: "local.vault".into(),
                name: "Vault review".into(),
                description: String::new(),
                version: "1".into(),
                channel: "local".into(),
                rules: vec![PolicyRule {
                    id: rule_id.into(),
                    title: "Review vault reads".into(),
                    description: String::new(),
                    mode: Mode::Ask,
                    min_grade: ApprovalGrade::G0,
                    enabled: true,
                    locked: false,
                    matcher: RuleMatch {
                        action_classes: vec![ActionClass::FileRead],
                        target_prefixes: vec!["/srv/vault/".into()],
                        target_contains: vec![],
                        agents: vec![],
                    },
                    hits: 0,
                    would_ask_hits: 0,
                    would_block_hits: 0,
                    reason_template: String::new(),
                    cedar: None,
                }],
                declared_reads: Default::default(),
                key_id: None,
                signature: None,
            });
        }
        let first = state.decide_request(&relative, Some(&principal)).unwrap();
        assert_eq!(
            (first.verdict, first.rule_id.as_str()),
            (WireVerdict::Ask as i32, rule_id)
        );
        let mut data = state.inner.lock().unwrap();
        let shown = data
            .approvals
            .iter()
            .find(|entry| Some(&entry.approval.request.id) == first.approval_request_id.as_ref())
            .unwrap();
        assert_eq!(shown.approval.request.target, resolved_target);

        let resolved = relative.with_resolved_target().into_owned();
        assert_eq!(resolved.target, resolved_target);
        let key = crate::approval_ops::tests::install_approver(&mut data, ApprovalGrade::G1);
        let now = now_wall_checked().unwrap();
        let eligible = queue(
            &mut data,
            &resolved,
            &DecideVerdictFrame {
                verdict: WireVerdict::Ask as i32,
                rule_id: rule_id.into(),
                receipt_id: "rcp-relative".into(),
                ..DecideVerdictFrame::default()
            },
            &principal,
            ApprovalRequirement {
                min_grade: Some(ApprovalGrade::G0),
                policy_context: Some("b".repeat(64)),
                ..ApprovalRequirement::default()
            },
            now,
        )
        .unwrap();
        let id = eligible.request.id;
        let proof = prove(&mut data, &id, &principal, resolved_target, &key, now);
        let index = data
            .approvals
            .iter()
            .position(|entry| entry.approval.request.id == id)
            .unwrap();
        answer(
            &mut data,
            index,
            ApprovalAnswer::ApproveOnce,
            Some(proof),
            &principal,
            now,
        )
        .unwrap();

        let retry = DecideRequestFrame {
            request_id: "relative-read-retry".into(),
            ..relative.clone()
        };
        let resolved_retry = retry.with_resolved_target();
        assert_eq!(
            eligible_grants(
                &data,
                &resolved_retry,
                &principal,
                now,
                DecisionOrigin::Interactive
            ),
            vec![id.clone()],
            "the Grant from approving the resolved path covers the retried relative read"
        );
        assert!(
            eligible_grants(&data, &retry, &principal, now, DecisionOrigin::Interactive).is_empty(),
            "the unresolved text alone is a different action"
        );
        drop(data);
        drop(state);
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn all_grants_for_one_action_are_spent_before_return_and_ownership_survives_restart() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-approval-spend-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        let state =
            DaemonState::initialize(data_dir.clone(), state_dir.clone(), InstallProfile::User)
                .unwrap();
        let owner = CallerPrincipal {
            uid: Some(10),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let other = CallerPrincipal {
            uid: Some(11),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let now = now_wall_checked().unwrap();
        let req = DecideRequestFrame {
            session_id: "same-action".to_owned(),
            target: "/work/report.txt".to_owned(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            ..Default::default()
        };
        let ids = {
            let mut data = state.inner.lock().unwrap();
            let key = crate::approval_ops::tests::install_approver(&mut data, ApprovalGrade::G1);
            let mut pack = grdr_model::eval::essentials_pack();
            let rule = pack.rules.first().unwrap().clone();
            pack.rules = ["review.first", "review.second"]
                .into_iter()
                .map(|id| PolicyRule {
                    id: id.to_owned(),
                    mode: Mode::Ask,
                    min_grade: ApprovalGrade::G0,
                    enabled: true,
                    ..rule.clone()
                })
                .collect();
            data.packs.push(pack);
            let ids: Vec<_> = ["review.first", "review.second"]
                .iter()
                .map(|rule| {
                    let request = queue(
                        &mut data,
                        &req,
                        &DecideVerdictFrame {
                            rule_id: (*rule).to_owned(),
                            receipt_id: (*rule).to_owned(),
                            ..Default::default()
                        },
                        &owner,
                        ApprovalRequirement {
                            min_grade: Some(ApprovalGrade::G0),
                            policy_context: Some("a".repeat(64)),
                            ..Default::default()
                        },
                        now,
                    )
                    .unwrap();
                    let id = request.request.id;
                    let index = data
                        .approvals
                        .iter()
                        .position(|entry| entry.approval.request.id == id)
                        .unwrap();
                    let proof = prove(&mut data, &id, &owner, &req.target, &key, now);
                    answer(
                        &mut data,
                        index,
                        ApprovalAnswer::ApproveOnce,
                        Some(proof),
                        &owner,
                        now,
                    )
                    .unwrap();
                    id
                })
                .collect();
            let result = |ids| {
                Ok(EngineResultFrame {
                    verdict: WireVerdict::Allow as i32,
                    rule_id: "review.first".to_owned(),
                    consumed_grant_ids: ids,
                    ..Default::default()
                })
            };
            let foreign = crate::decision_outcome::resolve_outcome(
                &mut data,
                &req,
                None,
                result(ids.clone()),
                now,
                DecisionOrigin::Interactive,
                Some(&other),
            );
            assert_eq!(foreign.verdict, WireVerdict::Block);
            assert!(foreign.consumed_grant_ids.is_empty());
            for id in &ids {
                assert!(!grant_visible(&data, id, &other));
                assert!(grant_visible(&data, id, &owner));
            }
            let approved = crate::decision_outcome::resolve_outcome(
                &mut data,
                &req,
                None,
                result(ids.clone()),
                now,
                DecisionOrigin::Interactive,
                Some(&owner),
            );
            assert_eq!(approved.verdict, WireVerdict::Allow);
            assert_eq!(approved.consumed_grant_ids, ids);
            assert!(
                crate::decision::persist_grant_spends(&mut data, &approved.consumed_grant_ids)
                    .unwrap()
            );
            ids
        };
        drop(state);

        let state = DaemonState::initialize(data_dir, state_dir, InstallProfile::User).unwrap();
        let data = state.inner.lock().unwrap();
        assert!(ids.iter().all(|id| data.revoked_grant_ids.contains(id)));
        assert!(eligible_grants(&data, &req, &owner, now, DecisionOrigin::Interactive).is_empty());
        drop(data);
        drop(state);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn denial_and_unanswered_expiry_freeze_only_the_owners_session() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-approval-streak-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let data_dir = base.join("data");
        let state_dir = base.join("state");
        let state =
            DaemonState::initialize(data_dir.clone(), state_dir.clone(), InstallProfile::User)
                .unwrap();
        let owner = CallerPrincipal {
            uid: Some(10),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let other = CallerPrincipal {
            uid: Some(11),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let now = now_wall_checked().unwrap();
        let old = now
            .checked_sub(SignedDuration::from_secs(
                i64::try_from(embedded_limits().unwrap().local_approval_ttl_s).unwrap(),
            ))
            .unwrap();
        let mut req = DecideRequestFrame {
            session_id: "owner-session".to_owned(),
            target: "/work/report.txt".to_owned(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            ..Default::default()
        };
        let frame = DecideVerdictFrame {
            rule_id: "local.review".to_owned(),
            ..Default::default()
        };
        {
            let mut data = state.inner.lock().unwrap();
            for file in ["/work/first", "/work/second", "/work/third"] {
                req.target = file.to_owned();
                queue(
                    &mut data,
                    &req,
                    &frame,
                    &owner,
                    ApprovalRequirement::default(),
                    old,
                )
                .unwrap();
            }
            answer(&mut data, 0, ApprovalAnswer::Deny, None, &owner, old).unwrap();
        }
        let blocked = state.decide_request(&req, Some(&owner)).unwrap();
        assert_eq!(blocked.verdict, WireVerdict::Block as i32);
        assert_eq!(blocked.rule_id, "grdr.approval-streak");
        assert!(blocked.approval_request_id.is_none());
        drop(state);
        let state = DaemonState::initialize(data_dir, state_dir, InstallProfile::User).unwrap();
        assert_eq!(
            state.decide_request(&req, Some(&owner)).unwrap().rule_id,
            "grdr.approval-streak"
        );
        assert_ne!(
            state.decide_request(&req, Some(&other)).unwrap().rule_id,
            "grdr.approval-streak"
        );
        drop(state);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn tampered_queued_proof_and_escalated_policy_never_grant_or_allow() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-approval-sec-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .unwrap();
        let owner = CallerPrincipal {
            uid: Some(201),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let now = now_wall_checked().unwrap();
        let mut req_a = DecideRequestFrame {
            request_id: "sec-a".into(),
            agent: "test-agent".into(),
            session_id: "sec-session".into(),
            target: "/work/alpha.txt".into(),
            control_point: WireControlPoint::Hook as i32,
            action_class: WireActionClass::FileRead as i32,
            ..DecideRequestFrame::default()
        };
        let req_b = DecideRequestFrame {
            request_id: "sec-b".into(),
            target: "/work/beta.txt".into(),
            ..req_a.clone()
        };
        let (enrolled_key, id_a, id_b) = {
            let mut data = state.inner.lock().unwrap();
            let enrolled_key =
                crate::approval_ops::tests::install_approver(&mut data, ApprovalGrade::G1);
            data.floor.doc.rules.push(FloorRuleRecord {
                action_class: FastActionClass::FileRead,
                verdict: FastVerdict::StepUp,
                match_kind: FloorMatchKind::Prefix,
                rule_id: "local.review".into(),
                pattern: "/work/".into(),
                agents: vec![],
            });
            data.packs.push(PolicyPack {
                id: "local.sec".into(),
                name: "Security test pack".into(),
                description: String::new(),
                version: "1".into(),
                channel: "local".into(),
                rules: vec![PolicyRule {
                    id: "local.review".into(),
                    title: "Review reads".into(),
                    description: String::new(),
                    mode: Mode::Ask,
                    min_grade: ApprovalGrade::G0,
                    enabled: true,
                    locked: false,
                    matcher: RuleMatch {
                        action_classes: vec![ActionClass::FileRead],
                        target_prefixes: vec!["/work/".into()],
                        target_contains: vec![],
                        agents: vec![],
                    },
                    hits: 0,
                    would_ask_hits: 0,
                    would_block_hits: 0,
                    reason_template: String::new(),
                    cedar: None,
                }],
                declared_reads: Default::default(),
                key_id: None,
                signature: None,
            });
            let verdict_a = DecideVerdictFrame {
                rule_id: "local.review".into(),
                receipt_id: "rcp-sec-a".into(),
                ..Default::default()
            };
            let verdict_b = DecideVerdictFrame {
                rule_id: "local.review".into(),
                receipt_id: "rcp-sec-b".into(),
                ..Default::default()
            };
            let req_meta = || ApprovalRequirement {
                min_grade: Some(ApprovalGrade::G0),
                policy_context: Some("a".repeat(64)),
                ..Default::default()
            };
            let id_a = queue(&mut data, &req_a, &verdict_a, &owner, req_meta(), now)
                .unwrap()
                .request
                .id;
            let id_b = queue(&mut data, &req_b, &verdict_b, &owner, req_meta(), now)
                .unwrap()
                .request
                .id;
            (enrolled_key, id_a, id_b)
        };

        let call = |kind, payload| {
            crate::local_dispatch::dispatch_local_command(
                &LocalRequestFrame {
                    kind: kind as i32,
                    payload,
                    ..LocalRequestFrame::default()
                },
                &state,
                true,
                &owner,
            )
        };

        let prepare_a = call(
            LocalCommandKind::PrepareQueuedApproval,
            GetApprovalFrame::request_payload(id_a.clone()),
        );
        assert!(prepare_a.ok);
        let prepared_a: QueuedApprovalChallenge =
            serde_json::from_slice(&prepare_a.payload).unwrap();
        let challenge_bytes = prepared_a.statement.challenge().unwrap();

        let wrong_challenge = QueuedApprovalProof {
            daemon_challenge: "wrong-challenge".to_owned(),
            proof: StepUpProof {
                method: VerificationMethod::WindowsHello,
                algorithm: ProofAlgorithm::EcdsaP256Sha256,
                credential_id: "test-approver".to_owned(),
                signature_b64: enrolled_key.sign_b64(&challenge_bytes).unwrap(),
            },
        };
        let rogue_key = TestApproverKey::generate_ecdsa().unwrap();
        let unenrolled_proof = QueuedApprovalProof {
            daemon_challenge: prepared_a.statement.daemon_challenge.clone(),
            proof: StepUpProof {
                method: VerificationMethod::WindowsHello,
                algorithm: ProofAlgorithm::EcdsaP256Sha256,
                credential_id: "test-approver".to_owned(),
                signature_b64: rogue_key.sign_b64(&challenge_bytes).unwrap(),
            },
        };
        let valid_proof_a = QueuedApprovalProof {
            daemon_challenge: prepared_a.statement.daemon_challenge.clone(),
            proof: StepUpProof {
                method: VerificationMethod::WindowsHello,
                algorithm: ProofAlgorithm::EcdsaP256Sha256,
                credential_id: "test-approver".to_owned(),
                signature_b64: enrolled_key.sign_b64(&challenge_bytes).unwrap(),
            },
        };

        for bad_proof in [&wrong_challenge, &unenrolled_proof] {
            let reply = call(
                LocalCommandKind::AnswerApproval,
                AnswerApprovalFrame::request_payload_with_proof(
                    id_a.clone(),
                    ApprovalAnswer::ApproveOnce,
                    serde_json::to_vec(bad_proof).unwrap(),
                ),
            );
            assert_eq!(reply.error_code, APPROVAL_ERROR);
        }

        // Cross-request replay must fail.
        let replay_reply = call(
            LocalCommandKind::AnswerApproval,
            AnswerApprovalFrame::request_payload_with_proof(
                id_b.clone(),
                ApprovalAnswer::ApproveOnce,
                serde_json::to_vec(&valid_proof_a).unwrap(),
            ),
        );
        assert_eq!(replay_reply.error_code, APPROVAL_ERROR);

        // Passing proof on Deny must be refused without consuming pending state.
        let deny_with_proof = call(
            LocalCommandKind::AnswerApproval,
            AnswerApprovalFrame::request_payload_with_proof(
                id_b.clone(),
                ApprovalAnswer::Deny,
                serde_json::to_vec(&valid_proof_a).unwrap(),
            ),
        );
        assert_eq!(deny_with_proof.error_code, APPROVAL_ERROR);
        assert!(state.inner.lock().unwrap().grants.is_empty());

        // Approve A with freshly prepared challenge, then escalate rule from Ask -> Block.
        let prepare_a2 = call(
            LocalCommandKind::PrepareQueuedApproval,
            GetApprovalFrame::request_payload(id_a.clone()),
        );
        assert!(prepare_a2.ok);
        let prepared_a2: QueuedApprovalChallenge =
            serde_json::from_slice(&prepare_a2.payload).unwrap();
        let valid_proof_a2 = QueuedApprovalProof {
            daemon_challenge: prepared_a2.statement.daemon_challenge.clone(),
            proof: StepUpProof {
                method: VerificationMethod::WindowsHello,
                algorithm: ProofAlgorithm::EcdsaP256Sha256,
                credential_id: "test-approver".to_owned(),
                signature_b64: enrolled_key
                    .sign_b64(&prepared_a2.statement.challenge().unwrap())
                    .unwrap(),
            },
        };
        let approve_ok = call(
            LocalCommandKind::AnswerApproval,
            AnswerApprovalFrame::request_payload_with_proof(
                id_a.clone(),
                ApprovalAnswer::ApproveOnce,
                serde_json::to_vec(&valid_proof_a2).unwrap(),
            ),
        );
        assert!(approve_ok.ok);

        // Using proof_a2 a second time (after approval or replay) cannot mint another grant.
        assert_eq!(state.inner.lock().unwrap().grants.len(), 1);
        let replay_b = call(
            LocalCommandKind::AnswerApproval,
            AnswerApprovalFrame::request_payload_with_proof(
                id_b,
                ApprovalAnswer::ApproveOnce,
                serde_json::to_vec(&valid_proof_a2).unwrap(),
            ),
        );
        assert_eq!(replay_b.error_code, APPROVAL_ERROR);

        // Without a live policy engine, an approved local retry fails closed rather than trusting the floor.
        req_a.request_id = "sec-a-retry-without-engine".into();
        let no_engine_err = state.decide_request(&req_a, Some(&owner)).unwrap_err();
        assert_eq!(
            no_engine_err,
            "GRDR-DAEM-0004: current policy unavailable for the action"
        );

        {
            let mut data = state.inner.lock().unwrap();
            data.packs[0].rules[0].mode = Mode::Block;
            data.floor.doc.rules[0].verdict = FastVerdict::Deny;
            let escalated = crate::decision_outcome::resolve_outcome(
                &mut data,
                &req_a,
                None,
                Ok(EngineResultFrame {
                    verdict: WireVerdict::Block as i32,
                    rule_id: "local.review".to_owned(),
                    ..Default::default()
                }),
                now,
                DecisionOrigin::Interactive,
                Some(&owner),
            );
            assert_eq!(escalated.verdict, WireVerdict::Block);
            assert!(escalated.consumed_grant_ids.is_empty());
            assert_eq!(data.grants.len(), 1);
        }
        drop(state);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn queue_fairness_and_frozen_streak_capacity_prevent_cross_user_dos() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-approval-b1-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .unwrap();
        let noisy = CallerPrincipal {
            uid: Some(301),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let victim = CallerPrincipal {
            uid: Some(302),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let now = now_wall_checked().unwrap();
        let limits = embedded_limits().unwrap();
        {
            let mut data = state.inner.lock().unwrap();
            let frame = DecideVerdictFrame {
                rule_id: "local.review".to_owned(),
                receipt_id: "rcp-b1".to_owned(),
                ..Default::default()
            };
            let victim_req = DecideRequestFrame {
                session_id: "victim-session".to_owned(),
                target: "/work/victim.txt".to_owned(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::FileRead as i32,
                ..Default::default()
            };
            let victim_apr = queue(
                &mut data,
                &victim_req,
                &frame,
                &victim,
                ApprovalRequirement::default(),
                now,
            )
            .unwrap();
            for i in 0..limits.local_approval_queue_max.saturating_add(8) {
                let flood_req = DecideRequestFrame {
                    session_id: format!("flood-{i}"),
                    target: format!("/work/flood-{i}"),
                    control_point: WireControlPoint::Hook as i32,
                    action_class: WireActionClass::FileRead as i32,
                    ..Default::default()
                };
                queue(
                    &mut data,
                    &flood_req,
                    &frame,
                    &noisy,
                    ApprovalRequirement::default(),
                    now,
                )
                .unwrap();
            }
            assert!(data.approvals.len() <= limits.local_approval_queue_max);
            assert!(data.approvals.iter().any(|entry| {
                entry.approval.request.id == victim_apr.request.id
                    && pending(&entry.approval.request.state)
            }));

            // Active frozen streak slots fail closed rather than unfreezing any frozen session.
            data.approval_streaks.clear();
            for i in 0..limits.local_approval_sessions_max {
                data.approval_streaks.insert(
                    format!("frozen-{i:06}"),
                    grdr_store_local::StoredApprovalStreak {
                        count: grdr_model::APPROVAL_STREAK_LIMIT,
                        updated_at_unix_s: now
                            .as_second()
                            .saturating_sub(i64::try_from(i % 60).unwrap_or(0)),
                    },
                );
            }
            let fresh_req = DecideRequestFrame {
                session_id: "fresh-after-frozen-full".to_owned(),
                target: "/work/fresh.txt".to_owned(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::FileRead as i32,
                ..Default::default()
            };
            let refused = queue(
                &mut data,
                &fresh_req,
                &frame,
                &victim,
                ApprovalRequirement::default(),
                now,
            );
            assert!(refused.is_err());
            assert!(data.approval_streaks.contains_key("frozen-000000"));
            assert_eq!(
                data.approval_streaks.len(),
                limits.local_approval_sessions_max
            );
            // Once expired past the streak TTL, stale entries are reclaimed and admit new sessions.
            if let Some(first) = data.approval_streaks.get_mut("frozen-000000") {
                first.updated_at_unix_s = 0;
            }
            let admitted = queue(
                &mut data,
                &fresh_req,
                &frame,
                &victim,
                ApprovalRequirement::default(),
                now,
            );
            assert!(admitted.is_ok());
            assert!(!data.approval_streaks.contains_key("frozen-000000"));
            assert!(data.approval_streaks.len() <= limits.local_approval_sessions_max);

            // B2: Same-UID floods cannot evict or freeze-bomb a quiet single-item session.
            data.approvals.clear();
            data.approval_streaks.clear();
            let quiet_req = DecideRequestFrame {
                session_id: "same-uid-victim".to_owned(),
                target: "/work/quiet.txt".to_owned(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::FileRead as i32,
                ..Default::default()
            };
            let earlier = now.checked_sub(SignedDuration::from_secs(30)).unwrap();
            let quiet_apr = queue(
                &mut data,
                &quiet_req,
                &frame,
                &victim,
                ApprovalRequirement::default(),
                earlier,
            )
            .unwrap();
            let per_sess = (limits.local_approval_queue_max / 8).max(1);
            for sess_idx in 0..8usize {
                for item_idx in 0..per_sess {
                    let flood = DecideRequestFrame {
                        session_id: format!("same-uid-flood-{sess_idx}"),
                        target: format!("/work/flood-{sess_idx}-{item_idx}.txt"),
                        control_point: WireControlPoint::Hook as i32,
                        action_class: WireActionClass::FileRead as i32,
                        ..Default::default()
                    };
                    queue(
                        &mut data,
                        &flood,
                        &frame,
                        &victim,
                        ApprovalRequirement::default(),
                        now,
                    )
                    .unwrap();
                }
            }
            assert!(data.approvals.iter().any(|entry| {
                entry.approval.request.id == quiet_apr.request.id
                    && pending(&entry.approval.request.state)
            }));
            for i in 0..limits.local_approval_queue_max.saturating_add(16) {
                let single_flood = DecideRequestFrame {
                    session_id: format!("same-uid-single-{i}"),
                    target: format!("/work/single-{i}.txt"),
                    control_point: WireControlPoint::Hook as i32,
                    action_class: WireActionClass::FileRead as i32,
                    ..Default::default()
                };
                queue(
                    &mut data,
                    &single_flood,
                    &frame,
                    &victim,
                    ApprovalRequirement::default(),
                    now,
                )
                .unwrap();
            }
            assert!(!crate::approval_streaks::frozen(
                &data,
                &victim,
                "same-uid-victim",
                now
            ));

            // H4: Queueing still succeeds when queue_max active Approved apr- grants exist.
            data.approvals.clear();
            data.grants.clear();
            data.local_grant_owners.clear();
            for i in 0..limits.local_approval_queue_max {
                let mut apr = queue(
                    &mut data,
                    &DecideRequestFrame {
                        session_id: format!("grant-sess-{i}"),
                        target: format!("/work/granted-{i}.txt"),
                        control_point: WireControlPoint::Hook as i32,
                        action_class: WireActionClass::FileRead as i32,
                        ..Default::default()
                    },
                    &frame,
                    &victim,
                    ApprovalRequirement {
                        min_grade: Some(ApprovalGrade::G0),
                        policy_context: Some("a".repeat(64)),
                        ..Default::default()
                    },
                    now,
                )
                .unwrap();
                apr.request.state = ApprovalState::Approved {
                    grant_id: apr.request.id.clone(),
                    scope: GrantScope::Once,
                    decided_at: now,
                    note: String::new(),
                };
                if let Some(last) = data.approvals.last_mut() {
                    last.approval.request.state = apr.request.state.clone();
                    let grant = grant_for_request(last, now).unwrap();
                    data.grants.push(grant);
                }
            }
            let after_grants = queue(
                &mut data,
                &DecideRequestFrame {
                    session_id: "after-max-grants".to_owned(),
                    target: "/work/after-grants.txt".to_owned(),
                    control_point: WireControlPoint::Hook as i32,
                    action_class: WireActionClass::FileRead as i32,
                    ..Default::default()
                },
                &frame,
                &victim,
                ApprovalRequirement::default(),
                now,
            );
            assert!(after_grants.is_ok());
        }
        drop(state);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn hardening_checks_cover_owner_visibility_dedup_invalidation_and_identities() {
        let base = crate::dir_guard::private_ephemeral_base_dir()
            .join(format!("grdr-approval-h-{}", uuid::Uuid::now_v7().simple()));
        let state =
            DaemonState::initialize(base.join("data"), base.join("state"), InstallProfile::User)
                .unwrap();
        let owner = CallerPrincipal {
            uid: Some(401),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let other = CallerPrincipal {
            uid: Some(402),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let now = now_wall_checked().unwrap();

        {
            let mut data = state.inner.lock().unwrap();
            let key = crate::approval_ops::tests::install_approver(&mut data, ApprovalGrade::G1);
            data.packs.push(PolicyPack {
                id: "local.hardening".into(),
                name: "Hardening".into(),
                description: String::new(),
                version: "1".into(),
                channel: "local".into(),
                rules: vec![PolicyRule {
                    id: "local.h4".into(),
                    title: "H4 review".into(),
                    description: String::new(),
                    mode: Mode::Ask,
                    min_grade: ApprovalGrade::G0,
                    enabled: true,
                    locked: false,
                    matcher: RuleMatch {
                        action_classes: vec![ActionClass::FileRead],
                        target_prefixes: vec!["/work/".into()],
                        target_contains: vec![],
                        agents: vec![],
                    },
                    hits: 0,
                    would_ask_hits: 0,
                    would_block_hits: 0,
                    reason_template: String::new(),
                    cedar: None,
                }],
                declared_reads: Default::default(),
                key_id: None,
                signature: None,
            });

            // H6: control/bidi/whitespace identities refused.
            for bad_sid in [
                "sess\nforged",
                "sess one",
                "sess\u{2028}one",
                "sess\u{2060}one",
                "/Users/alice/secret",
            ] {
                let bad_session = DecideRequestFrame {
                    session_id: bad_sid.into(),
                    target: "/work/h6.txt".into(),
                    control_point: WireControlPoint::Hook as i32,
                    action_class: WireActionClass::FileRead as i32,
                    ..Default::default()
                };
                let ok_frame = DecideVerdictFrame {
                    rule_id: "local.h4".into(),
                    receipt_id: "rcp-h6".into(),
                    ..Default::default()
                };
                assert!(
                    queue(
                        &mut data,
                        &bad_session,
                        &ok_frame,
                        &owner,
                        ApprovalRequirement::default(),
                        now,
                    )
                    .is_err(),
                    "session_id {bad_sid:?} must be refused"
                );
            }
            let ok_frame = DecideVerdictFrame {
                rule_id: "local.h4".into(),
                receipt_id: "rcp-h6".into(),
                ..Default::default()
            };

            let ok_req = DecideRequestFrame {
                session_id: "sess-h4".into(),
                target: "/work/h4.txt".into(),
                control_point: WireControlPoint::Hook as i32,
                action_class: WireActionClass::FileRead as i32,
                ..Default::default()
            };
            let bad_rule = DecideVerdictFrame {
                rule_id: "local h4".into(),
                receipt_id: "rcp-h6b".into(),
                ..Default::default()
            };
            assert!(
                queue(
                    &mut data,
                    &ok_req,
                    &bad_rule,
                    &owner,
                    ApprovalRequirement::default(),
                    now,
                )
                .is_err()
            );

            // H1: non-apr local_grant_owners entry is invisible to another caller.
            data.local_grant_owners
                .insert("manual-grant-1".into(), owner.clone());
            assert!(grant_visible(&data, "manual-grant-1", &owner));
            assert!(!grant_visible(&data, "manual-grant-1", &other));

            // H3: preparing queued approval repeatedly deduplicates per request without filling pool.
            let apr = queue(
                &mut data,
                &ok_req,
                &ok_frame,
                &owner,
                ApprovalRequirement {
                    min_grade: Some(ApprovalGrade::G0),
                    policy_context: Some("b".repeat(64)),
                    ..Default::default()
                },
                now,
            )
            .unwrap();
            let entry = data
                .approvals
                .iter()
                .find(|e| e.approval.request.id == apr.request.id)
                .unwrap()
                .clone();
            for _ in 0..40 {
                crate::queued_proofs::prepare(&mut data, &entry, &owner, now).unwrap();
            }
            assert_eq!(data.pending_approvals.len(), 1);

            // H4: escalating Ask -> Block via apply_rule_mode_mutation invalidates pending & apr- grants.
            let apr2 = queue(
                &mut data,
                &DecideRequestFrame {
                    target: "/work/h4-grant.txt".into(),
                    ..ok_req.clone()
                },
                &ok_frame,
                &owner,
                ApprovalRequirement {
                    min_grade: Some(ApprovalGrade::G0),
                    policy_context: Some("b".repeat(64)),
                    ..Default::default()
                },
                now,
            )
            .unwrap();
            let proof2 = prove(
                &mut data,
                &apr2.request.id,
                &owner,
                "/work/h4-grant.txt",
                &key,
                now,
            );
            let idx2 = data
                .approvals
                .iter()
                .position(|e| e.approval.request.id == apr2.request.id)
                .unwrap();
            answer(
                &mut data,
                idx2,
                ApprovalAnswer::ApproveOnce,
                Some(proof2),
                &owner,
                now,
            )
            .unwrap();
            assert_eq!(data.grants.len(), 1);
            crate::rule_ops::apply_rule_mode_mutation(
                &mut data,
                "local.h4",
                Mode::Block,
                now,
                Some(&owner),
            )
            .unwrap();
            assert!(data.grants.is_empty());
            assert!(data.pending_approvals.is_empty());
            assert!(data.revoked_grant_ids.contains(&apr2.request.id));
            assert!(
                data.approvals
                    .iter()
                    .all(|e| !pending(&e.approval.request.state))
            );

            // H1: Cedar @id(...) sub-policy approvals & cold-start Essentials approvals invalidate cleanly.
            let sub_rule = PolicyPack {
                id: "local.sub".into(),
                name: "Sub-policy pack".into(),
                description: String::new(),
                version: "1".into(),
                channel: "local".into(),
                rules: vec![PolicyRule {
                    id: "local.parent".into(),
                    title: "Parent bundle".into(),
                    description: String::new(),
                    mode: Mode::Ask,
                    min_grade: ApprovalGrade::G0,
                    enabled: true,
                    locked: false,
                    matcher: RuleMatch {
                        action_classes: vec![ActionClass::FileRead],
                        target_prefixes: vec!["/work/".into()],
                        target_contains: vec![],
                        agents: vec![],
                    },
                    hits: 0,
                    would_ask_hits: 0,
                    would_block_hits: 0,
                    reason_template: String::new(),
                    cedar: Some(
                        "@id(\"local.sub.child\")\nforbid(principal, action, resource);".into(),
                    ),
                }],
                declared_reads: Default::default(),
                key_id: None,
                signature: None,
            };
            data.packs.push(sub_rule);
            let sub_pending = queue(
                &mut data,
                &ok_req,
                &DecideVerdictFrame {
                    rule_id: "local.sub.child".into(),
                    receipt_id: "rcp-sub".into(),
                    ..Default::default()
                },
                &owner,
                ApprovalRequirement {
                    min_grade: Some(ApprovalGrade::G0),
                    policy_context: Some("c".repeat(64)),
                    ..Default::default()
                },
                now,
            )
            .unwrap();
            let prev_sub = data.packs.clone();
            if let Some(pack) = data.packs.iter_mut().find(|p| p.id == "local.sub")
                && let Some(rule) = pack.rules.first_mut()
            {
                rule.mode = Mode::Block;
            }
            crate::approval_mutations::invalidate_approvals_for_rule_changes(
                &mut data, &prev_sub, now,
            );
            assert!(
                !data
                    .approvals
                    .iter()
                    .any(|e| e.approval.request.id == sub_pending.request.id
                        && pending(&e.approval.request.state))
            );

            let mut ess = grdr_model::eval::essentials_pack();
            if let Some(ask_rule) = ess.rules.iter_mut().find(|r| r.mode == Mode::Ask) {
                let ask_id = ask_rule.id.clone();
                ask_rule.mode = Mode::Block;
                data.packs.clear();
                let ess_pending = queue(
                    &mut data,
                    &ok_req,
                    &DecideVerdictFrame {
                        rule_id: ask_id,
                        receipt_id: "rcp-ess-cold".into(),
                        ..Default::default()
                    },
                    &owner,
                    ApprovalRequirement::default(),
                    now,
                )
                .unwrap();
                data.packs.push(ess);
                crate::approval_mutations::invalidate_approvals_for_rule_changes(
                    &mut data,
                    &[],
                    now,
                );
                assert!(
                    !data
                        .approvals
                        .iter()
                        .any(|e| e.approval.request.id == ess_pending.request.id
                            && pending(&e.approval.request.state))
                );
            }
        }
        drop(state);
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn answer_approval_rejects_request_that_expires_while_waiting_for_bundle_order() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-approval-exp-clock-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .expect("init daemon state");
        let caller = CallerPrincipal {
            uid: Some(501),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let payload = approvable(&state, &caller);
        let t0 = now_wall_checked().expect("clock");
        let expires_at = t0
            .checked_add(SignedDuration::from_millis(80))
            .expect("expiry");
        {
            let mut data = state.inner.lock().expect("lock");
            let entry = data.approvals.first_mut().expect("queued approval");
            entry.approval.request.state = ApprovalState::Pending { expires_at };
        }

        let order = state.bundle_order();
        let worker = {
            let state = state.clone();
            let caller = caller.clone();
            std::thread::spawn(move || {
                crate::local_dispatch::dispatch_local_command(
                    &LocalRequestFrame {
                        request_id: "ans-expired".into(),
                        kind: LocalCommandKind::AnswerApproval as i32,
                        payload,
                        ..LocalRequestFrame::default()
                    },
                    &state,
                    true,
                    &caller,
                )
            })
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while now_wall_checked().expect("clock") <= expires_at {
            assert!(
                std::time::Instant::now() < deadline,
                "clock must advance past expiry"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        drop(order);

        let reply = worker.join().expect("worker");
        assert!(!reply.ok, "expired approval must fail: {reply:?}");
        assert_eq!(reply.error_code, APPROVAL_ERROR);
        assert!(state.inner.lock().expect("lock").grants.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn answer_approval_reads_the_clock_after_waiting_for_bundle_order() {
        let base = crate::dir_guard::private_ephemeral_base_dir().join(format!(
            "grdr-approval-clock-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let state = DaemonState::initialize_unprivileged_for_test(
            base.join("data"),
            base.join("state"),
            InstallProfile::User,
        )
        .expect("init daemon state");
        let caller = CallerPrincipal {
            uid: Some(502),
            windows_sid: None,
            containment: crate::types::Containment::Standard,
            process_key: None,
            logon_session: None,
            peer_hold: None,
        };
        let payload = approvable(&state, &caller);

        let order = state.bundle_order();
        let worker = {
            let state = state.clone();
            let caller = caller.clone();
            std::thread::spawn(move || {
                crate::local_dispatch::dispatch_local_command(
                    &LocalRequestFrame {
                        request_id: "ans-clock".into(),
                        kind: LocalCommandKind::AnswerApproval as i32,
                        payload,
                        ..LocalRequestFrame::default()
                    },
                    &state,
                    true,
                    &caller,
                )
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(80));
        let released_at = now_wall_checked().expect("clock");
        drop(order);

        let reply = worker.join().expect("worker");
        assert!(reply.ok, "{reply:?}");
        let approved: LocalApproval = serde_json::from_slice(&reply.payload).expect("approval");
        let decided_at = match approved.request.state {
            ApprovalState::Approved { decided_at, .. } => decided_at,
            other => panic!("expected Approved, got {other:?}"),
        };
        assert!(
            decided_at >= released_at,
            "decided_at {decided_at} must be read after bundle_order released at {released_at}"
        );
        let granted_at = state
            .inner
            .lock()
            .expect("lock")
            .grants
            .first()
            .expect("once grant inserted")
            .granted_at;
        assert!(
            granted_at >= released_at,
            "granted_at {granted_at} must be read after bundle_order released at {released_at}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
