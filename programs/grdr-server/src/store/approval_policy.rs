// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Approval policy invariants: rule policy lookup, proof-grade validation,
//! requester self-approval checks, quorum vote validation, and checked grant signing (#581).

use grdr_comply::{CoApproverQuorumPolicy, PrivacyCeilingProfile, validate_works_council_quorum};
use grdr_core::policy::{CompileOptions, compile_packs_with_options};
use grdr_model::error::{CODE_POLICY_DENIED, CODE_POLICY_STEP_UP, CODE_STORE_IO};
use grdr_model::{
    ApprovalGrade, ApprovalRequest, CodedError, Grant, InstallProfile, KillSwitchState, PolicyPack,
};
use jiff::Timestamp;

use crate::auth::ApprovalProofMeta;

use super::StoreData;
use super::state_types::ApprovalQuorumVote;
use super::surfaces_comply_helpers::comply_to_coded;

const SELF_APPROVER: &str = "self";
const QUORUM_APPROVER: &str = "quorum";
const EVAL_SESSION: &str = "approval-policy-check";

pub(super) struct RuleApprovalPolicy {
    pub(super) min_grade: ApprovalGrade,
    pub(super) approver: String,
    pub(super) found: bool,
}

impl RuleApprovalPolicy {
    pub(super) fn requires_quorum(&self) -> bool {
        self.approver.trim().eq_ignore_ascii_case(QUORUM_APPROVER)
    }

    pub(super) fn allows_self_label(&self) -> bool {
        self.approver.trim().eq_ignore_ascii_case(SELF_APPROVER)
    }
}

/// Resolves a rule's minimum grade and approver kind from compiled active rules only.
/// Any compile failure or missing rule fails closed to `G3` and `admin`.
pub(super) fn rule_approval_policy(
    packs: &[PolicyPack],
    rule_id: &str,
    now: Timestamp,
) -> RuleApprovalPolicy {
    if let Ok(compiled) = compile_packs_with_options(
        packs,
        &KillSwitchState::Inactive,
        EVAL_SESSION,
        EVAL_SESSION,
        &CompileOptions::default(),
        now,
    ) && let Some(meta) = compiled.active_rules.iter().find(|r| r.rule_id == rule_id)
    {
        return RuleApprovalPolicy {
            min_grade: meta.min_grade,
            approver: meta.approver.clone(),
            found: true,
        };
    }
    RuleApprovalPolicy {
        min_grade: ApprovalGrade::G3,
        approver: "admin".to_owned(),
        found: false,
    }
}

/// Checks that the caller presented a verified step-up proof meeting `required_grade`,
/// refusing backup-eligible credentials at G2 and above.
pub(super) fn validate_approval_proof(
    required_grade: ApprovalGrade,
    proof: Option<&ApprovalProofMeta>,
) -> Result<&ApprovalProofMeta, CodedError> {
    let Some(proof) = proof else {
        return Err(CodedError::new(
            CODE_POLICY_STEP_UP,
            format!("Approval requires {required_grade:?} step-up proof, but none was provided."),
            format!(
                "Prove presence at {required_grade:?} with a passkey or registered step-up key and retry."
            ),
        ));
    };
    if proof.backup_eligible && required_grade >= ApprovalGrade::G2 {
        return Err(CodedError::new(
            CODE_POLICY_STEP_UP,
            format!(
                "Approval requires {required_grade:?} with a non-backup-eligible credential; this credential is backup-eligible."
            ),
            "Register and authenticate with a device-bound passkey or hardware security key.",
        ));
    }
    if proof.proven_grade < required_grade {
        return Err(CodedError::new(
            CODE_POLICY_STEP_UP,
            format!(
                "Approval requires {required_grade:?} step-up proof; provided {:?}.",
                proof.proven_grade
            ),
            format!("Approve with a credential that proves at least {required_grade:?}."),
        ));
    }
    Ok(proof)
}

/// Refuses self-approval unless running in local/standalone mode on a `User` profile device
/// for a compiled `G0` rule explicitly labelled `self`.
pub(super) fn check_self_approval(
    guard: &StoreData,
    req: &ApprovalRequest,
    actor: &str,
    requester_person: Option<&str>,
    effective_required_grade: ApprovalGrade,
    policy: &RuleApprovalPolicy,
    local: bool,
) -> Result<(), CodedError> {
    let actor = actor.trim();
    let is_self = actor.eq_ignore_ascii_case(req.session_id.trim())
        || requester_person.is_some_and(|person| person.trim().eq_ignore_ascii_case(actor))
        || req
            .requested_by
            .as_deref()
            .is_some_and(|person| person.trim().eq_ignore_ascii_case(actor));
    if !is_self {
        return Ok(());
    }
    let is_user_profile = guard
        .devices
        .iter()
        .find(|d| d.id == req.device_id)
        .is_some_and(|d| d.install_profile == InstallProfile::User);
    if local
        && is_user_profile
        && policy.found
        && effective_required_grade == ApprovalGrade::G0
        && policy.allows_self_label()
    {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_POLICY_DENIED,
        "The requester cannot approve their own request.",
        "Have a different authorized approver decide this request.",
    ))
}

/// Validates a quorum vote using `grdr_comply::validate_works_council_quorum` and re-validates
/// every stored vote against `required_grade` before issuing a grant.
pub(super) fn evaluate_quorum_vote(
    guard: &StoreData,
    org_id: &str,
    approval_id: &str,
    actor: &str,
    required_grade: ApprovalGrade,
    proof: &ApprovalProofMeta,
) -> Result<(Vec<ApprovalQuorumVote>, Option<ApprovalGrade>), CodedError> {
    let mut votes = guard
        .approval_quorum_by_org
        .get(org_id)
        .and_then(|by_id| by_id.get(approval_id))
        .cloned()
        .unwrap_or_default();
    let actor_trimmed = actor.trim();
    let new_vote = ApprovalQuorumVote {
        principal_id: actor_trimmed.to_owned(),
        proven_grade: proof.proven_grade,
        backup_eligible: proof.backup_eligible,
    };
    if let Some(existing) = votes
        .iter_mut()
        .find(|v| v.principal_id.trim().eq_ignore_ascii_case(actor_trimmed))
    {
        let existing_meta = ApprovalProofMeta {
            proof_ref: "quorum-vote".to_owned(),
            proven_grade: existing.proven_grade,
            backup_eligible: existing.backup_eligible,
        };
        if validate_approval_proof(required_grade, Some(&existing_meta)).is_err() {
            *existing = new_vote;
            return Ok((votes, None));
        }
    }
    votes.push(new_vote);
    if votes.len() < 2 {
        return Ok((votes, None));
    }
    let approvers: Vec<String> = votes.iter().map(|v| v.principal_id.clone()).collect();
    let policy = quorum_policy(guard, org_id);
    validate_works_council_quorum(approval_id, &approvers, &policy).map_err(comply_to_coded)?;
    let mut min_grade = proof.proven_grade;
    for vote in &votes {
        let vote_meta = ApprovalProofMeta {
            proof_ref: "quorum-vote".to_owned(),
            proven_grade: vote.proven_grade,
            backup_eligible: vote.backup_eligible,
        };
        let verified = validate_approval_proof(required_grade, Some(&vote_meta))?;
        min_grade = min_grade.min(verified.proven_grade);
    }
    Ok((votes, Some(min_grade)))
}

fn quorum_policy(guard: &StoreData, org_id: &str) -> CoApproverQuorumPolicy {
    let ceiling = guard.operator_ceiling();
    match guard.compliance_for(org_id) {
        Some(comp) => CoApproverQuorumPolicy {
            profile: ceiling.privacy_profile(comp.privacy_profile),
            co_approver_group: comp.co_approver_group.iter().cloned().collect(),
        },
        None => CoApproverQuorumPolicy {
            profile: ceiling.privacy_profile(PrivacyCeilingProfile::Standard),
            co_approver_group: Default::default(),
        },
    }
}

pub(super) fn remove_quorum_entry(data: &mut StoreData, org_id: &str, approval_id: &str) {
    let remove_org = match data.approval_quorum_by_org.get_mut(org_id) {
        Some(by_id) => {
            by_id.remove(approval_id);
            by_id.is_empty()
        }
        None => false,
    };
    if remove_org {
        data.approval_quorum_by_org.remove(org_id);
    }
}

pub(super) fn set_quorum_entry(
    data: &mut StoreData,
    org_id: &str,
    approval_id: &str,
    votes: Vec<ApprovalQuorumVote>,
) {
    data.approval_quorum_by_org
        .entry(org_id.to_owned())
        .or_default()
        .insert(approval_id.to_owned(), votes);
}

pub(super) fn sign_grant_with(
    grant: &mut Grant,
    sign_fn: impl FnOnce(&mut Grant) -> Result<(), grdr_crypto::CryptoError>,
) -> Result<(), CodedError> {
    sign_fn(grant).map_err(|_| {
        CodedError::new(
            CODE_STORE_IO,
            "Could not sign the approval grant.",
            "Check the server signing key and retry.",
        )
    })
}
