// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Approval decision invariants: verified step-up proof grade, backup-eligibility rejection,
//! requester self-approval prohibition, quorum validation, and fail-closed grant signing (#581).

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

/// Resolves a rule's minimum grade and approver kind from the organisation's packs.
/// Unknown rules or packs that fail to compile fail closed to `G3` and `admin`.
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
    if let Some(rule) = packs
        .iter()
        .flat_map(|p| p.rules.iter())
        .find(|r| r.id == rule_id)
    {
        return RuleApprovalPolicy {
            min_grade: rule.min_grade,
            approver: "admin".to_owned(),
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
/// refusing backup-eligible credentials at G2 and above. Returns the proven grade to record.
pub(super) fn validate_approval_proof(
    required_grade: ApprovalGrade,
    proof: Option<&ApprovalProofMeta>,
) -> Result<ApprovalGrade, CodedError> {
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
    Ok(proof.proven_grade)
}

/// Refuses self-approval unless the device runs the `User` profile and the rule is a `G0` rule
/// explicitly allowing `self` approval.
pub(super) fn check_self_approval(
    guard: &StoreData,
    req: &ApprovalRequest,
    actor: &str,
    requester_person: Option<&str>,
    effective_required_grade: ApprovalGrade,
    policy: &RuleApprovalPolicy,
) -> Result<(), CodedError> {
    let is_self = actor.eq_ignore_ascii_case(&req.session_id)
        || requester_person.is_some_and(|person| person.eq_ignore_ascii_case(actor));
    if !is_self {
        return Ok(());
    }
    let is_user_profile = guard
        .devices
        .iter()
        .find(|d| d.id == req.device_id)
        .is_some_and(|d| d.install_profile == InstallProfile::User);
    if is_user_profile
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

/// Validates a quorum vote using `grdr_comply::validate_works_council_quorum`.
/// Returns `Ok(None)` while waiting for the second distinct approver, or `Ok(Some(grade))`
/// with the lowest proven grade across all quorum votes once quorum is met.
pub(super) fn evaluate_quorum_vote(
    guard: &StoreData,
    org_id: &str,
    approval_id: &str,
    actor: &str,
    proven_grade: ApprovalGrade,
) -> Result<(Vec<ApprovalQuorumVote>, Option<ApprovalGrade>), CodedError> {
    let mut votes = guard
        .approval_quorum
        .get(approval_id)
        .cloned()
        .unwrap_or_default();
    votes.push(ApprovalQuorumVote {
        principal_id: actor.to_owned(),
        proven_grade,
    });
    if votes.len() < 2 {
        return Ok((votes, None));
    }
    let approvers: Vec<String> = votes.iter().map(|v| v.principal_id.clone()).collect();
    let policy = quorum_policy(guard, org_id);
    validate_works_council_quorum(approval_id, &approvers, &policy).map_err(comply_to_coded)?;
    let min_grade = votes
        .iter()
        .map(|v| v.proven_grade)
        .min()
        .unwrap_or(proven_grade);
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
