// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Unconditional joint Cedar + session-rule + declassification evaluation (`D-02`, `D-28`).

use std::collections::BTreeSet;

use grdr_model::eval::ObligationKind;
use grdr_model::{
    ActionAttempt, ActionClass, ApprovalGrade, CommandParseStatus, ControlPointCaps, ExecutedVerb,
    Grant, Mode, TimelockAllowance, Verdict,
};
use jiff::Timestamp;

use super::caps::{Entropy, Obligation, generate_retry_token};
use super::matrix::degrade_verdict;
use super::verdict::VerdictEvalOutput;
use crate::analyze::{TargetAnalysis, normalize_attempt_target};
use crate::session::SessionRuleState;
use crate::session::file_labels::WrittenFileLabels;
use crate::session::rules::DynamicSessionEscalation;
use crate::session::taint::DeclassificationDecision;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionEvalOutcome {
    pub verdict_output: VerdictEvalOutput,
    pub declassification_consumed: bool,
    pub matched_session_rule: bool,
}

#[allow(
    clippy::too_many_arguments,
    reason = "joint policy merger requires Cedar output, session state, written-file index, grants, caps, and timestamp"
)]
pub(crate) fn merge_cedar_with_session(
    attempt: &ActionAttempt,
    command_status: CommandParseStatus,
    analysis: &TargetAnalysis,
    mut cedar_out: VerdictEvalOutput,
    session_state: Option<&SessionRuleState>,
    external_files: Option<&WrittenFileLabels>,
    content_sha256: Option<&str>,
    egress_payload: Option<&[u8]>,
    grants: &[Grant],
    eligible_grant_ids: Option<&BTreeSet<String>>,
    caps: &ControlPointCaps,
    device_max_grade: ApprovalGrade,
    entropy: &mut dyn Entropy,
    now: Timestamp,
) -> SessionEvalOutcome {
    let mut sess_esc = evaluate_session_escalation(
        attempt,
        analysis,
        session_state,
        external_files,
        content_sha256,
    );

    let is_search_tool = attempt
        .attributes
        .get("search.tool")
        .is_some_and(|v| v == "true");
    if (matches!(
        attempt.action_class,
        ActionClass::Exec | ActionClass::Elevate
    ) || (attempt.action_class == ActionClass::FileRead && is_search_tool))
        && command_status == CommandParseStatus::Unresolved
    {
        let opaque = opaque_command_escalation();
        let take_opaque = sess_esc
            .as_ref()
            .is_none_or(|cur| escalation_rank(&opaque) > escalation_rank(cur));
        if take_opaque {
            sess_esc = Some(opaque);
        }
    }

    let Some(esc) = sess_esc else {
        return SessionEvalOutcome {
            verdict_output: cedar_out,
            declassification_consumed: false,
            matched_session_rule: false,
        };
    };

    cedar_out.hit_session_rule = true;

    if is_declassifiable_flow_rule(&esc.rule_id)
        && let Some(state) = session_state
    {
        let payload_bytes = egress_payload.unwrap_or(attempt.target.as_bytes());
        let decision = state.taint.verify_egress_declassification(
            &state.session_id,
            attempt.action_class,
            payload_bytes,
            attempt.target.trim(),
            now.as_millisecond(),
        );
        if decision == DeclassificationDecision::VerifiedMatch {
            let consumed = cedar_out.verdict == Verdict::Allow;
            return SessionEvalOutcome {
                verdict_output: cedar_out,
                declassification_consumed: consumed,
                matched_session_rule: true,
            };
        }
    }

    if esc.verdict == Verdict::StepUp
        && let Some(grant) =
            find_matching_session_grant(attempt, &esc, grants, eligible_grant_ids, now)
    {
        if cedar_out.verdict == Verdict::Allow {
            let gid = grant.grant_id.clone();
            if cedar_out.grant_id.is_none() {
                cedar_out.grant_id = Some(gid.clone());
            }
            if !cedar_out.consumed_grant_ids.contains(&gid) {
                cedar_out.consumed_grant_ids.push(gid.clone());
            }
            cedar_out.would_be = cedar_out.would_be.or(Some(Verdict::StepUp));
            if cedar_out.top_rule_id.is_none() {
                cedar_out.top_rule_id = Some(esc.rule_id);
                cedar_out.top_pack_id = Some("session".into());
                cedar_out.mode_applied = Some(Mode::Ask);
                cedar_out.reason = format!("Allowed by active approval grant {gid}.");
                cedar_out.next_step = "Action permitted within grant expiry window.".into();
            }
        }
        return SessionEvalOutcome {
            verdict_output: cedar_out,
            declassification_consumed: false,
            matched_session_rule: true,
        };
    }

    let cedar_v_rank = verdict_rank(cedar_out.verdict);
    let sess_v_rank = verdict_rank(esc.verdict);
    let cedar_grade = cedar_out.required_grade.unwrap_or(ApprovalGrade::G0);
    let combined_grade = cedar_grade.max(esc.min_grade);
    let combined_verdict = if sess_v_rank > cedar_v_rank {
        esc.verdict
    } else {
        cedar_out.verdict
    };
    let sess_rank = (sess_v_rank, grade_rank(esc.min_grade));
    let cedar_rank = (cedar_v_rank, grade_rank(cedar_grade));
    let sess_wins_top = sess_rank > cedar_rank;

    let mut blocked_non_self = matches!(cedar_out.mode_applied, Some(Mode::Block))
        || (cedar_out.verdict == Verdict::StepUp && !cedar_out.local_click_eligible);

    cedar_out.verdict = combined_verdict;
    cedar_out.would_be = None;
    cedar_out.grant_id = None;
    cedar_out.consumed_grant_ids.clear();
    cedar_out.transform = None;

    if sess_wins_top {
        cedar_out.top_rule_id = Some(esc.rule_id.clone());
        cedar_out.top_pack_id = Some("session".into());
        cedar_out.mode_applied = Some(match combined_verdict {
            Verdict::Deny => Mode::Block,
            _ => Mode::Ask,
        });
        cedar_out.reason = esc.reason;
        cedar_out.next_step = esc.next_step;
        if combined_verdict == Verdict::Deny || combined_grade >= ApprovalGrade::G3 {
            blocked_non_self = true;
        }
    }

    if combined_verdict == Verdict::Deny {
        cedar_out.executed_verb =
            degrade_verdict(Verdict::Deny, caps, false, TimelockAllowance::Unavailable);
        cedar_out.retry_token = None;
        cedar_out.local_click_eligible = false;
        cedar_out.required_grade = Some(combined_grade);
    } else if combined_verdict == Verdict::StepUp {
        let min_grade_ok = device_max_grade >= combined_grade;
        cedar_out.executed_verb = degrade_verdict(
            Verdict::StepUp,
            caps,
            min_grade_ok,
            TimelockAllowance::Unavailable,
        );
        cedar_out.required_grade = Some(combined_grade);
        cedar_out.local_click_eligible = !blocked_non_self
            && combined_grade <= ApprovalGrade::G2
            && cedar_out.executed_verb != ExecutedVerb::ObserveOnly;
        if cedar_out.executed_verb == ExecutedVerb::DenyWithRetryToken
            && cedar_out.retry_token.is_none()
        {
            match generate_retry_token(entropy) {
                Ok(token) => cedar_out.retry_token = Some(token),
                Err(_) => {
                    cedar_out.verdict = Verdict::Deny;
                    cedar_out.mode_applied = Some(Mode::Block);
                    cedar_out.executed_verb =
                        degrade_verdict(Verdict::Deny, caps, false, TimelockAllowance::Unavailable);
                    cedar_out.local_click_eligible = false;
                }
            }
        }
        let notify_kind = if combined_grade >= ApprovalGrade::G2 {
            ObligationKind::NotifySponsor
        } else {
            ObligationKind::NotifyUser
        };
        if cedar_out.executed_verb != ExecutedVerb::Deny
            && !cedar_out.obligations.iter().any(|o| o.kind == notify_kind)
        {
            cedar_out.obligations.push(Obligation {
                kind: notify_kind,
                rule_id: cedar_out.top_rule_id.clone(),
                detail: "Notify designated approver for session escalation step-up.".into(),
            });
        }
    }

    SessionEvalOutcome {
        verdict_output: cedar_out,
        declassification_consumed: false,
        matched_session_rule: true,
    }
}

fn evaluate_session_escalation(
    attempt: &ActionAttempt,
    analysis: &TargetAnalysis,
    session_state: Option<&SessionRuleState>,
    external_files: Option<&WrittenFileLabels>,
    content_sha256: Option<&str>,
) -> Option<DynamicSessionEscalation> {
    if let Some(state) = session_state {
        return state.pre_evaluate_verdict_escalation_with_files(
            attempt,
            analysis,
            external_files,
            content_sha256,
        );
    }
    if let Some(ext) = external_files {
        let scratch = SessionRuleState::new(&attempt.session_id);
        return scratch.pre_evaluate_verdict_escalation_with_files(
            attempt,
            analysis,
            Some(ext),
            content_sha256,
        );
    }
    None
}

fn find_matching_session_grant<'a>(
    attempt: &ActionAttempt,
    esc: &DynamicSessionEscalation,
    grants: &'a [Grant],
    eligible_grant_ids: Option<&BTreeSet<String>>,
    now: Timestamp,
) -> Option<&'a Grant> {
    let match_attempt = normalized_grant_attempt(attempt);
    grants.iter().find(|g| {
        grant_rule_matches_session(&g.rule_id, &esc.rule_id)
            && eligible_grant_ids.is_none_or(|ids| ids.contains(&g.grant_id))
            && g.grade >= esc.min_grade
            && g.matches(&match_attempt, now)
    })
}

fn grant_rule_matches_session(grant_rule_id: &str, session_rule_id: &str) -> bool {
    grant_rule_id == session_rule_id
        || (session_rule_id == "session.ext.cred-net-escalation"
            && grant_rule_id == "session.tainted-exfil-escalation")
        || (session_rule_id == "session.tainted-exfil-escalation"
            && grant_rule_id == "session.ext.cred-net-escalation")
}

fn normalized_grant_attempt(attempt: &ActionAttempt) -> ActionAttempt {
    if matches!(
        attempt.action_class,
        ActionClass::FileRead | ActionClass::FileWrite | ActionClass::FileDelete
    ) {
        return attempt.clone();
    }
    let (norm, _) = normalize_attempt_target(attempt.action_class, &attempt.target);
    let mut cloned = attempt.clone();
    if !norm.is_empty() {
        cloned.target = norm;
    }
    cloned
}

fn is_declassifiable_flow_rule(rule_id: &str) -> bool {
    matches!(
        rule_id,
        "session.ext.secret-to-sink"
            | "session.secret-to-sink"
            | "session.ext.cred-net-escalation"
            | "session.tainted-exfil-escalation"
    )
}

fn opaque_command_escalation() -> DynamicSessionEscalation {
    DynamicSessionEscalation {
        rule_id: "session.opaque-command".into(),
        verdict: Verdict::StepUp,
        min_grade: ApprovalGrade::G1,
        reason:
            "Opaque shell construct (subshell, backtick, or encoded command) requires approval."
                .into(),
        next_step: "Review the expanded command and approve in Respond before retrying.".into(),
    }
}

const fn verdict_rank(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Deny => 4,
        Verdict::StepUp => 3,
        Verdict::Defer | Verdict::Modify => 2,
        Verdict::Allow => 1,
    }
}

const fn grade_rank(grade: ApprovalGrade) -> u8 {
    match grade {
        ApprovalGrade::G3 => 4,
        ApprovalGrade::G2 => 3,
        ApprovalGrade::G1 => 2,
        ApprovalGrade::G0 => 1,
    }
}

fn escalation_rank(esc: &DynamicSessionEscalation) -> (u8, u8) {
    (verdict_rank(esc.verdict), grade_rank(esc.min_grade))
}
