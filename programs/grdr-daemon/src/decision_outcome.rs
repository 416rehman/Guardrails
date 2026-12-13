// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;

use grdr_fastpath::FastVerdict;
use grdr_wire::messages::{
    DecideRequestFrame, EngineAuthoredRecord, EngineResultFrame, WireVerdict,
};
use jiff::Timestamp;

use crate::approval_ops::available_step_up;
use crate::decision::{ApprovalRequirement, DecisionFreeze};
use crate::grant_ops::verify_matching_active_grant;
use crate::p8_scrub::scrub_p8_text;
use crate::state::{CallerPrincipal, DaemonData, DaemonLifecycle};
use crate::types::DecisionOrigin;

/// Rule id of a decision refused because the request is larger than one message may be.
pub(crate) const RULE_REQUEST_TOO_LARGE: &str = "system.request-too-large";

/// Why the engine gave no result for a decision.
pub(crate) enum EngineMiss {
    /// No engine verdict: none runs here, or it is down, restarting, over its queue cap or
    /// bypassed. The floor decides.
    Unavailable(String),
    /// The request does not fit one message to the engine (`GRDR-DAEM-0018`). It is blocked
    /// whole, never shortened, and the engine and the device's health are untouched.
    TooLarge(String),
}

pub(crate) struct EngineOutcome {
    pub(crate) verdict: WireVerdict,
    pub(crate) rule_id: String,
    pub(crate) reason: String,
    pub(crate) labels: Vec<String>,
    pub(crate) floor_fallback: bool,
    pub(crate) degraded_reason: String,
    pub(crate) consumed_grant_ids: Vec<String>,
    pub(crate) authored_records: Vec<EngineAuthoredRecord>,
    pub(crate) approval: Option<ApprovalRequirement>,
}

#[cfg(test)]
pub(crate) fn resolve_outcome(
    guard: &mut DaemonData,
    req: &DecideRequestFrame,
    freeze: Option<DecisionFreeze>,
    engine_outcome: Result<EngineResultFrame, EngineMiss>,
    now: Timestamp,
    origin: DecisionOrigin,
    caller: Option<&CallerPrincipal>,
) -> EngineOutcome {
    resolve_outcome_with_lineage(
        guard,
        req,
        None,
        freeze,
        engine_outcome,
        now,
        origin,
        caller,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_outcome_with_lineage(
    guard: &mut DaemonData,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    freeze: Option<DecisionFreeze>,
    engine_outcome: Result<EngineResultFrame, EngineMiss>,
    now: Timestamp,
    origin: DecisionOrigin,
    caller: Option<&CallerPrincipal>,
) -> EngineOutcome {
    if let Some(freeze) = freeze {
        let (rule, reason, degraded_reason, labels) = match freeze {
            DecisionFreeze::KillSwitch(reason) => {
                ("system.kill-switch", reason, "kill-switch", Vec::new())
            }
            DecisionFreeze::ApprovalStreak => (
                "grdr.approval-streak",
                format!(
                    "Session frozen after {} consecutive denied or unanswered approvals.",
                    grdr_model::APPROVAL_STREAK_LIMIT
                ),
                "",
                vec!["session:frozen".to_owned()],
            ),
        };
        return EngineOutcome {
            verdict: WireVerdict::Block,
            rule_id: rule.to_owned(),
            reason,
            labels,
            floor_fallback: false,
            degraded_reason: degraded_reason.to_owned(),
            consumed_grant_ids: Vec::new(),
            authored_records: Vec::new(),
            approval: None,
        };
    }
    match engine_outcome {
        Ok(mut res) => {
            let in_recovery = guard.lifecycle.is_recovery();
            if !in_recovery {
                guard.lifecycle = DaemonLifecycle::Healthy;
                guard.degraded_reason.clear();
            }
            let mut approved_rules = BTreeSet::new();
            let verified_grants = res.consumed_grant_ids.is_empty()
                || (!in_recovery
                    && res
                        .consumed_grant_ids
                        .iter()
                        .enumerate()
                        .all(|(index, id)| {
                            let Some(grant) =
                                guard.grants.iter().find(|grant| grant.grant_id == *id)
                            else {
                                return false;
                            };
                            let rule = grant.rule_id.as_str();
                            (index != 0 || rule == res.rule_id)
                                && approved_rules.insert(rule)
                                && verify_matching_active_grant(
                                    guard, id, req, resolved, rule, now, origin, caller,
                                )
                                .is_some()
                        }));
            let mut verdict = match WireVerdict::try_from(res.verdict) {
                Ok(WireVerdict::Unspecified) | Err(_) => WireVerdict::Block,
                Ok(valid) => valid,
            };
            let mut approval = ApprovalRequirement::from_engine(&mut res);
            let mut rule_id = res.rule_id;
            if verdict == WireVerdict::Ask && origin != DecisionOrigin::Interactive {
                verdict = available_step_up(guard, &rule_id);
            }
            let mut reason = scrub_p8_text(&res.reason);
            if !verified_grants {
                verdict = WireVerdict::Block;
                rule_id = "system.invalid-grant-claim".to_string();
                reason = "rejected unverified or mismatched engine grant claim".to_string();
                approved_rules.clear();
            }
            let (floor_v, floor_rule_id, floor_msg) = guard.floor.evaluate_with_approvals(
                req.action_class,
                &req.agent,
                &req.target,
                &req.command_line,
                &approved_rules,
            );
            match floor_v {
                FastVerdict::Deny => {
                    verdict = WireVerdict::Block;
                    rule_id = floor_rule_id;
                    reason = format!("floor non-weakening override ({floor_msg})");
                }
                FastVerdict::StepUp if verdict != WireVerdict::Block => {
                    approval =
                        ApprovalRequirement::for_floor(approval, verdict, rule_id == floor_rule_id);
                    verdict = if origin == DecisionOrigin::Interactive {
                        WireVerdict::Ask
                    } else {
                        available_step_up(guard, &floor_rule_id)
                    };
                    rule_id = floor_rule_id;
                    reason = format!("floor non-weakening override ({floor_msg})");
                }
                FastVerdict::StepUp | FastVerdict::Allow => {}
            }
            EngineOutcome {
                verdict,
                rule_id,
                reason,
                labels: res.labels,
                floor_fallback: false,
                degraded_reason: guard.lifecycle.recovery_reason_string().unwrap_or_default(),
                consumed_grant_ids: if verdict == WireVerdict::Allow {
                    res.consumed_grant_ids
                } else {
                    Vec::new()
                },
                authored_records: res.authored_records,
                approval: approval.filter(|_| verdict == WireVerdict::Ask),
            }
        }
        Err(EngineMiss::TooLarge(reason)) => EngineOutcome {
            verdict: WireVerdict::Block,
            rule_id: RULE_REQUEST_TOO_LARGE.to_owned(),
            reason,
            labels: Vec::new(),
            floor_fallback: false,
            degraded_reason: guard.lifecycle.recovery_reason_string().unwrap_or_default(),
            consumed_grant_ids: Vec::new(),
            authored_records: Vec::new(),
            approval: None,
        },
        Err(EngineMiss::Unavailable(err_reason)) => {
            let (fast_v, rule_id, msg) = guard.floor.evaluate_overload_fallback(
                req.action_class,
                req.control_point,
                &req.agent,
                &req.target,
                &req.command_line,
            );
            let verdict = match fast_v {
                FastVerdict::Allow => WireVerdict::Allow,
                FastVerdict::StepUp if origin == DecisionOrigin::Interactive => WireVerdict::Ask,
                FastVerdict::StepUp => available_step_up(guard, &rule_id),
                FastVerdict::Deny => WireVerdict::Block,
            };
            if !guard.lifecycle.is_recovery() {
                guard.degraded_reason = "overload".to_string();
                guard.lifecycle = DaemonLifecycle::Degraded;
            }
            let outcome_degraded = guard
                .lifecycle
                .recovery_reason_string()
                .unwrap_or_else(|| "overload".to_string());
            EngineOutcome {
                verdict,
                rule_id,
                reason: format!("{msg} ({})", scrub_p8_text(&err_reason)),
                labels: Vec::new(),
                floor_fallback: true,
                degraded_reason: outcome_degraded,
                consumed_grant_ids: Vec::new(),
                authored_records: Vec::new(),
                approval: (fast_v == FastVerdict::StepUp).then(ApprovalRequirement::default),
            }
        }
    }
}
