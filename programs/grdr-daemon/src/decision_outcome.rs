// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_fastpath::FastVerdict;
use grdr_wire::messages::{
    DecideRequestFrame, EngineAuthoredRecord, EngineResultFrame, WireControlPoint, WireVerdict,
};

pub(crate) use crate::decision_mcp::{
    TrustedMcpBroker, claimed_session_for_payload, effective_control_point_with_trust,
    extract_trusted_attributes_with_trust,
};
#[cfg(test)]
pub(crate) use crate::decision_mcp::{
    effective_control_point, effective_model_control_point, extract_trusted_proxy_attributes,
    verified_provenance_for_request,
};
pub(crate) use crate::decision_mcp::{
    effective_model_control_point_for_session, effective_model_control_point_with_trust,
    origin_may_spend_grants, payload_claims_mediated, proxy_payload_is_mediated,
    verified_provenance_with_trust,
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
    pub(crate) approval_denied: bool,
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

#[cfg(test)]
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
    resolve_outcome_with_trust(
        guard,
        req,
        resolved,
        freeze,
        engine_outcome,
        now,
        origin,
        TrustedMcpBroker::from_origin(origin),
        caller,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_outcome_with_trust(
    guard: &mut DaemonData,
    req: &DecideRequestFrame,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
    freeze: Option<DecisionFreeze>,
    engine_outcome: Result<EngineResultFrame, EngineMiss>,
    now: Timestamp,
    origin: DecisionOrigin,
    mcp_trust: TrustedMcpBroker,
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
            approval_denied: false,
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
            let mut approval_denied = res.approval_denied;
            if !verified_grants {
                verdict = WireVerdict::Block;
                rule_id = "system.invalid-grant-claim".to_string();
                reason = "rejected unverified or mismatched engine grant claim".to_string();
                approved_rules.clear();
                approval_denied = false;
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
                    approval_denied = false;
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
                    approval_denied = false;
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
                approval_denied,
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
            approval_denied: false,
        },
        Err(EngineMiss::Unavailable(err_reason)) => {
            let claimed = claimed_session_for_payload(origin, resolved);
            let effective_cp = effective_control_point_with_trust(origin, mcp_trust, req, claimed);
            let (fast_v, rule_id, msg) = guard.floor.evaluate_overload_fallback(
                req.action_class,
                effective_cp as i32,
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
                approval_denied: false,
            }
        }
    }
}

pub(crate) fn validate_control_point_for_origin(
    origin: DecisionOrigin,
    req: &DecideRequestFrame,
) -> Result<(), String> {
    if (req.session_owner_uid.is_some() || req.session_owner_windows_sid.is_some())
        && origin != DecisionOrigin::SupervisedProxy
    {
        return Err(
            "GRDR-DAEM-0004: session owner attribution requires the daemon-supervised proxy peer"
                .into(),
        );
    }
    if crate::session_owners::parse_carried_proxy_principal(req).is_err() {
        return Err("GRDR-DAEM-0004: invalid session owner attribution".into());
    }
    let control_point = req.control_point;
    if control_point == WireControlPoint::Sensor as i32
        && !matches!(
            origin,
            DecisionOrigin::BuiltInSensor | DecisionOrigin::ExternalSensor
        )
    {
        return Err("GRDR-DAEM-0004: sensor decisions require the dedicated sensor path".into());
    }
    if control_point == WireControlPoint::Proxy as i32 && origin != DecisionOrigin::SupervisedProxy
    {
        return Err(
            "GRDR-DAEM-0022: proxy decisions require the daemon-supervised proxy peer".into(),
        );
    }
    if origin == DecisionOrigin::SupervisedProxy
        && !matches!(
            WireControlPoint::try_from(control_point),
            Ok(WireControlPoint::Proxy
                | WireControlPoint::McpBroker
                | WireControlPoint::Gateway
                | WireControlPoint::Connector)
        )
    {
        return Err(
            "GRDR-DAEM-0022: supervised proxy peer may only request proxy, gateway, broker, or connector control points"
                .into(),
        );
    }
    Ok(())
}
/// Returns allowlisted host-stamped `wsl.*` attributes for `BuiltInSensor` decisions only.
pub(crate) fn extract_trusted_sensor_attributes(
    req: &DecideRequestFrame,
    origin: DecisionOrigin,
    host_sensor_attributes: Option<&BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    const SENSOR_ALLOWED_KEYS: &[&str] = &["wsl.session_id", "wsl.vm_id", "wsl.distro"];
    let mut out = BTreeMap::new();
    if origin != DecisionOrigin::BuiltInSensor
        || req.control_point != WireControlPoint::Sensor as i32
    {
        return out;
    }
    let Some(attrs) = host_sensor_attributes else {
        return out;
    };
    for key in SENSOR_ALLOWED_KEYS {
        if let Some(value) = attrs.get(*key)
            && value.len() <= 256
            && !value.chars().any(char::is_control)
        {
            out.insert((*key).to_owned(), value.clone());
        }
    }
    out
}
