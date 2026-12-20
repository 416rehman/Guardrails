// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_fastpath::FastVerdict;
use grdr_model::{ControlPoint, ProvenanceSource};
use grdr_wire::messages::{
    DecideRequestFrame, EngineAuthoredRecord, EngineResultFrame, WireControlPoint, WireVerdict,
};

pub(crate) use crate::decision_mcp::TrustedMcpBroker;
use crate::decision_mcp::{collect_allowed_attributes, validate_mcp_attempt_facts};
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

fn parse_proxy_attempt_with_provenance(
    req: &DecideRequestFrame,
    provenance: ProvenanceSource,
    claimed_session_id: Option<&str>,
) -> Option<grdr_model::ActionAttempt> {
    if req.raw_payload.is_empty() {
        return None;
    }
    let expected_cp =
        WireControlPoint::from_wire_i32(req.control_point).and_then(WireControlPoint::to_model)?;
    if !matches!(
        expected_cp,
        ControlPoint::Proxy | ControlPoint::McpBroker | ControlPoint::Gateway
    ) {
        return None;
    }
    let attempt = serde_json::from_slice::<grdr_model::ActionAttempt>(&req.raw_payload).ok()?;
    let cp_matches = attempt.control_point == expected_cp
        || (provenance == ProvenanceSource::Claimed
            && attempt.control_point == ControlPoint::Connector);
    let expected_session = claimed_session_id.unwrap_or(req.session_id.as_str());
    (attempt.provenance == provenance && cp_matches && attempt.session_id == expected_session)
        .then_some(attempt)
}

pub(crate) fn claimed_session_for_payload(
    origin: DecisionOrigin,
    resolved: Option<&crate::session_lineage::ResolvedCallerSession>,
) -> Option<&str> {
    (origin == DecisionOrigin::Interactive)
        .then_some(resolved)
        .flatten()
        .map(|r| r.claimed_session_id.as_deref().unwrap_or(""))
}

fn parse_mediated_proxy_attempt(
    origin: DecisionOrigin,
    req: &DecideRequestFrame,
    claimed_session_id: Option<&str>,
) -> Option<grdr_model::ActionAttempt> {
    parse_mediated_attempt_with_trust(
        origin,
        TrustedMcpBroker::from_origin(origin),
        req,
        claimed_session_id,
    )
}

fn parse_mediated_attempt_with_trust(
    origin: DecisionOrigin,
    mcp_trust: TrustedMcpBroker,
    req: &DecideRequestFrame,
    claimed_session_id: Option<&str>,
) -> Option<grdr_model::ActionAttempt> {
    let cp = WireControlPoint::from_wire_i32(req.control_point)?;
    let trusted = match cp {
        WireControlPoint::McpBroker => {
            origin == DecisionOrigin::SupervisedProxy || mcp_trust.is_trusted()
        }
        WireControlPoint::Proxy | WireControlPoint::Gateway => {
            origin == DecisionOrigin::SupervisedProxy
        }
        _ => false,
    };
    if !trusted {
        return None;
    }
    let attempt =
        parse_proxy_attempt_with_provenance(req, ProvenanceSource::Mediated, claimed_session_id)?;
    if cp == WireControlPoint::McpBroker {
        validate_mcp_attempt_facts(origin, req, &attempt)?;
    }
    Some(attempt)
}

pub(crate) fn payload_claims_mediated(req: &DecideRequestFrame) -> bool {
    parse_proxy_attempt_with_provenance(req, ProvenanceSource::Mediated, None).is_some()
}

pub(crate) fn proxy_payload_is_mediated(origin: DecisionOrigin, req: &DecideRequestFrame) -> bool {
    parse_mediated_proxy_attempt(origin, req, None).is_some()
}

fn proxy_payload_is_claimed(req: &DecideRequestFrame, claimed_session_id: Option<&str>) -> bool {
    parse_proxy_attempt_with_provenance(req, ProvenanceSource::Claimed, claimed_session_id)
        .is_some()
}

#[cfg(test)]
pub(crate) fn effective_control_point(
    origin: DecisionOrigin,
    req: &DecideRequestFrame,
) -> WireControlPoint {
    effective_control_point_for_session(origin, req, None)
}

#[cfg(test)]
pub(crate) fn effective_control_point_for_session(
    origin: DecisionOrigin,
    req: &DecideRequestFrame,
    claimed_session_id: Option<&str>,
) -> WireControlPoint {
    effective_control_point_with_trust(
        origin,
        TrustedMcpBroker::from_origin(origin),
        req,
        claimed_session_id,
    )
}

pub(crate) fn effective_control_point_with_trust(
    origin: DecisionOrigin,
    mcp_trust: TrustedMcpBroker,
    req: &DecideRequestFrame,
    claimed_session_id: Option<&str>,
) -> WireControlPoint {
    let parsed =
        WireControlPoint::from_wire_i32(req.control_point).unwrap_or(WireControlPoint::Hook);
    if matches!(
        parsed,
        WireControlPoint::Proxy | WireControlPoint::McpBroker | WireControlPoint::Gateway
    ) && parse_mediated_attempt_with_trust(origin, mcp_trust, req, claimed_session_id).is_none()
    {
        return if proxy_payload_is_claimed(req, claimed_session_id) {
            WireControlPoint::Connector
        } else {
            WireControlPoint::Hook
        };
    }
    parsed
}

#[cfg(test)]
pub(crate) fn effective_model_control_point(
    origin: DecisionOrigin,
    req: &DecideRequestFrame,
) -> ControlPoint {
    effective_control_point(origin, req)
        .to_model()
        .unwrap_or(ControlPoint::Hook)
}

pub(crate) fn effective_model_control_point_for_session(
    origin: DecisionOrigin,
    req: &DecideRequestFrame,
    claimed_session_id: Option<&str>,
) -> ControlPoint {
    effective_model_control_point_with_trust(
        origin,
        TrustedMcpBroker::from_origin(origin),
        req,
        claimed_session_id,
    )
}

pub(crate) fn effective_model_control_point_with_trust(
    origin: DecisionOrigin,
    mcp_trust: TrustedMcpBroker,
    req: &DecideRequestFrame,
    claimed_session_id: Option<&str>,
) -> ControlPoint {
    effective_control_point_with_trust(origin, mcp_trust, req, claimed_session_id)
        .to_model()
        .unwrap_or(ControlPoint::Hook)
}

#[cfg(test)]
pub(crate) fn verified_provenance_for_request(
    origin: DecisionOrigin,
    req: &DecideRequestFrame,
) -> ProvenanceSource {
    verified_provenance_for_request_for_session(origin, req, None)
}

#[cfg(test)]
pub(crate) fn verified_provenance_for_request_for_session(
    origin: DecisionOrigin,
    req: &DecideRequestFrame,
    claimed_session_id: Option<&str>,
) -> ProvenanceSource {
    verified_provenance_with_trust(
        origin,
        TrustedMcpBroker::from_origin(origin),
        req,
        claimed_session_id,
    )
}

pub(crate) fn verified_provenance_with_trust(
    origin: DecisionOrigin,
    mcp_trust: TrustedMcpBroker,
    req: &DecideRequestFrame,
    claimed_session_id: Option<&str>,
) -> ProvenanceSource {
    if matches!(
        origin,
        DecisionOrigin::BuiltInSensor | DecisionOrigin::ExternalSensor
    ) {
        return ProvenanceSource::Observed;
    }
    match WireControlPoint::from_wire_i32(req.control_point) {
        Some(WireControlPoint::Hook | WireControlPoint::PostHook | WireControlPoint::Connector) => {
            ProvenanceSource::Claimed
        }
        Some(WireControlPoint::Proxy | WireControlPoint::McpBroker | WireControlPoint::Gateway) => {
            if parse_mediated_attempt_with_trust(origin, mcp_trust, req, claimed_session_id)
                .is_some()
            {
                ProvenanceSource::Mediated
            } else if proxy_payload_is_claimed(req, claimed_session_id) {
                ProvenanceSource::Claimed
            } else {
                ProvenanceSource::Unverified
            }
        }
        _ => ProvenanceSource::Unverified,
    }
}

pub(crate) fn origin_may_spend_grants(origin: DecisionOrigin, req: &DecideRequestFrame) -> bool {
    match origin {
        DecisionOrigin::Interactive => true,
        DecisionOrigin::SupervisedProxy => proxy_payload_is_mediated(origin, req),
        DecisionOrigin::BuiltInSensor | DecisionOrigin::ExternalSensor => false,
    }
}

#[cfg(test)]
pub(crate) fn extract_trusted_proxy_attributes(
    req: &DecideRequestFrame,
    origin: DecisionOrigin,
) -> BTreeMap<String, String> {
    extract_trusted_proxy_attributes_for_session(req, origin, None)
}

#[cfg(test)]
pub(crate) fn extract_trusted_proxy_attributes_for_session(
    req: &DecideRequestFrame,
    origin: DecisionOrigin,
    claimed_session_id: Option<&str>,
) -> BTreeMap<String, String> {
    extract_trusted_attributes_with_trust(
        req,
        origin,
        TrustedMcpBroker::from_origin(origin),
        claimed_session_id,
    )
}

pub(crate) fn extract_trusted_attributes_with_trust(
    req: &DecideRequestFrame,
    origin: DecisionOrigin,
    mcp_trust: TrustedMcpBroker,
    claimed_session_id: Option<&str>,
) -> BTreeMap<String, String> {
    let Ok(cp) = WireControlPoint::try_from(req.control_point) else {
        return BTreeMap::new();
    };
    let Some(attempt) =
        parse_mediated_attempt_with_trust(origin, mcp_trust, req, claimed_session_id)
    else {
        return BTreeMap::new();
    };
    collect_allowed_attributes(cp, origin, mcp_trust, attempt)
}
