// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Trust checks and atomic attribute forwarding for verified `grdr-mcp` and `grdr-proxy` callers.

use std::collections::BTreeMap;

use grdr_model::{
    ControlPoint, MAX_MCP_ATTR_BYTES, McpAttemptFacts, McpTransport, ProvenanceSource,
    has_url_userinfo, target_matches_server_id,
};
use grdr_wire::messages::{DecideRequestFrame, WireActionClass, WireControlPoint};

use crate::types::DecisionOrigin;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustedMcpBroker {
    None,
    VerifiedSibling,
    SupervisedProxy,
}

impl TrustedMcpBroker {
    pub(crate) fn from_origin(origin: DecisionOrigin) -> Self {
        if origin == DecisionOrigin::SupervisedProxy {
            Self::SupervisedProxy
        } else {
            Self::None
        }
    }

    pub(crate) fn is_trusted(self) -> bool {
        !matches!(self, Self::None)
    }
}

fn is_safe_http_url(target: &str) -> bool {
    let Some((scheme, _)) = target.split_once("://") else {
        return false;
    };
    (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        && !has_url_userinfo(target)
}

pub(crate) fn validate_mcp_attempt_facts(
    origin: DecisionOrigin,
    req: &DecideRequestFrame,
    attempt: &grdr_model::ActionAttempt,
) -> Option<()> {
    let Some(facts) = McpAttemptFacts::read_strict(&attempt.attributes).ok()? else {
        return Some(());
    };
    let action = WireActionClass::from_wire_i32(req.action_class);
    let url_connect_from_proxy = origin == DecisionOrigin::SupervisedProxy
        && action == Some(WireActionClass::McpConnect)
        && facts.transport == McpTransport::Http
        && is_safe_http_url(&req.target)
        && is_safe_http_url(&attempt.target);
    if matches!(
        action,
        Some(WireActionClass::McpCall | WireActionClass::McpConnect)
    ) && !url_connect_from_proxy
        && (!target_matches_server_id(&req.target, &facts.server_id)
            || !target_matches_server_id(&attempt.target, &facts.server_id))
    {
        return None;
    }
    Some(())
}

pub(crate) fn collect_allowed_attributes(
    cp: WireControlPoint,
    origin: DecisionOrigin,
    mcp_trust: TrustedMcpBroker,
    attempt: grdr_model::ActionAttempt,
) -> BTreeMap<String, String> {
    const PROXY_KEYS: &[&str] = &[
        "content.secret",
        "content.secret.rule",
        "cloud.verified",
        "cloud.provider",
        "cloud.account",
        "cloud.project",
        "tenant.verified",
        "tenant.provider",
        "tenant.id",
        "github.owner",
    ];
    let mut out = BTreeMap::new();
    match cp {
        WireControlPoint::McpBroker
            if origin == DecisionOrigin::SupervisedProxy || mcp_trust.is_trusted() =>
        {
            if McpAttemptFacts::read_strict(&attempt.attributes)
                .ok()
                .flatten()
                .is_none()
            {
                return out;
            }
            for key in McpAttemptFacts::ALL_ATTRIBUTE_KEYS {
                if let Some(value) = attempt.attributes.get(key) {
                    out.insert(key.to_owned(), value.clone());
                }
            }
        }
        WireControlPoint::Proxy if origin == DecisionOrigin::SupervisedProxy => {
            for (k, v) in attempt.attributes {
                if PROXY_KEYS.contains(&k.as_str()) && v.len() <= MAX_MCP_ATTR_BYTES {
                    out.insert(k, v);
                }
            }
        }
        _ => {}
    }
    out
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
