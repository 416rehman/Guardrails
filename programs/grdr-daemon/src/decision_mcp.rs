// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Trust checks and atomic attribute forwarding for verified `grdr-mcp` and `grdr-proxy` callers.

use std::collections::BTreeMap;

use grdr_model::{MAX_MCP_ATTR_BYTES, McpAttemptFacts, McpTransport, target_matches_server_id};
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
        && (req.target.starts_with("http://") || req.target.starts_with("https://"))
        && !req.target.contains('@');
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
