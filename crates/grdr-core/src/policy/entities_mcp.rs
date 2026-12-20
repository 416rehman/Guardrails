// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! MCP server and tool entities: server identity is the canonicalized entity id, local digest
//! pinning maps to `identity_pinned`, and org allow-list approval maps to `org.mcp-approved`.

use std::collections::{BTreeSet, HashMap, HashSet};

use cedar_policy::{Entity, EntityUid, RestrictedExpression};
use grdr_model::canonicalize_mcp_server_id;

use super::PolicyError;
use super::entities::{entity_uid, req_err};
use super::request_ctx::set_expr;
use super::request_mcp::EffectiveMcp;
use super::signals::CedarSignals;

/// The class an org-approved server and its tools carry; rules match it to build an allow-list.
pub(crate) const MCP_APPROVED_CLASS: &str = "org.mcp-approved";

pub(crate) struct McpToolResource {
    pub(crate) attrs: HashMap<String, RestrictedExpression>,
    pub(crate) parents: HashSet<EntityUid>,
    pub(crate) server: Entity,
}

pub(crate) fn server_attrs(
    transport: &str,
    pinned: bool,
    approved: bool,
    base_classes: &BTreeSet<String>,
) -> HashMap<String, RestrictedExpression> {
    HashMap::from([
        (
            "transport".into(),
            RestrictedExpression::new_string(transport.into()),
        ),
        (
            "identity_pinned".into(),
            RestrictedExpression::new_bool(pinned),
        ),
        (
            "classes".into(),
            set_expr(&with_approval_class(approved, base_classes)),
        ),
    ])
}

pub(crate) fn tool_resource(
    mcp: &EffectiveMcp,
    signals: &CedarSignals,
) -> Result<McpToolResource, PolicyError> {
    let server_id = canonicalize_mcp_server_id(&mcp.server_id).map_err(|err| {
        PolicyError::RequestBuildFailed {
            detail: format!("invalid MCP server id: {err}"),
        }
    })?;
    let server_uid = entity_uid("Grdr::McpServer", &server_id)?;
    let server = Entity::new(
        server_uid.clone(),
        server_attrs(
            &mcp.transport,
            mcp.server_pinned.unwrap_or(false),
            mcp.server_approved.unwrap_or(false),
            &BTreeSet::new(),
        ),
        HashSet::new(),
    )
    .map_err(req_err)?;
    let attrs = HashMap::from([
        (
            "manifest_pinned".into(),
            RestrictedExpression::new_bool(mcp.tool_approved.unwrap_or(false)),
        ),
        (
            "write_capable".into(),
            RestrictedExpression::new_bool(signals.write_capable),
        ),
        (
            "classes".into(),
            set_expr(&with_approval_class(
                mcp.server_approved.unwrap_or(false),
                &signals.resource_classes,
            )),
        ),
    ]);
    Ok(McpToolResource {
        attrs,
        parents: HashSet::from([server_uid]),
        server,
    })
}

fn with_approval_class(approved: bool, base: &BTreeSet<String>) -> BTreeSet<String> {
    let mut classes = base.clone();
    if approved {
        classes.insert(MCP_APPROVED_CLASS.into());
    }
    classes
}
