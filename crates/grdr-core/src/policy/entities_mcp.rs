// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! MCP server and tool entities: the server's identity is the entity id, and its approval is the
//! `identity_pinned` attribute and the `org.mcp-approved` class on the server and on its tools.

use std::collections::{BTreeSet, HashMap, HashSet};

use cedar_policy::{Entity, EntityUid, RestrictedExpression};

use super::PolicyError;
use super::entities::{entity_uid, req_err};
use super::request::EffectiveMcp;
use super::request_ctx::set_expr;
use super::signals::CedarSignals;

/// The class an approved server and its tools carry; rules match it to build an allow-list.
pub(crate) const MCP_APPROVED_CLASS: &str = "org.mcp-approved";

pub(crate) struct McpToolResource {
    pub(crate) attrs: HashMap<String, RestrictedExpression>,
    pub(crate) parents: HashSet<EntityUid>,
    pub(crate) server: Entity,
}

pub(crate) fn server_attrs(
    transport: &str,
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
            RestrictedExpression::new_bool(approved),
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
    let server_uid = entity_uid("Grdr::McpServer", &mcp.server_id)?;
    let server = Entity::new(
        server_uid.clone(),
        server_attrs(
            &mcp.transport,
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
