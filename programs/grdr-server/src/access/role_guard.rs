// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What a custom role change needs beyond `role.assign`, and the audit record it leaves.
//!
//! A caller never changes a role it holds itself, so `role.assign` cannot raise its own access.
//! A change that adds a widening permission, or one the caller does not hold, needs a fresh
//! step-up proof (design/21 section 6, D-31). Every change is recorded with its organisation, realm
//! and kind of actor, the role's permission digests before and after and whether it widened
//! (design/21 section 12).

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::sha256_hex;
use grdr_model::AuditEntry;
use grdr_model::error::CODE_POLICY_DENIED;
use grdr_proto::common::ErrorClass;
use grdr_schema::access::catalogue;
use jiff::Timestamp;
use uuid::Uuid;

use super::custom_roles::CustomRole;
use crate::auth::{AuthContext, PrincipalKind};
use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
use crate::step_up::require_step_up;
use crate::store::AppState;

/// One custom role change, with the role as it was and as it is.
pub(crate) enum RoleChange<'a> {
    Created(&'a CustomRole),
    Updated {
        before: &'a CustomRole,
        after: &'a CustomRole,
    },
    Deleted(&'a CustomRole),
}

impl RoleChange<'_> {
    pub(crate) fn role_id(&self) -> &str {
        match self {
            Self::Created(role) | Self::Deleted(role) => &role.id,
            Self::Updated { after, .. } => &after.id,
        }
    }

    fn operation(&self) -> &'static str {
        match self {
            Self::Created(_) => "access.role.created",
            Self::Updated { .. } => "access.role.updated",
            Self::Deleted(_) => "access.role.deleted",
        }
    }

    fn before(&self) -> &[String] {
        match self {
            Self::Created(_) => &[],
            Self::Updated { before, .. } | Self::Deleted(before) => &before.permissions,
        }
    }

    fn after(&self) -> &[String] {
        match self {
            Self::Created(after) | Self::Updated { after, .. } => &after.permissions,
            Self::Deleted(_) => &[],
        }
    }
}

/// Refuses a change to role `id` from `before` to `after` permissions that the caller may not
/// make, before anything is stored.
pub(crate) fn check(
    state: &AppState,
    auth: &AuthContext,
    id: &str,
    before: &[String],
    after: &[String],
) -> Result<(), ApiError> {
    if auth.roles.iter().any(|held| held == id) {
        return Err(denied(
            "SELF_ROLE_CHANGE_FORBIDDEN",
            format!("You hold `{id}`, so you cannot change it."),
            "Ask another owner of your organisation to change this role.",
        ));
    }
    let added = added(before, after);
    if added.is_empty() {
        return Ok(());
    }
    let held = super::held_permissions(state, auth);
    if added.iter().any(|p| widens(p) || !held.contains(*p)) {
        require_step_up(auth)?;
    }
    Ok(())
}

/// The audit record of `change`: the organisation, realm and kind of actor, the role's permission
/// digests before and after, and whether it widened.
pub(crate) fn audit_entry(auth: &AuthContext, change: &RoleChange<'_>) -> AuditEntry {
    AuditEntry {
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp: Timestamp::now(),
        kind: change.operation().to_owned(),
        actor: auth.principal_id.clone(),
        summary: summary(auth, change),
        target: format!("org/{}/role/{}", auth.tenant_id, change.role_id()),
        organisation: Some(auth.tenant_id.clone()),
        policy_change: None,
    }
}

fn summary(auth: &AuthContext, change: &RoleChange<'_>) -> String {
    let added = added(change.before(), change.after());
    let widening: Vec<&str> = added.iter().copied().filter(|p| widens(p)).collect();
    let widening = if widening.is_empty() {
        "no".to_owned()
    } else {
        format!("yes ({})", widening.join(", "))
    };
    let actor_kind = match auth.kind {
        PrincipalKind::Person => "human",
        PrincipalKind::ServiceAccount | PrincipalKind::Device => "service",
        PrincipalKind::AgentSession => "agent",
    };
    format!(
        "Custom role `{}`: permissions {} -> {}; widening: {widening}; realm: organisation; actor kind: {actor_kind}",
        change.role_id(),
        digest(change.before()),
        digest(change.after()),
    )
}

/// The digest of a permission set, or `none` for no role.
fn digest(permissions: &[String]) -> String {
    if permissions.is_empty() {
        return "none".to_owned();
    }
    format!("sha256:{}", sha256_hex(permissions.join("\n").as_bytes()))
}

fn added<'a>(before: &[String], after: &'a [String]) -> BTreeSet<&'a str> {
    after
        .iter()
        .filter(|p| !before.contains(p))
        .map(String::as_str)
        .collect()
}

fn widens(permission: &str) -> bool {
    catalogue()
        .ok()
        .and_then(|c| c.permission(permission))
        .is_none_or(|p| p.widens)
}

fn denied(reason: &str, message: String, fix: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::PermissionDenied,
        grdr_code: CODE_POLICY_DENIED.into(),
        reason: reason.into(),
        class: ErrorClass::Permission,
        message,
        fix: fix.into(),
        metadata: BTreeMap::new(),
    })
}
