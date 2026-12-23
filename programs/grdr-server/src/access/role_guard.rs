// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What a custom role change needs beyond `role.assign`, and the audit record it leaves.
//!
//! A caller never changes a role it holds itself, so `role.assign` cannot raise its own access.
//! A change that adds a widening permission, or one the caller does not hold, needs a fresh
//! step-up proof (design/21 section 6, D-31). Every change is recorded with its organisation, realm
//! and kind of actor, the role's permission digests before and after and whether it widened
//! (design/21 section 12).

use std::collections::BTreeSet;

use grdr_crypto::sha256_hex;
use grdr_model::AuditEntry;
use grdr_schema::access::catalogue;
use jiff::Timestamp;
use uuid::Uuid;

use super::RoleSource;
use super::custom_roles::CustomRole;
use super::refusal;
use crate::auth::{AuthContext, PrincipalKind};
use crate::connect_error::ApiError;
use crate::step_up::require_step_up;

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
/// make, before anything is stored. Pass `&state.kv` so mutating checks bypass `RoleCache`.
pub(crate) fn check(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    id: &str,
    before: &[String],
    after: &[String],
) -> Result<(), ApiError> {
    if auth.roles.iter().any(|held| held == id) {
        return Err(refusal::denied(
            "SELF_ROLE_CHANGE_FORBIDDEN",
            format!("You hold `{id}`, so you cannot change it."),
            "Ask another owner of your organisation to change this role.",
        ));
    }
    require_authority(roles, auth, &added(before, after))
}

/// Refuses granting `added` permissions unless the caller holds each one and none widens access;
/// otherwise the caller needs a fresh step-up proof. Pass `&state.kv` for mutating checks.
pub(super) fn require_authority(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    added: &BTreeSet<&str>,
) -> Result<(), ApiError> {
    if added.is_empty() {
        return Ok(());
    }
    let held = super::held_permissions(roles, auth);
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
        org_id: Some(auth.tenant_id.clone()),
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
    format!(
        "Custom role `{}`: permissions {} -> {}; widening: {widening}; {}",
        change.role_id(),
        digest(change.before()),
        digest(change.after()),
        actor_suffix(auth),
    )
}

/// The realm and kind of actor every access audit summary ends with.
pub(super) fn actor_suffix(auth: &AuthContext) -> String {
    let actor_kind = match auth.kind {
        PrincipalKind::Person => "human",
        PrincipalKind::ServiceAccount | PrincipalKind::Device | PrincipalKind::IdentityProvider => {
            "service"
        }
        PrincipalKind::AgentSession => "agent",
    };
    format!("realm: organisation; actor kind: {actor_kind}")
}

/// The digest of a permission set, or `none` for no role.
pub(super) fn digest(permissions: &[String]) -> String {
    if permissions.is_empty() {
        return "none".to_owned();
    }
    format!("sha256:{}", sha256_hex(permissions.join("\n").as_bytes()))
}

pub(super) fn added<'a>(before: &[String], after: &'a [String]) -> BTreeSet<&'a str> {
    after
        .iter()
        .filter(|p| !before.contains(p))
        .map(String::as_str)
        .collect()
}

pub(super) fn widens(permission: &str) -> bool {
    catalogue()
        .ok()
        .and_then(|c| c.permission(permission))
        .is_none_or(|p| p.widens)
}
