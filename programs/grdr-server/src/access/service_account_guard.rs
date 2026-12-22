// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What a change to a service account needs beyond `role.assign`, and the audit record it leaves.
//!
//! A caller never changes, rotates or deletes its own account, so `role.assign` cannot raise its
//! own access. Binding or rotating a role the organisation does not define is refused rather than
//! granting nothing silently. Every mutating check reads directly from durable KV so stale or
//! negative `RoleCache` entries cannot bypass authorization. A change that adds a widening
//! permission, or one the caller does not hold, needs a fresh step-up proof (design/21 section 6,
//! D-31); a service account has no approval key, so automation never widens anything.

use std::collections::BTreeSet;

use grdr_model::AuditEntry;
use jiff::Timestamp;
use uuid::Uuid;

use super::refusal;
use super::role_guard::{self, actor_suffix, added, widens};
use super::service_accounts::ServiceAccount;
use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::store::kv::DurableKv;

const CREATED: &str = "access.service_account.created";
const UPDATED: &str = "access.service_account.updated";
const TOKEN_ROTATED: &str = "access.service_account.token_rotated";
const DELETED: &str = "access.service_account.deleted";

/// One service account change, mirroring `role_guard::RoleChange`.
pub(super) enum AccountChange<'a> {
    Created {
        account: &'a ServiceAccount,
        added_permissions: &'a [String],
    },
    Updated {
        before: &'a ServiceAccount,
        after: &'a ServiceAccount,
        added_permissions: &'a [String],
    },
    TokenRotated {
        before: &'a ServiceAccount,
        after: &'a ServiceAccount,
        authorised_permissions: &'a [String],
    },
    Deleted(&'a ServiceAccount),
}

impl<'a> AccountChange<'a> {
    fn operation(&self) -> &'static str {
        match self {
            Self::Created { .. } => CREATED,
            Self::Updated { .. } => UPDATED,
            Self::TokenRotated { .. } => TOKEN_ROTATED,
            Self::Deleted(_) => DELETED,
        }
    }

    fn account(&self) -> &'a ServiceAccount {
        match self {
            Self::Created { account, .. } | Self::Deleted(account) => account,
            Self::Updated { after, .. } | Self::TokenRotated { after, .. } => after,
        }
    }

    fn roles_before(&self) -> &[String] {
        match self {
            Self::Created { .. } => &[],
            Self::Updated { before, .. } | Self::TokenRotated { before, .. } => &before.roles,
            Self::Deleted(before) => &before.roles,
        }
    }

    fn roles_after(&self) -> &[String] {
        match self {
            Self::Created { account, .. } => &account.roles,
            Self::Updated { after, .. } | Self::TokenRotated { after, .. } => &after.roles,
            Self::Deleted(_) => &[],
        }
    }

    fn detail(&self) -> String {
        match self {
            Self::Created {
                account,
                added_permissions,
            } => format!(
                "widening: {}; token expires {}; preview {}",
                widening_text(added_permissions),
                account.expires_at,
                account.token_preview,
            ),
            Self::Updated {
                after,
                added_permissions,
                ..
            } => format!(
                "widening: {}; token expires {}; preview {}",
                widening_text(added_permissions),
                after.expires_at,
                after.token_preview,
            ),
            Self::TokenRotated {
                before,
                after,
                authorised_permissions,
            } => format!(
                "authorised: {}; widening: {}; token expires {} -> {}; preview {} -> {}",
                permission_list(authorised_permissions),
                widening_text(authorised_permissions),
                before.expires_at,
                after.expires_at,
                before.token_preview,
                after.token_preview,
            ),
            Self::Deleted(before) => format!(
                "widening: no; token expires {}; preview {}",
                before.expires_at, before.token_preview,
            ),
        }
    }
}

/// Resolves every requested role directly from `kv`, returning deduplicated role ids and their
/// union of permissions in one pass. Fails closed if any role is unknown.
pub(super) fn checked_roles(
    kv: &DurableKv,
    tenant: &str,
    asked: &[String],
) -> Result<(Vec<String>, Vec<String>), ApiError> {
    let roles: BTreeSet<&str> = asked.iter().map(String::as_str).collect();
    if roles.is_empty() {
        return Err(refusal::invalid(
            "ACCOUNT_ROLES_EMPTY",
            "A service account holds at least one role.".into(),
            "Name the roles the automation needs, such as `auditor`.",
        ));
    }
    let mut resolved_permissions = BTreeSet::new();
    for id in &roles {
        let Some(permissions) = super::console_role_permissions(kv, tenant, id) else {
            return Err(refusal::invalid(
                "ACCOUNT_ROLE_UNKNOWN",
                format!("`{id}` is not a role of this organisation."),
                "List the organisation's roles and name built-in or custom role ids.",
            ));
        };
        resolved_permissions.extend(permissions);
    }
    Ok((
        roles.into_iter().map(str::to_owned).collect(),
        resolved_permissions.into_iter().collect(),
    ))
}

/// Refuses a change of account `account_id` from roles `before_roles` to `after_permissions`
/// that the caller may not make, reading directly from `kv`. Target permissions must already
/// have been resolved fail-closed via `checked_roles`. Returns the permissions the change adds.
pub(super) fn authorise_binding(
    kv: &DurableKv,
    auth: &AuthContext,
    account_id: &str,
    before_roles: &[String],
    after_permissions: &[String],
) -> Result<Vec<String>, ApiError> {
    if auth.principal_id == account_id {
        return Err(refusal::denied(
            "SELF_BINDING_CHANGE_FORBIDDEN",
            "You cannot change the roles, rotate the token, or delete the account you are signed in as.".into(),
            "Ask another owner of your organisation to make this change.",
        ));
    }
    let tenant = auth.tenant_id.as_str();
    let mut before_permissions = Vec::new();
    for id in before_roles {
        if let Some(permissions) = super::console_role_permissions(kv, tenant, id) {
            before_permissions.extend(permissions);
        }
    }
    let added_permissions = added(&before_permissions, after_permissions);
    role_guard::require_authority(kv, auth, &added_permissions)?;
    Ok(added_permissions.into_iter().map(str::to_owned).collect())
}

/// The audit record of one service account change. Never contains the token.
pub(super) fn audit_entry(
    auth: &AuthContext,
    change: &AccountChange<'_>,
    now: Timestamp,
) -> AuditEntry {
    let account = change.account();
    AuditEntry {
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp: now,
        kind: change.operation().to_owned(),
        actor: auth.principal_id.clone(),
        summary: format!(
            "Service account `{}` ({:?}): roles {} -> {}; {}; {}",
            account.id,
            account.name,
            role_list(change.roles_before()),
            role_list(change.roles_after()),
            change.detail(),
            actor_suffix(auth),
        ),
        target: format!("org/{}/service-account/{}", auth.tenant_id, account.id),
        organisation: Some(auth.tenant_id.clone()),
        policy_change: None,
    }
}

fn widening_text(permissions: &[String]) -> String {
    let widening: Vec<&str> = permissions
        .iter()
        .map(String::as_str)
        .filter(|p| widens(p))
        .collect();
    if widening.is_empty() {
        "no".to_owned()
    } else {
        format!("yes ({})", widening.join(", "))
    }
}

fn permission_list(permissions: &[String]) -> String {
    if permissions.is_empty() {
        "none".to_owned()
    } else {
        permissions.join(", ")
    }
}

fn role_list(roles: &[String]) -> String {
    if roles.is_empty() {
        "none".to_owned()
    } else {
        roles.join(", ")
    }
}
