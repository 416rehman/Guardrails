// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! What a change to a service account's roles needs beyond `role.assign`, and the audit record
//! it leaves.
//!
//! A caller never changes the roles of its own account, so `role.assign` cannot raise its own
//! access. Binding a role the organisation does not define is refused rather than granting
//! nothing silently. A change that adds a widening permission, or one the caller does not hold,
//! needs a fresh step-up proof (design/21 section 6, D-31); a service account has no approval
//! key, so automation never widens anything.

use std::collections::BTreeSet;

use grdr_model::AuditEntry;
use jiff::Timestamp;
use uuid::Uuid;

use super::refusal;
use super::role_guard::{self, actor_suffix, added, widens};
use super::service_accounts::ServiceAccount;
use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::store::AppState;

pub(super) const CREATED: &str = "access.service_account.created";
pub(super) const UPDATED: &str = "access.service_account.updated";
pub(super) const TOKEN_ROTATED: &str = "access.service_account.token_rotated";
pub(super) const DELETED: &str = "access.service_account.deleted";

/// The roles a request asks to bind, each one defined for the organisation, each once.
pub(super) fn checked_roles(
    state: &AppState,
    tenant: &str,
    asked: &[String],
) -> Result<Vec<String>, ApiError> {
    let roles: BTreeSet<&str> = asked.iter().map(String::as_str).collect();
    if roles.is_empty() {
        return Err(refusal::invalid(
            "ACCOUNT_ROLES_EMPTY",
            "A service account holds at least one role.".into(),
            "Name the roles the automation needs, such as `auditor`.",
        ));
    }
    if let Some(unknown) = roles
        .iter()
        .find(|id| super::console_role_permissions(&state.kv, tenant, id).is_none())
    {
        return Err(refusal::invalid(
            "ACCOUNT_ROLE_UNKNOWN",
            format!("`{unknown}` is not a role of this organisation."),
            "List the organisation's roles and name built-in or custom role ids.",
        ));
    }
    Ok(roles.into_iter().map(str::to_owned).collect())
}

/// Refuses a change of account `account_id` from roles `before` to roles `after` that the
/// caller may not make, before anything is stored. Returns the permissions the change adds.
pub(super) fn authorise_binding(
    state: &AppState,
    auth: &AuthContext,
    account_id: &str,
    before: &[String],
    after: &[String],
) -> Result<Vec<String>, ApiError> {
    if auth.principal_id == account_id {
        return Err(refusal::denied(
            "SELF_BINDING_CHANGE_FORBIDDEN",
            "You cannot change the roles or delete the account you are signed in as.".into(),
            "Ask another owner of your organisation to make this change.",
        ));
    }
    let tenant = auth.tenant_id.as_str();
    let permissions_of = |roles: &[String]| -> Vec<String> {
        roles
            .iter()
            .filter_map(|id| super::console_role_permissions(state, tenant, id))
            .flatten()
            .collect()
    };
    let before_permissions = permissions_of(before);
    let after_permissions = permissions_of(after);
    let added_permissions = added(&before_permissions, &after_permissions);
    role_guard::require_authority(state, auth, &added_permissions)?;
    Ok(added_permissions.into_iter().map(str::to_owned).collect())
}

/// The audit record of one change to `account`: the organisation, realm and kind of actor, the
/// roles before and after, and whether the change widened access. Never the token.
pub(super) fn audit_entry(
    auth: &AuthContext,
    operation: &'static str,
    account: &ServiceAccount,
    roles_before: &[String],
    added_permissions: &[String],
) -> AuditEntry {
    let widening: Vec<&str> = added_permissions
        .iter()
        .map(String::as_str)
        .filter(|p| widens(p))
        .collect();
    let widening = if widening.is_empty() {
        "no".to_owned()
    } else {
        format!("yes ({})", widening.join(", "))
    };
    AuditEntry {
        id: format!("aud_{}", Uuid::now_v7().simple()),
        timestamp: Timestamp::now(),
        kind: operation.to_owned(),
        actor: auth.principal_id.clone(),
        summary: format!(
            "Service account `{}` ({}): roles {} -> {}; widening: {widening}; token expires {}; {}",
            account.id,
            account.name,
            role_list(roles_before),
            role_list(&account.roles),
            account.expires_at,
            actor_suffix(auth),
        ),
        target: format!("org/{}/service-account/{}", auth.tenant_id, account.id),
        org_id: Some(auth.tenant_id.clone()),
        policy_change: None,
    }
}

fn role_list(roles: &[String]) -> String {
    if roles.is_empty() {
        "none".to_owned()
    } else {
        roles.join(", ")
    }
}
