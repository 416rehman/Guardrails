// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Custom roles: sets of Console catalogue permissions an organisation defines for itself,
//! stored per organisation. The base forbids apply to them as to any role. Every change is
//! checked against the caller (`role_guard`) and written to the audit log with the role it
//! changed; a change whose audit record cannot be written is undone.

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::error::{CODE_CONFLICT, CODE_NOT_FOUND};
use grdr_proto::common::ErrorClass;
use grdr_schema::access::{Realm, catalogue, is_role_id};
use serde::{Deserialize, Serialize};

use super::role_guard::{self, RoleChange};
use crate::auth::AuthContext;
use crate::connect_error::{ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, ConnectCode};
use crate::store::AppState;
use crate::store::kv::{DurableKv, Expect, KvError, Versioned};

const NS_ROLES: &str = "access.custom_roles";
const NAME_MAX_CHARS: usize = 80;
const SUMMARY_MAX_CHARS: usize = 280;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CustomRole {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub permissions: Vec<String>,
}

/// A request to store a custom role, before it is checked.
pub(crate) struct RoleDraft {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub permissions: Vec<String>,
}

/// The store key of a role. The organisation id is length-prefixed, so no organisation's key
/// range contains another's whatever characters its id holds.
fn key(tenant: &str, id: &str) -> String {
    format!("{}{id}", tenant_prefix(tenant))
}

fn tenant_prefix(tenant: &str) -> String {
    format!("{}:{tenant}/", tenant.len())
}

pub(crate) fn get(
    kv: &DurableKv,
    tenant: &str,
    id: &str,
) -> Result<Option<Versioned<CustomRole>>, KvError> {
    if !is_role_id(id) {
        return Ok(None);
    }
    kv.get(NS_ROLES, &key(tenant, id))
}

/// The organisation's custom roles, ordered by id.
pub(crate) fn list(kv: &DurableKv, tenant: &str) -> Result<Vec<Versioned<CustomRole>>, ApiError> {
    Ok(kv
        .list::<CustomRole>(NS_ROLES, &tenant_prefix(tenant))?
        .into_iter()
        .map(|(_, role)| role)
        .collect())
}

pub(crate) async fn create(
    state: &AppState,
    auth: &AuthContext,
    max_roles: u32,
    draft: RoleDraft,
) -> Result<Versioned<CustomRole>, ApiError> {
    let role = checked(draft)?;
    if catalogue().is_ok_and(|c| c.role(&role.id).is_some()) {
        return Err(invalid(
            "ROLE_ID_RESERVED",
            format!("`{}` is a built-in role.", role.id),
        ));
    }
    let tenant = auth.tenant_id.as_str();
    let _guard = state.kv.lock().await;
    let count = list(&state.kv, tenant)?.len();
    if u32::try_from(count).map_or(true, |n| n >= max_roles) {
        return Err(conflict(
            "CUSTOM_ROLE_LIMIT",
            format!("This organisation already has {max_roles} custom roles."),
            "Delete a custom role you no longer need, then try again.",
        ));
    }
    role_guard::check(state, auth, &role.id, &[], &role.permissions)?;
    let version = match state
        .kv
        .put(NS_ROLES, &key(tenant, &role.id), Expect::Absent, &role)
    {
        Ok(version) => version,
        Err(KvError::Mismatch { .. }) => {
            return Err(conflict(
                "ROLE_EXISTS",
                format!("A role named `{}` already exists.", role.id),
                "Choose another id, or update the existing role.",
            ));
        }
        Err(other) => return Err(other.into()),
    };
    let change = RoleChange::Created(&role);
    audit_or_undo(state, auth, change, || {
        state.kv.delete(NS_ROLES, &key(tenant, &role.id))
    })
    .await?;
    Ok(Versioned {
        version,
        value: role,
    })
}

pub(crate) async fn update(
    state: &AppState,
    auth: &AuthContext,
    draft: RoleDraft,
    version: u64,
) -> Result<Versioned<CustomRole>, ApiError> {
    let role = checked(draft)?;
    let tenant = auth.tenant_id.as_str();
    let _guard = state.kv.lock().await;
    let before = get(&state.kv, tenant, &role.id)?.ok_or_else(|| not_found(&role.id))?;
    role_guard::check(
        state,
        auth,
        &role.id,
        &before.value.permissions,
        &role.permissions,
    )?;
    let stored = state.kv.put(
        NS_ROLES,
        &key(tenant, &role.id),
        Expect::Version(version),
        &role,
    )?;
    let change = RoleChange::Updated {
        before: &before.value,
        after: &role,
    };
    audit_or_undo(state, auth, change, || {
        state
            .kv
            .put(
                NS_ROLES,
                &key(tenant, &role.id),
                Expect::Version(stored),
                &before.value,
            )
            .map(|_| ())
    })
    .await?;
    Ok(Versioned {
        version: stored,
        value: role,
    })
}

pub(crate) async fn delete(state: &AppState, auth: &AuthContext, id: &str) -> Result<(), ApiError> {
    let tenant = auth.tenant_id.as_str();
    let _guard = state.kv.lock().await;
    let before = get(&state.kv, tenant, id)?.ok_or_else(|| not_found(id))?;
    role_guard::check(state, auth, id, &before.value.permissions, &[])?;
    state.kv.delete(NS_ROLES, &key(tenant, id))?;
    audit_or_undo(state, auth, RoleChange::Deleted(&before.value), || {
        state
            .kv
            .put(NS_ROLES, &key(tenant, id), Expect::Absent, &before.value)
            .map(|_| ())
    })
    .await
}

/// Writes the change's audit record; when that fails the change is undone, so no role change
/// exists without its record. Decisions on this replica see the change at once.
async fn audit_or_undo(
    state: &AppState,
    auth: &AuthContext,
    change: RoleChange<'_>,
    undo: impl FnOnce() -> Result<(), KvError>,
) -> Result<(), ApiError> {
    state
        .role_cache
        .invalidate(&auth.tenant_id, change.role_id());
    let Err(err) = role_guard::append_audit(state, auth, &change).await else {
        return Ok(());
    };
    if let Err(undo_err) = undo() {
        tracing::error!(
            code = %grdr_model::error::CODE_STORE_IO,
            role = change.role_id(),
            error = ?undo_err,
            "A custom role change could not be audited or undone"
        );
    }
    state
        .role_cache
        .invalidate(&auth.tenant_id, change.role_id());
    Err(err)
}

/// Logs each custom role a configured binding names that its organisation has not defined, so a
/// typo or a role still to be created is visible at start rather than a silent deny.
pub(crate) fn warn_unresolved(state: &AppState) {
    let Ok(catalogue) = catalogue() else {
        return;
    };
    for (tenant, role) in state.role_bindings.bound_roles() {
        if catalogue.role(&role).is_none() && !matches!(get(&state.kv, &tenant, &role), Ok(Some(_)))
        {
            tracing::warn!(
                code = super::CODE_ROLE_UNRESOLVED,
                tenant = %tenant,
                role = %role,
                holders = state.role_bindings.holders(&tenant, &role).len(),
                "A role binding names a custom role this organisation has not defined; it grants nothing until the role is created"
            );
        }
    }
}

/// A custom role names Console permissions from the catalogue, each once, in catalogue order.
fn checked(draft: RoleDraft) -> Result<CustomRole, ApiError> {
    if !is_role_id(&draft.id) {
        return Err(invalid(
            "ROLE_ID_INVALID",
            "A role id is lowercase words joined by hyphens, such as `help-desk`.".into(),
        ));
    }
    let name = draft.name.trim();
    let summary = draft.summary.trim();
    if name.is_empty()
        || name.chars().count() > NAME_MAX_CHARS
        || summary.chars().count() > SUMMARY_MAX_CHARS
        || name.chars().chain(summary.chars()).any(char::is_control)
    {
        return Err(invalid(
            "ROLE_TEXT_INVALID",
            format!(
                "A role needs a name of up to {NAME_MAX_CHARS} characters and a summary of up to {SUMMARY_MAX_CHARS}."
            ),
        ));
    }
    let catalogue =
        catalogue().map_err(|e| invalid("ACCESS_CATALOGUE_UNAVAILABLE", e.to_string()))?;
    let wanted: BTreeSet<&str> = draft.permissions.iter().map(String::as_str).collect();
    if wanted.is_empty() {
        return Err(invalid(
            "ROLE_PERMISSIONS_EMPTY",
            "A role grants at least one permission.".into(),
        ));
    }
    if let Some(unknown) = wanted.iter().find(|id| {
        catalogue
            .permission(id)
            .is_none_or(|p| p.realm != Realm::Console)
    }) {
        return Err(invalid(
            "ROLE_PERMISSION_UNKNOWN",
            format!("`{unknown}` is not a Console permission."),
        ));
    }
    let permissions = catalogue
        .realm_permissions(Realm::Console)
        .filter(|p| wanted.contains(p.id.as_str()))
        .map(|p| p.id.clone())
        .collect();
    Ok(CustomRole {
        id: draft.id,
        name: name.to_owned(),
        summary: summary.to_owned(),
        permissions,
    })
}

fn invalid(reason: &str, message: String) -> ApiError {
    ApiError::invalid_argument(
        CODE_API_BAD_REQUEST,
        reason,
        message,
        "Correct the role and send it again.",
    )
}

fn conflict(reason: &str, message: String, fix: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::FailedPrecondition,
        grdr_code: CODE_CONFLICT.into(),
        reason: reason.into(),
        class: ErrorClass::Conflict,
        message,
        fix: fix.into(),
        metadata: BTreeMap::new(),
    })
}

fn not_found(id: &str) -> ApiError {
    ApiError::new(ApiErrorInner {
        code: ConnectCode::NotFound,
        grdr_code: CODE_NOT_FOUND.into(),
        reason: "ROLE_NOT_FOUND".into(),
        class: ErrorClass::NotFound,
        message: format!("There is no custom role `{id}`. Built-in roles cannot be changed."),
        fix: "List the organisation's roles and use a custom role id.".into(),
        metadata: BTreeMap::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_organisation_key_range_never_holds_another_organisations_roles() {
        let a = tenant_prefix("a");
        let nested = key("a/b", "help-desk");
        assert!(!nested.starts_with(&a));
        assert!(key("a", "help-desk").starts_with(&a));
    }
}
