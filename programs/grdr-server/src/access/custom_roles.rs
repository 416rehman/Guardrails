// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Custom roles: sets of Console catalogue permissions an organisation defines for itself,
//! stored per organisation. The base forbids apply to them as to any role. Every change is
//! checked against the caller (`role_guard`) and stored with its audit record (`audited_store`).

use std::collections::BTreeSet;

use grdr_model::AuditEntry;
use grdr_schema::access::{Realm, catalogue, is_role_id};
use grdr_schema::limits::ServerTenancyLimits;
use serde::{Deserialize, Serialize};

use super::audited_store::AuditedNs;
use super::refusal;
use super::role_guard::{self, RoleChange};
use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::store::AppState;
use crate::store::kv::{DurableKv, Expect, KvError, Versioned, tenant_key as key, tenant_prefix};

const ROLES: AuditedNs = AuditedNs("access.custom_roles");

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

pub(crate) fn get(
    kv: &DurableKv,
    tenant: &str,
    id: &str,
) -> Result<Option<Versioned<CustomRole>>, KvError> {
    if !is_role_id(id) {
        return Ok(None);
    }
    ROLES.get(kv, &key(tenant, id))
}

/// The organisation's custom roles, ordered by id.
pub(crate) fn list(kv: &DurableKv, tenant: &str) -> Result<Vec<Versioned<CustomRole>>, ApiError> {
    Ok(ROLES.list(kv, &tenant_prefix(tenant))?)
}

pub(crate) async fn create(
    state: &AppState,
    auth: &AuthContext,
    max_roles: u32,
    draft: RoleDraft,
) -> Result<Versioned<CustomRole>, ApiError> {
    let role = checked(draft, &state.limits.server.tenancy)?;
    if catalogue().is_ok_and(|c| c.role(&role.id).is_some()) {
        return Err(invalid(
            "ROLE_ID_RESERVED",
            format!("`{}` is a built-in role.", role.id),
        ));
    }
    let tenant = writable_tenant(state, auth)?;
    let _guard = state.kv.lock().await;
    ROLES
        .deliver_pending::<CustomRole>(state, &tenant_prefix(tenant))
        .await?;
    let count = list(&state.kv, tenant)?.len();
    if u32::try_from(count).map_or(true, |n| n >= max_roles) {
        return Err(refusal::conflict(
            "CUSTOM_ROLE_LIMIT",
            format!("This organisation already has {max_roles} custom roles."),
            "Delete a custom role you no longer need, then try again.",
        ));
    }
    role_guard::check(&state.kv, auth, &role.id, &[], &role.permissions)?;
    let entry = role_guard::audit_entry(auth, &RoleChange::Created(&role));
    let version = match commit(state, tenant, &role.id, Expect::Absent, Some(&role), entry).await {
        Err(KvError::Mismatch { .. }) => {
            return Err(refusal::conflict(
                "ROLE_EXISTS",
                format!("A role named `{}` already exists.", role.id),
                "Choose another id, or update the existing role.",
            ));
        }
        other => other?,
    };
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
    let role = checked(draft, &state.limits.server.tenancy)?;
    let tenant = writable_tenant(state, auth)?;
    let _guard = state.kv.lock().await;
    ROLES
        .deliver_pending::<CustomRole>(state, &tenant_prefix(tenant))
        .await?;
    let before = get(&state.kv, tenant, &role.id)?.ok_or_else(|| not_found(&role.id))?;
    role_guard::check(
        &state.kv,
        auth,
        &role.id,
        &before.value.permissions,
        &role.permissions,
    )?;
    let change = RoleChange::Updated {
        before: &before.value,
        after: &role,
    };
    let entry = role_guard::audit_entry(auth, &change);
    let version = commit(
        state,
        tenant,
        &role.id,
        Expect::Version(version),
        Some(&role),
        entry,
    )
    .await?;
    Ok(Versioned {
        version,
        value: role,
    })
}

pub(crate) async fn delete(state: &AppState, auth: &AuthContext, id: &str) -> Result<(), ApiError> {
    let tenant = writable_tenant(state, auth)?;
    let _guard = state.kv.lock().await;
    ROLES
        .deliver_pending::<CustomRole>(state, &tenant_prefix(tenant))
        .await?;
    let before = get(&state.kv, tenant, id)?.ok_or_else(|| not_found(id))?;
    role_guard::check(&state.kv, auth, id, &before.value.permissions, &[])?;
    let entry = role_guard::audit_entry(auth, &RoleChange::Deleted(&before.value));
    commit(
        state,
        tenant,
        id,
        Expect::Version(before.version),
        None,
        entry,
    )
    .await?;
    Ok(())
}

/// Custom roles are organisation data: they are kept in the store of the organisation whose
/// Console administers them, and their changes in that organisation's audit log.
fn writable_tenant<'a>(state: &AppState, auth: &'a AuthContext) -> Result<&'a str, ApiError> {
    crate::device_auth::require_tenant_console(state, auth).map_err(ApiError::from_coded)?;
    Ok(&auth.tenant_id)
}

/// Stores the change with its audit record, returning the role's version.
async fn commit(
    state: &AppState,
    tenant: &str,
    id: &str,
    expect: Expect,
    role: Option<&CustomRole>,
    entry: AuditEntry,
) -> Result<u64, KvError> {
    ROLES
        .commit(state, &key(tenant, id), expect, role, entry, || {
            state.role_cache.invalidate(tenant, id);
        })
        .await
}

/// Delivers, at start, the audit records of role changes a stop interrupted.
pub(crate) async fn recover_pending_audit(state: &AppState) {
    ROLES.recover::<CustomRole>(state).await;
}

/// Logs each custom role named by a configured binding or service account that its organisation
/// has not defined, so a typo or deleted role is visible at start rather than a silent deny.
pub(crate) fn warn_unresolved(state: &AppState) {
    let Ok(catalogue) = catalogue() else {
        return;
    };
    let mut holders: std::collections::BTreeMap<(String, String), usize> =
        std::collections::BTreeMap::new();
    for (tenant, role) in state.role_bindings.bound_roles() {
        let count = state.role_bindings.holders(&tenant, &role).len();
        *holders.entry((tenant, role)).or_default() += count;
    }
    for ((tenant, role), count) in super::service_accounts::bound_roles(&state.kv) {
        *holders.entry((tenant, role)).or_default() += count;
    }
    for ((tenant, role), count) in holders {
        if catalogue.role(&role).is_none() && !matches!(get(&state.kv, &tenant, &role), Ok(Some(_)))
        {
            tracing::warn!(
                code = super::CODE_ROLE_UNRESOLVED,
                tenant = %tenant,
                role = %role,
                holders = count,
                "A role binding names a custom role this organisation has not defined; it grants nothing until the role is created"
            );
        }
    }
}

/// A custom role names Console permissions from the catalogue, each once, in catalogue order.
fn checked(draft: RoleDraft, limits: &ServerTenancyLimits) -> Result<CustomRole, ApiError> {
    if !is_role_id(&draft.id) {
        return Err(invalid(
            "ROLE_ID_INVALID",
            "A role id is lowercase words joined by hyphens, such as `help-desk`.".into(),
        ));
    }
    let name = draft.name.trim();
    let summary = draft.summary.trim();
    let name_max = limits.custom_role_name_max_chars;
    let summary_max = limits.custom_role_summary_max_chars;
    let longer =
        |text: &str, max: u32| usize::try_from(max).is_ok_and(|max| text.chars().count() > max);
    if name.is_empty()
        || longer(name, name_max)
        || longer(summary, summary_max)
        || name.chars().chain(summary.chars()).any(char::is_control)
    {
        return Err(invalid(
            "ROLE_TEXT_INVALID",
            format!(
                "A role needs a name of up to {name_max} characters and a summary of up to {summary_max}."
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
    refusal::invalid(reason, message, "Correct the role and send it again.")
}

fn not_found(id: &str) -> ApiError {
    refusal::not_found(
        "ROLE_NOT_FOUND",
        format!("There is no custom role `{id}`. Built-in roles cannot be changed."),
        "List the organisation's roles and use a custom role id.",
    )
}
