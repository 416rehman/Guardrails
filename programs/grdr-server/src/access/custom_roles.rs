// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Custom roles: sets of Console catalogue permissions an organisation defines for itself,
//! stored per organisation. The base forbids apply to them as to any role. Every change is
//! checked against the caller (`role_guard`) and stored in one write with its audit record, which
//! then moves to the audit log (an outbox, design/21 section 12), so no change exists without its
//! record.

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::AuditEntry;
use grdr_model::error::{CODE_CONFLICT, CODE_NOT_FOUND};
use grdr_proto::common::ErrorClass;
use grdr_schema::access::{Realm, catalogue, is_role_id};
use grdr_schema::limits::ServerTenancyLimits;
use serde::{Deserialize, Serialize};

use super::role_guard::{self, RoleChange};
use crate::auth::AuthContext;
use crate::connect_error::{ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, ConnectCode};
use crate::store::AppState;
use crate::store::kv::{DurableKv, Expect, KvError, Versioned};

const NS_ROLES: &str = "access.custom_roles";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CustomRole {
    pub id: String,
    pub name: String,
    pub summary: String,
    pub permissions: Vec<String>,
}

/// A role as stored: the role, or none once deleted, with the audit record of its last change
/// until that record is in the audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredRole {
    role: Option<CustomRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_audit: Option<AuditEntry>,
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
    Ok(kv
        .get::<StoredRole>(NS_ROLES, &key(tenant, id))?
        .and_then(live))
}

/// The organisation's custom roles, ordered by id.
pub(crate) fn list(kv: &DurableKv, tenant: &str) -> Result<Vec<Versioned<CustomRole>>, ApiError> {
    Ok(kv
        .list::<StoredRole>(NS_ROLES, &tenant_prefix(tenant))?
        .into_iter()
        .filter_map(|(_, stored)| live(stored))
        .collect())
}

fn live(stored: Versioned<StoredRole>) -> Option<Versioned<CustomRole>> {
    Some(Versioned {
        version: stored.version,
        value: stored.value.role?,
    })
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
    let tenant = writable_tenant(auth)?;
    let _guard = state.kv.lock().await;
    deliver_pending(state, &tenant_prefix(tenant)).await?;
    let count = list(&state.kv, tenant)?.len();
    if u32::try_from(count).map_or(true, |n| n >= max_roles) {
        return Err(conflict(
            "CUSTOM_ROLE_LIMIT",
            format!("This organisation already has {max_roles} custom roles."),
            "Delete a custom role you no longer need, then try again.",
        ));
    }
    role_guard::check(state, auth, &role.id, &[], &role.permissions)?;
    let entry = role_guard::audit_entry(auth, &RoleChange::Created(&role));
    let version = match commit(state, tenant, &role.id, Expect::Absent, Some(&role), entry).await {
        Err(KvError::Mismatch { .. }) => {
            return Err(conflict(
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
    let tenant = writable_tenant(auth)?;
    let _guard = state.kv.lock().await;
    deliver_pending(state, &tenant_prefix(tenant)).await?;
    let before = get(&state.kv, tenant, &role.id)?.ok_or_else(|| not_found(&role.id))?;
    role_guard::check(
        state,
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
    let tenant = writable_tenant(auth)?;
    let _guard = state.kv.lock().await;
    deliver_pending(state, &tenant_prefix(tenant)).await?;
    let before = get(&state.kv, tenant, id)?.ok_or_else(|| not_found(id))?;
    role_guard::check(state, auth, id, &before.value.permissions, &[])?;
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
fn writable_tenant(auth: &AuthContext) -> Result<&str, ApiError> {
    crate::device_auth::require_tenant_console(auth).map_err(ApiError::from_coded)?;
    Ok(&auth.tenant_id)
}

/// Stores the change and its audit record in one write, then moves the record to the audit log,
/// returning the role's version. The change stands once stored: a record the log could not take
/// stays with the role and moves before the organisation's next role change, or at start.
async fn commit(
    state: &AppState,
    tenant: &str,
    id: &str,
    expect: Expect,
    role: Option<&CustomRole>,
    entry: AuditEntry,
) -> Result<u64, KvError> {
    let stored = StoredRole {
        role: role.cloned(),
        pending_audit: Some(entry),
    };
    let key = key(tenant, id);
    let version = state.kv.put(NS_ROLES, &key, expect, &stored)?;
    state.role_cache.invalidate(tenant, id);
    let stored = Versioned {
        version,
        value: stored,
    };
    match deliver(state, &key, stored).await {
        Ok(delivered) => Ok(delivered),
        Err(err) => {
            tracing::warn!(
                code = %grdr_model::error::CODE_STORE_IO,
                reason = err.reason(),
                role = id,
                "A custom role change is stored; its audit record moves to the log on the next role change or at start"
            );
            Ok(version)
        }
    }
}

/// Moves a stored role's pending audit record to the audit log, then clears it (or drops a
/// deleted role), returning the role's version. The log skips a record it already holds, so a
/// record is delivered again safely after a failure between the two steps.
async fn deliver(
    state: &AppState,
    key: &str,
    stored: Versioned<StoredRole>,
) -> Result<u64, ApiError> {
    let Some(entry) = stored.value.pending_audit else {
        return Ok(stored.version);
    };
    state
        .record_audit(entry)
        .await
        .map_err(ApiError::from_coded)?;
    match stored.value.role {
        Some(role) => Ok(state.kv.put(
            NS_ROLES,
            key,
            Expect::Version(stored.version),
            &StoredRole {
                role: Some(role),
                pending_audit: None,
            },
        )?),
        None => {
            state.kv.delete(NS_ROLES, key)?;
            Ok(0)
        }
    }
}

/// Delivers every pending audit record under `prefix`; the caller holds the store lock.
async fn deliver_pending(state: &AppState, prefix: &str) -> Result<(), ApiError> {
    for (key, stored) in state.kv.list::<StoredRole>(NS_ROLES, prefix)? {
        if stored.value.pending_audit.is_some() {
            deliver(state, &key, stored).await?;
        }
    }
    Ok(())
}

/// Delivers, at start, the audit records of role changes a stop interrupted.
pub(crate) async fn recover_pending_audit(state: &AppState) {
    let _guard = state.kv.lock().await;
    if let Err(err) = deliver_pending(state, "").await {
        tracing::error!(
            code = %grdr_model::error::CODE_STORE_IO,
            reason = err.reason(),
            "Custom role audit records are still pending; role changes are refused until they reach the audit log"
        );
    }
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

    use crate::auth::DEFAULT_TENANT;
    use crate::store::StorageBackend;

    fn entry(id: &str) -> AuditEntry {
        AuditEntry {
            id: id.into(),
            timestamp: jiff::Timestamp::now(),
            kind: "access.role.created".into(),
            actor: "acc_owner".into(),
            summary: "Custom role `help-desk`".into(),
            target: "org/org-default/role/help-desk".into(),
        }
    }

    fn stored(role: Option<CustomRole>, pending: &str) -> StoredRole {
        StoredRole {
            role,
            pending_audit: Some(entry(pending)),
        }
    }

    async fn records(state: &AppState, id: &str) -> usize {
        state
            .inner
            .read()
            .await
            .audit
            .iter()
            .filter(|e| e.id == id)
            .count()
    }

    #[tokio::test]
    async fn a_change_stored_before_a_stop_reaches_the_audit_log_exactly_once() {
        let state = AppState::init(StorageBackend::Memory, false).unwrap();
        let role = CustomRole {
            id: "help-desk".into(),
            name: "Help desk".into(),
            summary: String::new(),
            permissions: vec!["audit.read".into()],
        };
        let live_key = key(DEFAULT_TENANT, "help-desk");
        let gone_key = key(DEFAULT_TENANT, "retired");
        state
            .kv
            .put(
                NS_ROLES,
                &live_key,
                Expect::Absent,
                &stored(Some(role.clone()), "aud_live"),
            )
            .unwrap();
        state
            .kv
            .put(
                NS_ROLES,
                &gone_key,
                Expect::Absent,
                &stored(None, "aud_gone"),
            )
            .unwrap();
        assert_eq!(
            get(&state.kv, DEFAULT_TENANT, "help-desk")
                .unwrap()
                .map(|r| r.value),
            Some(role.clone()),
            "a stored change stands before its record moves"
        );
        assert!(get(&state.kv, DEFAULT_TENANT, "retired").unwrap().is_none());

        recover_pending_audit(&state).await;
        assert_eq!(records(&state, "aud_live").await, 1);
        assert_eq!(records(&state, "aud_gone").await, 1);
        let cleared = state
            .kv
            .get::<StoredRole>(NS_ROLES, &live_key)
            .unwrap()
            .unwrap();
        assert!(cleared.value.pending_audit.is_none());
        assert!(
            state
                .kv
                .get::<StoredRole>(NS_ROLES, &gone_key)
                .unwrap()
                .is_none()
        );

        // A record delivered but not yet cleared when the server stopped is not added twice.
        state
            .kv
            .put(
                NS_ROLES,
                &live_key,
                Expect::Version(cleared.version),
                &stored(Some(role), "aud_live"),
            )
            .unwrap();
        recover_pending_audit(&state).await;
        assert_eq!(records(&state, "aud_live").await, 1);
    }

    #[test]
    fn one_organisation_key_range_never_holds_another_organisations_roles() {
        let a = tenant_prefix("a");
        let nested = key("a/b", "help-desk");
        assert!(!nested.starts_with(&a));
        assert!(key("a", "help-desk").starts_with(&a));
    }
}
