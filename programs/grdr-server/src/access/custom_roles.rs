// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Custom roles: sets of Console catalogue permissions an organisation defines for itself,
//! stored per organisation. The base forbids apply to them as to any role.

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::error::{CODE_CONFLICT, CODE_NOT_FOUND};
use grdr_proto::common::ErrorClass;
use grdr_schema::access::{Realm, catalogue, is_role_id};
use serde::{Deserialize, Serialize};

use crate::connect_error::{ApiError, ApiErrorInner, CODE_API_BAD_REQUEST, ConnectCode};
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

fn key(tenant: &str, id: &str) -> String {
    format!("{tenant}/{id}")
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
        .list::<CustomRole>(NS_ROLES, &format!("{tenant}/"))?
        .into_iter()
        .map(|(_, role)| role)
        .collect())
}

pub(crate) async fn create(
    kv: &DurableKv,
    tenant: &str,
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
    let _guard = kv.lock().await;
    let count = list(kv, tenant)?.len();
    if u32::try_from(count).map_or(true, |n| n >= max_roles) {
        return Err(ApiError::new(ApiErrorInner {
            code: ConnectCode::FailedPrecondition,
            grdr_code: CODE_CONFLICT.into(),
            reason: "CUSTOM_ROLE_LIMIT".into(),
            class: ErrorClass::Conflict,
            message: format!("This organisation already has {max_roles} custom roles."),
            fix: "Delete a custom role you no longer need, then try again.".into(),
            metadata: BTreeMap::new(),
        }));
    }
    match kv.put(NS_ROLES, &key(tenant, &role.id), Expect::Absent, &role) {
        Ok(version) => Ok(Versioned {
            version,
            value: role,
        }),
        Err(KvError::Mismatch { .. }) => Err(ApiError::new(ApiErrorInner {
            code: ConnectCode::FailedPrecondition,
            grdr_code: CODE_CONFLICT.into(),
            reason: "ROLE_EXISTS".into(),
            class: ErrorClass::Conflict,
            message: format!("A role named `{}` already exists.", role.id),
            fix: "Choose another id, or update the existing role.".into(),
            metadata: BTreeMap::new(),
        })),
        Err(other) => Err(other.into()),
    }
}

pub(crate) async fn update(
    kv: &DurableKv,
    tenant: &str,
    draft: RoleDraft,
    version: u64,
) -> Result<Versioned<CustomRole>, ApiError> {
    let role = checked(draft)?;
    let _guard = kv.lock().await;
    if get(kv, tenant, &role.id)?.is_none() {
        return Err(not_found(&role.id));
    }
    let version = kv.put(
        NS_ROLES,
        &key(tenant, &role.id),
        Expect::Version(version),
        &role,
    )?;
    Ok(Versioned {
        version,
        value: role,
    })
}

pub(crate) async fn delete(kv: &DurableKv, tenant: &str, id: &str) -> Result<(), ApiError> {
    let _guard = kv.lock().await;
    if get(kv, tenant, id)?.is_none() {
        return Err(not_found(id));
    }
    kv.delete(NS_ROLES, &key(tenant, id))?;
    Ok(())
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
