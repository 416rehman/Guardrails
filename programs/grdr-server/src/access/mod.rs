// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Console and Operator authorisation: every request is decided by Cedar (`Grdr::Console` or
//! `Grdr::Operator`) over the roles bound to the caller, against the release's base policy set
//! (D-55). Built-in roles come from the catalogue in this build; custom roles are read from the
//! organisation's store only when the caller holds one.

mod bindings;
mod cedar;
pub(crate) mod custom_roles;
mod denial;

#[cfg(test)]
mod tests;

use grdr_schema::access::{Catalogue, Permission, Realm, catalogue};

use crate::auth::{AuthContext, AuthPlane};
use crate::connect_error::ApiError;
use crate::store::kv::DurableKv;

/// The Operator role of the built-in operator credential and the first operator account. GitOps
/// lock changes need a named `gitops-operator` with a registered approval key instead.
pub(crate) const PLATFORM_OPERATOR_ROLE: &str = "platform-operator";

pub(crate) use bindings::{Binding, RoleBindings};
pub(crate) use cedar::preflight;
pub(crate) use denial::Denial;

/// What a request acts on. Most checks are against the organisation's collection of the
/// permission's resource type; a decision about one record names it and its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target<'a> {
    Collection,
    Named { id: &'a str },
    PolicyChange { id: &'a str, author: &'a str },
}

/// Where a decision reads custom roles from.
pub(crate) trait RoleSource {
    /// Permission ids of the organisation's custom role `id`, or `None` when it has none.
    fn custom_role_permissions(&self, tenant: &str, id: &str) -> Option<Vec<String>>;
}

impl RoleSource for DurableKv {
    fn custom_role_permissions(&self, tenant: &str, id: &str) -> Option<Vec<String>> {
        custom_roles::get(self, tenant, id)
            .ok()
            .flatten()
            .map(|role| role.value.permissions)
    }
}

/// Refuses the request unless the caller may exercise `permission` on the organisation.
pub(crate) fn require(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    permission: &str,
) -> Result<(), ApiError> {
    require_on(roles, auth, permission, Target::Collection)
}

/// Refuses the request unless the caller may exercise `permission` on `target`.
pub(crate) fn require_on(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    permission: &str,
    target: Target<'_>,
) -> Result<(), ApiError> {
    decide(roles, auth, permission, target).map_err(|denial| denial.into_api_error(permission))
}

/// Whether the caller may exercise `permission` on the organisation.
pub(crate) fn permits(roles: &dyn RoleSource, auth: &AuthContext, permission: &str) -> bool {
    decide(roles, auth, permission, Target::Collection).is_ok()
}

pub(crate) fn decide(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    permission: &str,
    target: Target<'_>,
) -> Result<(), Denial> {
    let catalogue = catalogue().map_err(|_| Denial::Unavailable)?;
    let entry = catalogue.permission(permission).ok_or(Denial::Unknown)?;
    let plane_realm = match auth.plane {
        AuthPlane::Console => Realm::Console,
        AuthPlane::Operator => Realm::Operator,
        AuthPlane::Device => Realm::Device,
    };
    if entry.realm != plane_realm {
        return Err(Denial::Missing);
    }
    if entry.realm == Realm::Device {
        // A device credential is minted for one device operation and carries only it.
        return if auth.token_scopes.iter().any(|s| s == permission) {
            Ok(())
        } else {
            Err(Denial::Missing)
        };
    }
    let granted = granted_roles(catalogue, roles, auth, entry.realm);
    cedar::evaluate(catalogue, entry, auth, &granted, target)
}

/// A role the caller holds, with the permissions it grants.
pub(crate) struct GrantedRole {
    pub id: String,
    pub permissions: Vec<String>,
}

fn granted_roles(
    catalogue: &Catalogue,
    roles: &dyn RoleSource,
    auth: &AuthContext,
    realm: Realm,
) -> Vec<GrantedRole> {
    auth.roles
        .iter()
        .filter_map(|id| {
            let permissions = match catalogue.role(id) {
                Some(builtin) if builtin.realm == realm => builtin.permissions.clone(),
                Some(_) => return None,
                None if realm == Realm::Console => {
                    roles.custom_role_permissions(&auth.tenant_id, id)?
                }
                None => return None,
            };
            Some(GrantedRole {
                id: id.clone(),
                permissions,
            })
        })
        .collect()
}

/// Whether `id` can name a role bound to a principal of `plane` in configuration: a built-in
/// role of that realm, or (Console only) a custom role id the organisation may define.
pub(crate) fn is_bindable_role(plane: AuthPlane, id: &str) -> bool {
    let Ok(catalogue) = catalogue() else {
        return false;
    };
    match (plane, catalogue.role(id)) {
        (AuthPlane::Console, Some(role)) => role.realm == Realm::Console,
        (AuthPlane::Operator, Some(role)) => role.realm == Realm::Operator,
        (AuthPlane::Console, None) => grdr_schema::access::is_role_id(id),
        (AuthPlane::Operator | AuthPlane::Device, None) | (AuthPlane::Device, Some(_)) => false,
    }
}

/// Every built-in role of a realm, for credentials that stand for the whole deployment.
pub(crate) fn all_builtin_roles(realm: Realm) -> Vec<String> {
    catalogue()
        .map(|c| {
            c.roles()
                .iter()
                .filter(|r| r.realm == realm)
                .map(|r| r.id.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// The catalogue entry of `permission`, when it exists.
pub(crate) fn permission(permission: &str) -> Option<&'static Permission> {
    catalogue().ok()?.permission(permission)
}
