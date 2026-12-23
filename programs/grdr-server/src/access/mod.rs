// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Console and Operator authorisation: every request is decided by Cedar (`Grdr::Console` or
//! `Grdr::Operator`) over the roles bound to the caller, against the release's base policy set
//! (D-55). Built-in roles come from the catalogue in this build; custom roles are read from the
//! organisation's store only when the caller holds one.

mod audited_store;
mod bindings;
mod cache;
mod cedar;
pub(crate) mod custom_roles;
mod denial;
pub(crate) mod host_identity;
pub(crate) mod perm;
mod refusal;
mod role_guard;
mod service_account_guard;
mod service_account_token;
pub(crate) mod service_accounts;

#[cfg(test)]
mod role_tests;
#[cfg(test)]
mod service_account_tests;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

use grdr_model::KillScope;
use grdr_schema::access::{Catalogue, Permission, Realm, catalogue};

use crate::auth::{AuthContext, AuthPlane, PrincipalKind};
use crate::connect_error::ApiError;
use crate::store::AppState;
use crate::store::kv::DurableKv;

/// The Operator role of the built-in operator credential and the first operator account. GitOps
/// lock changes need a named `gitops-operator` with a registered approval key instead.
pub(crate) const PLATFORM_OPERATOR_ROLE: &str = "platform-operator";

pub(crate) use bindings::{
    Binding, BindingSource, CODE_ROLE_BINDING_CONFLICT, CODE_ROLE_UNRESOLVED, RoleBindings,
};
pub(crate) use cache::RoleCache;
pub(crate) use cedar::preflight;
pub(crate) use denial::Denial;

/// The Console caller a bearer token stands for, when it is a live service account token or a
/// live host session.
pub(crate) fn authenticate_token(
    kv: &DurableKv,
    token: &str,
    headers: &axum::http::HeaderMap,
) -> Option<AuthContext> {
    service_account_token::authenticate(kv, token, headers)
        .or_else(|| host_identity::authenticate(kv, token, headers))
}

/// What a request acts on. Most checks are against the organisation's collection of the
/// permission's resource type; a decision about one record names it and its owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target<'a> {
    Collection,
    Named {
        id: &'a str,
    },
    /// A policy change, its author and, when an agent session wrote it, the person it acts for.
    PolicyChange {
        id: &'a str,
        author: &'a str,
        author_sponsor: Option<&'a str>,
    },
    /// An Exception or re-identification request, the principal that asked for it and, when that
    /// is an agent session, the person it acts for.
    Requested {
        id: &'a str,
        requester: &'a str,
        requester_sponsor: Option<&'a str>,
    },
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

/// The server's source: the store behind a short cache (see `cache`).
impl RoleSource for AppState {
    fn custom_role_permissions(&self, tenant: &str, id: &str) -> Option<Vec<String>> {
        self.role_cache
            .get_or_load(tenant, id, || self.kv.custom_role_permissions(tenant, id))
            .map(|permissions| permissions.as_ref().clone())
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

/// Route-middleware capability precheck before a handler loads a record and calls `require_on`.
/// Do not call this from a handler body: owner-scoped approval actions bypass their self-approval
/// forbid when evaluated without the record's author or requester.
pub(crate) fn require_route_capability(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    permission: &str,
) -> Result<(), ApiError> {
    decide_capability(roles, auth, permission).map_err(|denial| denial.into_api_error(permission))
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

/// Whether the caller holds `permission` under all realm forbids when no single record's owner
/// exists to check (for example delegated provider-layer tunable writes). Do not substitute for
/// `require_on` on record-scoped approvals.
pub(crate) fn permits_capability(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    permission: &str,
) -> bool {
    decide_capability(roles, auth, permission).is_ok()
}

/// Refuses an organisation-wide kill or freeze unless the caller also holds
/// `response.execute.wide`: device and session scope need only the method's `response.execute`.
pub(crate) fn require_kill_scope(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    scope: KillScope,
) -> Result<(), ApiError> {
    match scope {
        KillScope::Organisation => require(roles, auth, perm::RESPONSE_EXECUTE_WIDE),
        KillScope::Session | KillScope::Device => Ok(()),
    }
}

pub(crate) fn decide(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    permission: &str,
    target: Target<'_>,
) -> Result<(), Denial> {
    let proof_age_s = if auth.confirmation.is_step_up() {
        0
    } else {
        -1
    };
    decide_with_proof_age(roles, auth, permission, target, proof_age_s)
}

/// A decision that knows how many seconds ago the caller proved presence with a passkey
/// (`-1` when it did not), for base policies that require a recent proof.
pub(crate) fn decide_with_proof_age(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    permission: &str,
    target: Target<'_>,
    proof_age_s: i64,
) -> Result<(), Denial> {
    let (catalogue, entry, granted) = prepare_decision(roles, auth, permission)?;
    if entry.realm == Realm::Device {
        return device_decision(auth, permission);
    }
    cedar::evaluate(catalogue, entry, auth, &granted, target, proof_age_s)
}

fn decide_capability(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    permission: &str,
) -> Result<(), Denial> {
    let (catalogue, entry, granted) = prepare_decision(roles, auth, permission)?;
    if entry.realm == Realm::Device {
        return device_decision(auth, permission);
    }
    let proof_age_s = if auth.confirmation.is_step_up() {
        0
    } else {
        -1
    };
    cedar::evaluate_route_capability(catalogue, entry, auth, &granted, proof_age_s)
}

fn prepare_decision(
    roles: &dyn RoleSource,
    auth: &AuthContext,
    permission: &str,
) -> Result<(&'static Catalogue, &'static Permission, Vec<GrantedRole>), Denial> {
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
    let granted = if entry.realm == Realm::Device {
        Vec::new()
    } else {
        granted_roles(catalogue, roles, auth, entry.realm)
    };
    Ok((catalogue, entry, granted))
}

fn device_decision(auth: &AuthContext, permission: &str) -> Result<(), Denial> {
    // A device credential is minted for one device operation and carries only it.
    if auth.has_token_scope(permission) {
        Ok(())
    } else {
        Err(Denial::Missing)
    }
}

/// Every permission the caller's roles grant in its own realm, before the base forbids.
pub(crate) fn held_permissions(roles: &dyn RoleSource, auth: &AuthContext) -> BTreeSet<String> {
    let Ok(catalogue) = catalogue() else {
        return BTreeSet::new();
    };
    let realm = match auth.plane {
        AuthPlane::Console => Realm::Console,
        AuthPlane::Operator => Realm::Operator,
        AuthPlane::Device => return BTreeSet::new(),
    };
    granted_roles(catalogue, roles, auth, realm)
        .into_iter()
        .flat_map(|role| role.permissions)
        .collect()
}

/// A role the caller holds, with the permissions it grants.
pub(crate) struct GrantedRole {
    pub id: String,
    pub permissions: Vec<String>,
}

/// The caller's roles with what each grants. An agent session acts for its sponsor, bounded by
/// its token: each role keeps only the permissions the token's scopes also name.
fn granted_roles(
    catalogue: &Catalogue,
    roles: &dyn RoleSource,
    auth: &AuthContext,
    realm: Realm,
) -> Vec<GrantedRole> {
    let in_token = |permission: &String| {
        auth.kind != PrincipalKind::AgentSession
            || auth.token_scopes.is_none()
            || auth.has_token_scope(permission)
    };
    auth.roles
        .iter()
        .filter_map(|id| {
            let permissions: Vec<String> = match catalogue.role(id) {
                Some(builtin) if builtin.realm == realm => builtin.permissions.clone(),
                Some(_) => return None,
                None if realm == Realm::Console => {
                    roles.custom_role_permissions(&auth.tenant_id, id)?
                }
                None => return None,
            };
            let permissions = permissions.into_iter().filter(|p| in_token(p)).collect();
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

/// The permissions Console role `id` grants an organisation: a built-in role's, or the
/// organisation's custom role's. `None` when the organisation has no such role.
pub(crate) fn console_role_permissions(
    roles: &dyn RoleSource,
    tenant: &str,
    id: &str,
) -> Option<Vec<String>> {
    match catalogue().ok()?.role(id) {
        Some(builtin) if builtin.realm == Realm::Console => Some(builtin.permissions.clone()),
        Some(_) => None,
        None => roles.custom_role_permissions(tenant, id),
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

/// Every built-in Console role except those that execute response or update findings, so a test
/// principal can write policy without breaking separation of duties.
#[cfg(test)]
pub(crate) fn builtin_roles_without_response() -> Vec<String> {
    catalogue()
        .map(|c| {
            c.roles()
                .iter()
                .filter(|r| {
                    r.realm == Realm::Console
                        && !r.permissions.iter().any(|p| {
                            p == perm::RESPONSE_EXECUTE
                                || p == perm::RESPONSE_EXECUTE_WIDE
                                || p == perm::FINDING_UPDATE
                        })
                })
                .map(|r| r.id.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// The catalogue entry of `permission`, when it exists.
pub(crate) fn permission(permission: &str) -> Option<&'static Permission> {
    catalogue().ok()?.permission(permission)
}
