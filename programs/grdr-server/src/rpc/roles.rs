// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `RoleService`: the Console permission catalogue, its built-in roles and the organisation's
//! custom roles.

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::response::Response;

use grdr_proto::api::tenancy::{
    CataloguePermission, CreateRoleRequest, CreateRoleResponse, DeleteRoleRequest,
    DeleteRoleResponse, ListRolesRequest, ListRolesResponse, Role, UpdateRoleRequest,
    UpdateRoleResponse,
};
use grdr_schema::access::{Realm, catalogue};

use crate::access::custom_roles::{self, CustomRole, RoleDraft};
use crate::access::service_accounts::{self, ServiceAccount as StoredAccount};
use crate::connect_error::ApiError;
use crate::rpc::run_rpc_ctx;
use crate::store::AppState;
use crate::store::kv::Versioned;

fn unavailable() -> ApiError {
    crate::access::Denial::Unavailable.into_api_error(crate::access::perm::ROLE_READ)
}

/// The principals bound to `role` now, configured ones and service accounts, so an owner sees
/// who a change affects.
fn bound_principals(
    state: &AppState,
    tenant: &str,
    accounts: &[Versioned<StoredAccount>],
    role: &str,
) -> Vec<String> {
    let mut bound = state.role_bindings.holders(tenant, role);
    bound.extend(service_accounts::holders(accounts, role));
    bound.sort();
    bound
}

fn custom_to_proto(
    state: &AppState,
    tenant: &str,
    accounts: &[Versioned<StoredAccount>],
    role: Versioned<CustomRole>,
) -> Role {
    Role {
        bound_principals: bound_principals(state, tenant, accounts, &role.value.id),
        id: role.value.id,
        name: role.value.name,
        summary: role.value.summary,
        built_in: false,
        permissions: role.value.permissions,
        version: role.version,
        ..Default::default()
    }
}

pub async fn list_roles(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.RoleService/ListRoles",
        state,
        request,
        |state, auth, _req: ListRolesRequest| async move {
            let catalogue = catalogue().map_err(|_| unavailable())?;
            let accounts = service_accounts::list(&state.kv, &auth.tenant_id)?;
            let built_in = catalogue
                .roles()
                .iter()
                .filter(|role| role.realm == Realm::Console)
                .map(|role| Role {
                    id: role.id.clone(),
                    name: role.name.clone(),
                    summary: role.summary.clone(),
                    built_in: true,
                    permissions: role.permissions.clone(),
                    version: 0,
                    bound_principals: bound_principals(
                        &state,
                        &auth.tenant_id,
                        &accounts,
                        &role.id,
                    ),
                    ..Default::default()
                });
            let custom = custom_roles::list(&state.kv, &auth.tenant_id)?
                .into_iter()
                .map(|role| custom_to_proto(&state, &auth.tenant_id, &accounts, role));
            let permissions = catalogue
                .realm_permissions(Realm::Console)
                .map(|p| CataloguePermission {
                    id: p.id.clone(),
                    resource_type: p.resource.clone(),
                    kind: p.kind.as_str().to_owned(),
                    widens: p.widens,
                    summary: p.summary.clone(),
                    ..Default::default()
                })
                .collect();
            Ok((
                ListRolesResponse {
                    roles: built_in.chain(custom).collect(),
                    permissions,
                    revision: None.into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn create_role(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.RoleService/CreateRole",
        state,
        request,
        |state, auth, req: CreateRoleRequest| async move {
            let max = state.limits.server.tenancy.custom_roles_max;
            let draft = RoleDraft {
                id: req.id,
                name: req.name,
                summary: req.summary,
                permissions: req.permissions,
            };
            let role = custom_roles::create(&state, &auth, max, draft).await?;
            let accounts = service_accounts::list(&state.kv, &auth.tenant_id)?;
            Ok((
                CreateRoleResponse {
                    role: Some(custom_to_proto(&state, &auth.tenant_id, &accounts, role)).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn update_role(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.RoleService/UpdateRole",
        state,
        request,
        |state, auth, req: UpdateRoleRequest| async move {
            let draft = RoleDraft {
                id: req.id,
                name: req.name,
                summary: req.summary,
                permissions: req.permissions,
            };
            let role = custom_roles::update(&state, &auth, draft, req.version).await?;
            let accounts = service_accounts::list(&state.kv, &auth.tenant_id)?;
            Ok((
                UpdateRoleResponse {
                    role: Some(custom_to_proto(&state, &auth.tenant_id, &accounts, role)).into(),
                    ..Default::default()
                },
                None,
            ))
        },
    )
    .await
}

pub async fn delete_role(State(state): State<AppState>, request: Request<Body>) -> Response {
    run_rpc_ctx(
        "/grdr.api.tenancy.v1alpha1.RoleService/DeleteRole",
        state,
        request,
        |state, auth, req: DeleteRoleRequest| async move {
            custom_roles::delete(&state, &auth, &req.id).await?;
            Ok((DeleteRoleResponse::default(), None))
        },
    )
    .await
}
