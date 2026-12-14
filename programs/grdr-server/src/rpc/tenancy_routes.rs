// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The `grdr.api.tenancy` Connect routes: accounts, privacy settings and roles.

use axum::Router;
use axum::routing::{get, post};

use super::{roles, tenancy};
use crate::store::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/grdr.api.tenancy.v1alpha1.UserService/ListUsers",
            get(tenancy::list_users).post(tenancy::list_users),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.UserService/GetUser",
            get(tenancy::get_user).post(tenancy::get_user),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.UserService/GetPrivacyConfig",
            get(tenancy::get_privacy_config).post(tenancy::get_privacy_config),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.UserService/UpdatePrivacyConfig",
            post(tenancy::update_privacy_config),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.RoleService/ListRoles",
            get(roles::list_roles).post(roles::list_roles),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.RoleService/CreateRole",
            post(roles::create_role),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.RoleService/UpdateRole",
            post(roles::update_role),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.RoleService/DeleteRole",
            post(roles::delete_role),
        )
}
