// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The `grdr.api.tenancy` Connect routes: accounts, privacy settings, roles and service accounts.

use axum::Router;
use axum::routing::{get, post};

use super::{identity_providers, roles, service_accounts, tenancy};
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
        .route(
            "/grdr.api.tenancy.v1alpha1.ServiceAccountService/ListServiceAccounts",
            get(service_accounts::list_service_accounts)
                .post(service_accounts::list_service_accounts),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.ServiceAccountService/CreateServiceAccount",
            post(service_accounts::create_service_account),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.ServiceAccountService/UpdateServiceAccount",
            post(service_accounts::update_service_account),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.ServiceAccountService/RotateServiceAccountToken",
            post(service_accounts::rotate_service_account_token),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.ServiceAccountService/DeleteServiceAccount",
            post(service_accounts::delete_service_account),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.IdentityProviderService/ListIdentityProviders",
            get(identity_providers::list_identity_providers)
                .post(identity_providers::list_identity_providers),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.IdentityProviderService/CreateIdentityProvider",
            post(identity_providers::create_identity_provider),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.IdentityProviderService/RotateIdentityProviderCredential",
            post(identity_providers::rotate_identity_provider_credential),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.IdentityProviderService/RevokeIdentityProvider",
            post(identity_providers::revoke_identity_provider),
        )
        .route(
            "/grdr.api.tenancy.v1alpha1.IdentityProviderService/DeleteIdentityProvider",
            post(identity_providers::delete_identity_provider),
        )
}
