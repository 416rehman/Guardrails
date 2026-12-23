// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::methods::{ALL_METHODS, IdempotencyLevel, MethodDescriptor};
use super::methods_activity::ACTIVITY_METHODS;
use super::methods_operations::OPERATIONS_METHODS;
use super::methods_operator::OPERATOR_METHODS;
use super::methods_policy::POLICY_METHODS;
use super::methods_support::SUPPORT_ACCESS_METHODS;
use super::methods_surfaces::SURFACES_METHODS;
use super::types::{AuditClass, ConfirmClass, RateClass};

const ROLE_SVC: &str = "grdr.api.tenancy.v1alpha1.RoleService";
const SERVICE_ACCOUNT_SVC: &str = "grdr.api.tenancy.v1alpha1.ServiceAccountService";
const IDENTITY_PROVIDER_SVC: &str = "grdr.api.tenancy.v1alpha1.IdentityProviderService";

const fn read_rpc(
    service: &'static str,
    method: &'static str,
    path: &'static str,
    permission: &'static str,
) -> MethodDescriptor {
    MethodDescriptor {
        service,
        method,
        path,
        idempotency: IdempotencyLevel::NoSideEffects,
        permission,
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        no_store: false,
        collection: None,
    }
}

const fn critical_rpc(
    service: &'static str,
    method: &'static str,
    path: &'static str,
    permission: &'static str,
) -> MethodDescriptor {
    MethodDescriptor {
        service,
        method,
        path,
        idempotency: IdempotencyLevel::Unknown,
        permission,
        audit: AuditClass::CriticalMutation,
        rate_class: RateClass::Critical,
        confirm: ConfirmClass::Consequence,
        mcp_exposed: false,
        no_store: false,
        collection: None,
    }
}
pub const ROLE_METHODS: &[MethodDescriptor] = &[
    read_rpc(
        ROLE_SVC,
        "ListRoles",
        "/grdr.api.tenancy.v1alpha1.RoleService/ListRoles",
        "role.read",
    ),
    critical_rpc(
        ROLE_SVC,
        "CreateRole",
        "/grdr.api.tenancy.v1alpha1.RoleService/CreateRole",
        "role.assign",
    ),
    critical_rpc(
        ROLE_SVC,
        "UpdateRole",
        "/grdr.api.tenancy.v1alpha1.RoleService/UpdateRole",
        "role.assign",
    ),
    critical_rpc(
        ROLE_SVC,
        "DeleteRole",
        "/grdr.api.tenancy.v1alpha1.RoleService/DeleteRole",
        "role.assign",
    ),
];

pub const SERVICE_ACCOUNT_METHODS: &[MethodDescriptor] = &[
    read_rpc(
        SERVICE_ACCOUNT_SVC,
        "ListServiceAccounts",
        "/grdr.api.tenancy.v1alpha1.ServiceAccountService/ListServiceAccounts",
        "account.read",
    ),
    MethodDescriptor {
        no_store: true,
        ..critical_rpc(
            SERVICE_ACCOUNT_SVC,
            "CreateServiceAccount",
            "/grdr.api.tenancy.v1alpha1.ServiceAccountService/CreateServiceAccount",
            "role.assign",
        )
    },
    critical_rpc(
        SERVICE_ACCOUNT_SVC,
        "UpdateServiceAccount",
        "/grdr.api.tenancy.v1alpha1.ServiceAccountService/UpdateServiceAccount",
        "role.assign",
    ),
    MethodDescriptor {
        no_store: true,
        ..critical_rpc(
            SERVICE_ACCOUNT_SVC,
            "RotateServiceAccountToken",
            "/grdr.api.tenancy.v1alpha1.ServiceAccountService/RotateServiceAccountToken",
            "role.assign",
        )
    },
    critical_rpc(
        SERVICE_ACCOUNT_SVC,
        "DeleteServiceAccount",
        "/grdr.api.tenancy.v1alpha1.ServiceAccountService/DeleteServiceAccount",
        "role.assign",
    ),
];

pub const IDENTITY_PROVIDER_METHODS: &[MethodDescriptor] = &[
    read_rpc(
        IDENTITY_PROVIDER_SVC,
        "ListIdentityProviders",
        "/grdr.api.tenancy.v1alpha1.IdentityProviderService/ListIdentityProviders",
        "idp.read",
    ),
    MethodDescriptor {
        no_store: true,
        ..critical_rpc(
            IDENTITY_PROVIDER_SVC,
            "CreateIdentityProvider",
            "/grdr.api.tenancy.v1alpha1.IdentityProviderService/CreateIdentityProvider",
            "idp.manage",
        )
    },
    MethodDescriptor {
        no_store: true,
        ..critical_rpc(
            IDENTITY_PROVIDER_SVC,
            "RotateIdentityProviderCredential",
            "/grdr.api.tenancy.v1alpha1.IdentityProviderService/RotateIdentityProviderCredential",
            "idp.manage",
        )
    },
    critical_rpc(
        IDENTITY_PROVIDER_SVC,
        "RevokeIdentityProvider",
        "/grdr.api.tenancy.v1alpha1.IdentityProviderService/RevokeIdentityProvider",
        "idp.manage",
    ),
    critical_rpc(
        IDENTITY_PROVIDER_SVC,
        "DeleteIdentityProvider",
        "/grdr.api.tenancy.v1alpha1.IdentityProviderService/DeleteIdentityProvider",
        "idp.manage",
    ),
];

/// Every RPC method the server serves, across the method tables.
pub fn served_methods() -> impl Iterator<Item = &'static MethodDescriptor> {
    ALL_METHODS
        .iter()
        .chain(POLICY_METHODS.iter())
        .chain(SURFACES_METHODS.iter())
        .chain(OPERATOR_METHODS.iter())
        .chain(ACTIVITY_METHODS.iter())
        .chain(ROLE_METHODS.iter())
        .chain(SERVICE_ACCOUNT_METHODS.iter())
        .chain(IDENTITY_PROVIDER_METHODS.iter())
        .chain(OPERATIONS_METHODS.iter())
        .chain(SUPPORT_ACCESS_METHODS.iter())
}

pub fn find_method(path: &str) -> Option<&'static MethodDescriptor> {
    served_methods().find(|entry| entry.path == path)
}
