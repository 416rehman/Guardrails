// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::methods::{ALL_METHODS, IdempotencyLevel, MethodDescriptor};
use super::methods_activity::ACTIVITY_METHODS;
use super::methods_ingest::INGEST_METHODS;
use super::methods_operations::OPERATIONS_METHODS;
use super::methods_operator::OPERATOR_METHODS;
use super::methods_policy::POLICY_METHODS;
use super::methods_support::SUPPORT_ACCESS_METHODS;
use super::methods_surfaces::SURFACES_METHODS;
use super::types::{AuditClass, ConfirmClass, RateClass};

const ROLE_SVC: &str = "grdr.api.tenancy.v1alpha1.RoleService";

pub const ROLE_METHODS: &[MethodDescriptor] = &[
    role_rpc(
        "ListRoles",
        "/grdr.api.tenancy.v1alpha1.RoleService/ListRoles",
        IdempotencyLevel::NoSideEffects,
        "role.read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
    ),
    role_rpc(
        "CreateRole",
        "/grdr.api.tenancy.v1alpha1.RoleService/CreateRole",
        IdempotencyLevel::Unknown,
        "role.assign",
        AuditClass::CriticalMutation,
        RateClass::Critical,
        ConfirmClass::Consequence,
    ),
    role_rpc(
        "UpdateRole",
        "/grdr.api.tenancy.v1alpha1.RoleService/UpdateRole",
        IdempotencyLevel::Unknown,
        "role.assign",
        AuditClass::CriticalMutation,
        RateClass::Critical,
        ConfirmClass::Consequence,
    ),
    role_rpc(
        "DeleteRole",
        "/grdr.api.tenancy.v1alpha1.RoleService/DeleteRole",
        IdempotencyLevel::Unknown,
        "role.assign",
        AuditClass::CriticalMutation,
        RateClass::Critical,
        ConfirmClass::Consequence,
    ),
];

const fn role_rpc(
    method: &'static str,
    path: &'static str,
    idempotency: IdempotencyLevel,
    permission: &'static str,
    audit: AuditClass,
    rate_class: RateClass,
    confirm: ConfirmClass,
) -> MethodDescriptor {
    MethodDescriptor {
        service: ROLE_SVC,
        method,
        path,
        idempotency,
        permission,
        audit,
        rate_class,
        confirm,
        mcp_exposed: false,
        collection: None,
    }
}

/// Every RPC method the server serves, across the method tables.
pub fn served_methods() -> impl Iterator<Item = &'static MethodDescriptor> {
    ALL_METHODS
        .iter()
        .chain(POLICY_METHODS.iter())
        .chain(SURFACES_METHODS.iter())
        .chain(OPERATOR_METHODS.iter())
        .chain(ACTIVITY_METHODS.iter())
        .chain(ROLE_METHODS.iter())
        .chain(OPERATIONS_METHODS.iter())
        .chain(SUPPORT_ACCESS_METHODS.iter())
        .chain(INGEST_METHODS.iter())
}

pub fn find_method(path: &str) -> Option<&'static MethodDescriptor> {
    served_methods().find(|entry| entry.path == path)
}
