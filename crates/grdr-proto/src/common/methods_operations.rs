// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::methods::{ALL_METHODS, IdempotencyLevel, MethodDescriptor};
use super::methods_activity::ACTIVITY_METHODS;
use super::methods_operator::OPERATOR_METHODS;
use super::methods_policy::POLICY_METHODS;
use super::methods_support::SUPPORT_ACCESS_METHODS;
use super::methods_surfaces::SURFACES_METHODS;
use super::types::{AuditClass, ConfirmClass, RateClass};

const OPERATIONS_SVC: &str = "grdr.api.operations.v1alpha1.OperationsService";

pub const OPERATIONS_METHODS: &[MethodDescriptor] = &[
    MethodDescriptor {
        service: OPERATIONS_SVC,
        method: "GetOperation",
        path: "/grdr.api.operations.v1alpha1.OperationsService/GetOperation",
        idempotency: IdempotencyLevel::NoSideEffects,
        scope: "operations:read",
        alt_scope: None,
        audit: AuditClass::Read,
        rate_class: RateClass::Interactive,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: OPERATIONS_SVC,
        method: "ListOperations",
        path: "/grdr.api.operations.v1alpha1.OperationsService/ListOperations",
        idempotency: IdempotencyLevel::NoSideEffects,
        scope: "operations:read",
        alt_scope: None,
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: OPERATIONS_SVC,
        method: "CancelOperation",
        path: "/grdr.api.operations.v1alpha1.OperationsService/CancelOperation",
        idempotency: IdempotencyLevel::Unknown,
        scope: "operations:write",
        alt_scope: None,
        audit: AuditClass::Mutation,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::Consequence,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: OPERATIONS_SVC,
        method: "WaitOperation",
        path: "/grdr.api.operations.v1alpha1.OperationsService/WaitOperation",
        idempotency: IdempotencyLevel::NoSideEffects,
        scope: "operations:read",
        alt_scope: None,
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
    },
];

/// Every served RPC method, from each table, in one pass.
pub fn all_methods() -> impl Iterator<Item = &'static MethodDescriptor> {
    ALL_METHODS
        .iter()
        .chain(POLICY_METHODS.iter())
        .chain(SURFACES_METHODS.iter())
        .chain(OPERATOR_METHODS.iter())
        .chain(ACTIVITY_METHODS.iter())
        .chain(OPERATIONS_METHODS.iter())
        .chain(SUPPORT_ACCESS_METHODS.iter())
}

pub fn find_method(path: &str) -> Option<&'static MethodDescriptor> {
    all_methods().find(|entry| entry.path == path)
}
