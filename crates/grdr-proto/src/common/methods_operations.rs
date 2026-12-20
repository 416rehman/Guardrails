// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::methods::{IdempotencyLevel, MethodDescriptor};
use super::types::{AuditClass, ConfirmClass, RateClass};

const OPERATIONS_SVC: &str = "grdr.api.operations.v1alpha1.OperationsService";

pub const OPERATIONS_METHODS: &[MethodDescriptor] = &[
    MethodDescriptor {
        service: OPERATIONS_SVC,
        method: "GetOperation",
        path: "/grdr.api.operations.v1alpha1.OperationsService/GetOperation",
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "policy.read",
        audit: AuditClass::Read,
        rate_class: RateClass::Interactive,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
        non_replayable_secret: false,
    },
    MethodDescriptor {
        service: OPERATIONS_SVC,
        method: "ListOperations",
        path: "/grdr.api.operations.v1alpha1.OperationsService/ListOperations",
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "policy.read",
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
        non_replayable_secret: false,
    },
    MethodDescriptor {
        service: OPERATIONS_SVC,
        method: "CancelOperation",
        path: "/grdr.api.operations.v1alpha1.OperationsService/CancelOperation",
        idempotency: IdempotencyLevel::Unknown,
        permission: "policy.draft.write",
        audit: AuditClass::Mutation,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::Consequence,
        mcp_exposed: false,
        collection: None,
        non_replayable_secret: false,
    },
    MethodDescriptor {
        service: OPERATIONS_SVC,
        method: "WaitOperation",
        path: "/grdr.api.operations.v1alpha1.OperationsService/WaitOperation",
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "policy.read",
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
        non_replayable_secret: false,
    },
];
