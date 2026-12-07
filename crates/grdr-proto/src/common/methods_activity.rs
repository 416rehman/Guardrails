// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::methods::{IdempotencyLevel, MethodDescriptor};
use super::types::{AuditClass, CollectionKind, ConfirmClass, RateClass};

const SESSION_SVC: &str = "grdr.api.activity.v1alpha1.SessionService";

pub const ACTIVITY_METHODS: &[MethodDescriptor] = &[
    MethodDescriptor {
        service: SESSION_SVC,
        method: "ListSessions",
        path: "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
        idempotency: IdempotencyLevel::NoSideEffects,
        scope: "activity:read",
        audit: AuditClass::SensitiveRead,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: true,
        collection: Some(CollectionKind::Sessions),
    },
    MethodDescriptor {
        service: SESSION_SVC,
        method: "GetSession",
        path: "/grdr.api.activity.v1alpha1.SessionService/GetSession",
        idempotency: IdempotencyLevel::NoSideEffects,
        scope: "activity:read",
        audit: AuditClass::SensitiveRead,
        rate_class: RateClass::Interactive,
        confirm: ConfirmClass::None,
        mcp_exposed: true,
        collection: Some(CollectionKind::Sessions),
    },
    MethodDescriptor {
        service: SESSION_SVC,
        method: "GetQuerySchema",
        path: "/grdr.api.activity.v1alpha1.SessionService/GetQuerySchema",
        idempotency: IdempotencyLevel::NoSideEffects,
        scope: "activity:read",
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: SESSION_SVC,
        method: "GetQueryEntities",
        path: "/grdr.api.activity.v1alpha1.SessionService/GetQueryEntities",
        idempotency: IdempotencyLevel::NoSideEffects,
        scope: "activity:read",
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: SESSION_SVC,
        method: "GetQueryUserIntent",
        path: "/grdr.api.activity.v1alpha1.SessionService/GetQueryUserIntent",
        idempotency: IdempotencyLevel::NoSideEffects,
        scope: "activity:read",
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
    },
    MethodDescriptor {
        service: SESSION_SVC,
        method: "SampleQuery",
        path: "/grdr.api.activity.v1alpha1.SessionService/SampleQuery",
        idempotency: IdempotencyLevel::NoSideEffects,
        scope: "activity:read",
        audit: AuditClass::SensitiveRead,
        rate_class: RateClass::Interactive,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
    },
];
