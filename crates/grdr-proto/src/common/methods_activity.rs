// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::methods::{IdempotencyLevel, MethodDescriptor};
use super::types::{AuditClass, CollectionKind, ConfirmClass, RateClass};

const SESSION_SVC: &str = "grdr.api.activity.v1alpha1.SessionService";
const ACTIVITY_SVC: &str = "grdr.api.activity.v1alpha1.ActivityService";
const SAVED_VIEW_SVC: &str = "grdr.api.activity.v1alpha1.SavedViewService";

pub const ACTIVITY_METHODS: &[MethodDescriptor] = &[
    MethodDescriptor {
        service: SESSION_SVC,
        method: "ListSessions",
        path: "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "session.metadata.read",
        audit: AuditClass::SensitiveRead,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: true,
        collection: Some(CollectionKind::Sessions),
        non_replayable_secret: false,
    },
    MethodDescriptor {
        service: SESSION_SVC,
        method: "GetSession",
        path: "/grdr.api.activity.v1alpha1.SessionService/GetSession",
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "session.metadata.read",
        audit: AuditClass::SensitiveRead,
        rate_class: RateClass::Interactive,
        confirm: ConfirmClass::None,
        mcp_exposed: true,
        collection: Some(CollectionKind::Sessions),
        non_replayable_secret: false,
    },
    MethodDescriptor {
        service: SESSION_SVC,
        method: "GetQuerySchema",
        path: "/grdr.api.activity.v1alpha1.SessionService/GetQuerySchema",
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "session.metadata.read",
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
        non_replayable_secret: false,
    },
    MethodDescriptor {
        service: SESSION_SVC,
        method: "GetQueryEntities",
        path: "/grdr.api.activity.v1alpha1.SessionService/GetQueryEntities",
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "session.metadata.read",
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
        non_replayable_secret: false,
    },
    MethodDescriptor {
        service: SESSION_SVC,
        method: "GetQueryUserIntent",
        path: "/grdr.api.activity.v1alpha1.SessionService/GetQueryUserIntent",
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "session.metadata.read",
        audit: AuditClass::Read,
        rate_class: RateClass::Standard,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
        non_replayable_secret: false,
    },
    MethodDescriptor {
        service: SESSION_SVC,
        method: "SampleQuery",
        path: "/grdr.api.activity.v1alpha1.SessionService/SampleQuery",
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "session.metadata.read",
        audit: AuditClass::SensitiveRead,
        rate_class: RateClass::Interactive,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
        non_replayable_secret: false,
    },
    read(
        ACTIVITY_SVC,
        "GetActivitySchema",
        "/grdr.api.activity.v1alpha1.ActivityService/GetActivitySchema",
        AuditClass::Read,
        RateClass::Standard,
    ),
    read(
        ACTIVITY_SVC,
        "SearchEvents",
        "/grdr.api.activity.v1alpha1.ActivityService/SearchEvents",
        AuditClass::SensitiveRead,
        RateClass::Standard,
    ),
    read(
        ACTIVITY_SVC,
        "AggregateEvents",
        "/grdr.api.activity.v1alpha1.ActivityService/AggregateEvents",
        AuditClass::Read,
        RateClass::Standard,
    ),
    read(
        ACTIVITY_SVC,
        "GetFacetCounts",
        "/grdr.api.activity.v1alpha1.ActivityService/GetFacetCounts",
        AuditClass::Read,
        RateClass::Standard,
    ),
    read(
        ACTIVITY_SVC,
        "CompareEvents",
        "/grdr.api.activity.v1alpha1.ActivityService/CompareEvents",
        AuditClass::Read,
        RateClass::Standard,
    ),
    read(
        ACTIVITY_SVC,
        "ListEventPatterns",
        "/grdr.api.activity.v1alpha1.ActivityService/ListEventPatterns",
        AuditClass::Read,
        RateClass::Standard,
    ),
    read(
        ACTIVITY_SVC,
        "GetSessionSummary",
        "/grdr.api.activity.v1alpha1.ActivityService/GetSessionSummary",
        AuditClass::SensitiveRead,
        RateClass::Interactive,
    ),
    read(
        ACTIVITY_SVC,
        "ListSessionEvents",
        "/grdr.api.activity.v1alpha1.ActivityService/ListSessionEvents",
        AuditClass::SensitiveRead,
        RateClass::Interactive,
    ),
    read(
        ACTIVITY_SVC,
        "GetEvent",
        "/grdr.api.activity.v1alpha1.ActivityService/GetEvent",
        AuditClass::SensitiveRead,
        RateClass::Interactive,
    ),
    read(
        ACTIVITY_SVC,
        "SuggestValues",
        "/grdr.api.activity.v1alpha1.ActivityService/SuggestValues",
        AuditClass::Read,
        RateClass::Interactive,
    ),
    read(
        ACTIVITY_SVC,
        "TailEvents",
        "/grdr.api.activity.v1alpha1.ActivityService/TailEvents",
        AuditClass::Read,
        RateClass::Standard,
    ),
    MethodDescriptor {
        collection: Some(CollectionKind::SavedViews),
        ..read(
            SAVED_VIEW_SVC,
            "ListSavedViews",
            "/grdr.api.activity.v1alpha1.SavedViewService/ListSavedViews",
            AuditClass::Read,
            RateClass::Standard,
        )
    },
    write(
        "CreateSavedView",
        "/grdr.api.activity.v1alpha1.SavedViewService/CreateSavedView",
    ),
    write(
        "UpdateSavedView",
        "/grdr.api.activity.v1alpha1.SavedViewService/UpdateSavedView",
    ),
    write(
        "DeleteSavedView",
        "/grdr.api.activity.v1alpha1.SavedViewService/DeleteSavedView",
    ),
];

const fn read(
    service: &'static str,
    method: &'static str,
    path: &'static str,
    audit: AuditClass,
    rate_class: RateClass,
) -> MethodDescriptor {
    MethodDescriptor {
        service,
        method,
        path,
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "session.metadata.read",
        audit,
        rate_class,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
        non_replayable_secret: false,
    }
}

const fn write(method: &'static str, path: &'static str) -> MethodDescriptor {
    MethodDescriptor {
        service: SAVED_VIEW_SVC,
        method,
        path,
        idempotency: IdempotencyLevel::Unknown,
        permission: "session.saved_view.write",
        audit: AuditClass::Mutation,
        rate_class: RateClass::Interactive,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        collection: None,
        non_replayable_secret: false,
    }
}
