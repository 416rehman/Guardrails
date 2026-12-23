// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `FeedService` method table, checked against the descriptor by `descriptor_parity`.

use super::methods::{IdempotencyLevel, MethodDescriptor};
use super::types::{AuditClass, ConfirmClass, RateClass};

const FEED_SVC: &str = "grdr.api.feed.v1alpha1.FeedService";

pub const FEED_METHODS: &[MethodDescriptor] = &[
    MethodDescriptor {
        service: FEED_SVC,
        method: "Read",
        path: "/grdr.api.feed.v1alpha1.FeedService/Read",
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "audit.read",
        audit: AuditClass::SensitiveRead,
        rate_class: RateClass::Bulk,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        no_store: false,
        collection: None,
    },
    MethodDescriptor {
        service: FEED_SVC,
        method: "Follow",
        path: "/grdr.api.feed.v1alpha1.FeedService/Follow",
        idempotency: IdempotencyLevel::NoSideEffects,
        permission: "audit.read",
        audit: AuditClass::SensitiveRead,
        rate_class: RateClass::Bulk,
        confirm: ConfirmClass::None,
        mcp_exposed: false,
        no_store: false,
        collection: None,
    },
];
