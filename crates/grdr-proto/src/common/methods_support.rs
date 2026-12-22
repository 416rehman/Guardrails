// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::methods::{IdempotencyLevel, MethodDescriptor};
use crate::generated::grdr::common::v1alpha1::{AuditClass, ConfirmClass, RateClass};

const SUPPORT_SVC: &str = "grdr.api.tenancy.v1alpha1.SupportAccessService";
const OPERATOR_SVC: &str = "grdr.operator.v1alpha1.OperatorService";

macro_rules! support_rpc {
    ($svc:expr, $name:literal, $path:literal, $idem:expr, $permission:literal, $audit:expr, $rate:expr, $confirm:expr) => {
        MethodDescriptor {
            service: $svc,
            method: $name,
            path: $path,
            idempotency: $idem,
            permission: $permission,
            audit: $audit,
            rate_class: $rate,
            confirm: $confirm,
            mcp_exposed: false,
            no_store: false,
            collection: None,
        }
    };
}

/// Support access RPCs on both planes (design/21 section 8).
pub const SUPPORT_ACCESS_METHODS: &[MethodDescriptor] = &[
    support_rpc!(
        SUPPORT_SVC,
        "ListSupportAccess",
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/ListSupportAccess",
        IdempotencyLevel::NoSideEffects,
        "support_access.read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None
    ),
    support_rpc!(
        SUPPORT_SVC,
        "ListActiveSupportAccess",
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/ListActiveSupportAccess",
        IdempotencyLevel::NoSideEffects,
        "overview.read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None
    ),
    support_rpc!(
        SUPPORT_SVC,
        "ApproveSupportAccess",
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/ApproveSupportAccess",
        IdempotencyLevel::Unknown,
        "support.approve",
        AuditClass::CriticalMutation,
        RateClass::Critical,
        ConfirmClass::Consequence
    ),
    support_rpc!(
        SUPPORT_SVC,
        "DenySupportAccess",
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/DenySupportAccess",
        IdempotencyLevel::Unknown,
        "support.approve",
        AuditClass::Mutation,
        RateClass::Interactive,
        ConfirmClass::Consequence
    ),
    support_rpc!(
        SUPPORT_SVC,
        "RevokeSupportAccess",
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/RevokeSupportAccess",
        IdempotencyLevel::Unknown,
        "support.approve",
        AuditClass::Mutation,
        RateClass::Interactive,
        ConfirmClass::Consequence
    ),
    support_rpc!(
        SUPPORT_SVC,
        "UpdateSupportAccessSettings",
        "/grdr.api.tenancy.v1alpha1.SupportAccessService/UpdateSupportAccessSettings",
        IdempotencyLevel::Unknown,
        "support.approve",
        AuditClass::CriticalMutation,
        RateClass::Critical,
        ConfirmClass::Consequence
    ),
    support_rpc!(
        OPERATOR_SVC,
        "RequestSupportAccess",
        "/grdr.operator.v1alpha1.OperatorService/RequestSupportAccess",
        IdempotencyLevel::Unknown,
        "support_access.request",
        AuditClass::Mutation,
        RateClass::Interactive,
        ConfirmClass::Consequence
    ),
    support_rpc!(
        OPERATOR_SVC,
        "ApproveBreakGlass",
        "/grdr.operator.v1alpha1.OperatorService/ApproveBreakGlass",
        IdempotencyLevel::Unknown,
        "break_glass.approve",
        AuditClass::CriticalMutation,
        RateClass::Critical,
        ConfirmClass::Consequence
    ),
    support_rpc!(
        OPERATOR_SVC,
        "EndSupportAccess",
        "/grdr.operator.v1alpha1.OperatorService/EndSupportAccess",
        IdempotencyLevel::Unknown,
        "support_access.request",
        AuditClass::Mutation,
        RateClass::Interactive,
        ConfirmClass::Consequence
    ),
    support_rpc!(
        OPERATOR_SVC,
        "RevokeBreakGlass",
        "/grdr.operator.v1alpha1.OperatorService/RevokeBreakGlass",
        IdempotencyLevel::Unknown,
        "break_glass.revoke",
        AuditClass::CriticalMutation,
        RateClass::Critical,
        ConfirmClass::Consequence
    ),
    support_rpc!(
        OPERATOR_SVC,
        "ListSupportGrants",
        "/grdr.operator.v1alpha1.OperatorService/ListSupportGrants",
        IdempotencyLevel::NoSideEffects,
        "support_grants.read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None
    ),
    support_rpc!(
        OPERATOR_SVC,
        "GetOrganisationOverview",
        "/grdr.operator.v1alpha1.OperatorService/GetOrganisationOverview",
        IdempotencyLevel::NoSideEffects,
        "support_access.meta.read",
        AuditClass::SensitiveRead,
        RateClass::Standard,
        ConfirmClass::None
    ),
    support_rpc!(
        OPERATOR_SVC,
        "ListOrganisationAuditEvents",
        "/grdr.operator.v1alpha1.OperatorService/ListOrganisationAuditEvents",
        IdempotencyLevel::NoSideEffects,
        "support_access.meta.read",
        AuditClass::SensitiveRead,
        RateClass::Standard,
        ConfirmClass::None
    ),
];
