// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::types::{AuditClass, CollectionKind, ConfirmClass, RateClass};

const OVERVIEW_SVC: &str = "grdr.api.overview.v1alpha1.OverviewService";
const VERDICT_SVC: &str = "grdr.api.verdict.v1alpha1.VerdictService";
const INVENTORY_SVC: &str = "grdr.api.inventory.v1alpha1.InventoryService";
const SESSION_SVC: &str = "grdr.api.activity.v1alpha1.SessionService";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdempotencyLevel {
    Unknown,
    NoSideEffects,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MethodDescriptor {
    pub service: &'static str,
    pub method: &'static str,
    pub path: &'static str,
    pub idempotency: IdempotencyLevel,
    pub scope: &'static str,
    /// Optional alternate scope accepted for read-only listing across peer roles on the same plane.
    pub alt_scope: Option<&'static str>,
    pub audit: AuditClass,
    pub rate_class: RateClass,
    pub confirm: ConfirmClass,
    pub mcp_exposed: bool,
    /// The collection a read returns, or the one a mutation writes: its revision is the etag an
    /// `If-Match` on the mutation names (AIP-154).
    pub collection: Option<CollectionKind>,
}

macro_rules! rpc {
    ($svc:expr, $name:literal, $path:literal, $idem:expr, $scope:literal, $audit:expr, $rate:expr, $confirm:expr, $mcp:expr, $col:expr) => {
        MethodDescriptor {
            service: $svc,
            method: $name,
            path: $path,
            idempotency: $idem,
            scope: $scope,
            alt_scope: None,
            audit: $audit,
            rate_class: $rate,
            confirm: $confirm,
            mcp_exposed: $mcp,
            collection: $col,
        }
    };
}

pub const ALL_METHODS: &[MethodDescriptor] = &[
    rpc!(
        OVERVIEW_SVC,
        "GetHealth",
        "/grdr.api.overview.v1alpha1.OverviewService/GetHealth",
        IdempotencyLevel::NoSideEffects,
        "overview:read",
        AuditClass::None,
        RateClass::Health,
        ConfirmClass::None,
        true,
        None
    ),
    rpc!(
        OVERVIEW_SVC,
        "GetOverview",
        "/grdr.api.overview.v1alpha1.OverviewService/GetOverview",
        IdempotencyLevel::NoSideEffects,
        "overview:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        true,
        Some(CollectionKind::Overview)
    ),
    rpc!(
        OVERVIEW_SVC,
        "ListKeys",
        "/grdr.api.overview.v1alpha1.OverviewService/ListKeys",
        IdempotencyLevel::NoSideEffects,
        "keys:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        false,
        Some(CollectionKind::Keys)
    ),
    rpc!(
        OVERVIEW_SVC,
        "ExportOcsf",
        "/grdr.api.overview.v1alpha1.OverviewService/ExportOcsf",
        IdempotencyLevel::NoSideEffects,
        "audit:export",
        AuditClass::SensitiveRead,
        RateClass::Bulk,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        OVERVIEW_SVC,
        "ExportAuditJsonl",
        "/grdr.api.overview.v1alpha1.OverviewService/ExportAuditJsonl",
        IdempotencyLevel::NoSideEffects,
        "audit:export",
        AuditClass::SensitiveRead,
        RateClass::Bulk,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        OVERVIEW_SVC,
        "IssueLiveTicket",
        "/grdr.api.overview.v1alpha1.OverviewService/IssueLiveTicket",
        IdempotencyLevel::Unknown,
        "overview:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        VERDICT_SVC,
        "Evaluate",
        "/grdr.api.verdict.v1alpha1.VerdictService/Evaluate",
        IdempotencyLevel::Unknown,
        "verdict:evaluate",
        AuditClass::Mutation,
        RateClass::Interactive,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        VERDICT_SVC,
        "EvaluateBrowser",
        "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateBrowser",
        IdempotencyLevel::Unknown,
        "verdict:evaluate",
        AuditClass::Mutation,
        RateClass::Interactive,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        VERDICT_SVC,
        "IngestBatch",
        "/grdr.api.verdict.v1alpha1.VerdictService/IngestBatch",
        IdempotencyLevel::Unknown,
        "ingest:write",
        AuditClass::None,
        RateClass::Ingest,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        INVENTORY_SVC,
        "ListDevices",
        "/grdr.api.inventory.v1alpha1.InventoryService/ListDevices",
        IdempotencyLevel::NoSideEffects,
        "inventory:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        true,
        Some(CollectionKind::Devices)
    ),
    rpc!(
        INVENTORY_SVC,
        "EnrolDevice",
        "/grdr.api.inventory.v1alpha1.InventoryService/EnrolDevice",
        IdempotencyLevel::Unknown,
        "device:enrol",
        AuditClass::CriticalMutation,
        RateClass::Ingest,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        INVENTORY_SVC,
        "RotateDeviceKey",
        "/grdr.api.inventory.v1alpha1.InventoryService/RotateDeviceKey",
        IdempotencyLevel::Unknown,
        "device:rotate",
        AuditClass::CriticalMutation,
        RateClass::Ingest,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        INVENTORY_SVC,
        "RevokeDevice",
        "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDevice",
        IdempotencyLevel::Unknown,
        "keys:write",
        AuditClass::CriticalMutation,
        RateClass::Interactive,
        ConfirmClass::Typed,
        false,
        Some(CollectionKind::Devices)
    ),
    rpc!(
        INVENTORY_SVC,
        "AllowDeviceReenrolment",
        "/grdr.api.inventory.v1alpha1.InventoryService/AllowDeviceReenrolment",
        IdempotencyLevel::Unknown,
        "keys:write",
        AuditClass::CriticalMutation,
        RateClass::Interactive,
        ConfirmClass::Typed,
        false,
        Some(CollectionKind::Devices)
    ),
    rpc!(
        INVENTORY_SVC,
        "DeviceCheckin",
        "/grdr.api.inventory.v1alpha1.InventoryService/DeviceCheckin",
        IdempotencyLevel::Unknown,
        "device:checkin",
        AuditClass::None,
        RateClass::Ingest,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        INVENTORY_SVC,
        "ListAgents",
        "/grdr.api.inventory.v1alpha1.InventoryService/ListAgents",
        IdempotencyLevel::NoSideEffects,
        "inventory:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        true,
        Some(CollectionKind::Agents)
    ),
    rpc!(
        INVENTORY_SVC,
        "ListMcpServers",
        "/grdr.api.inventory.v1alpha1.InventoryService/ListMcpServers",
        IdempotencyLevel::NoSideEffects,
        "inventory:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        true,
        Some(CollectionKind::McpServers)
    ),
    rpc!(
        INVENTORY_SVC,
        "ListArtifacts",
        "/grdr.api.inventory.v1alpha1.InventoryService/ListArtifacts",
        IdempotencyLevel::NoSideEffects,
        "inventory:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        true,
        Some(CollectionKind::Artifacts)
    ),
    rpc!(
        INVENTORY_SVC,
        "GetConnectConfig",
        "/grdr.api.inventory.v1alpha1.InventoryService/GetConnectConfig",
        IdempotencyLevel::NoSideEffects,
        "inventory:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        false,
        Some(CollectionKind::ConnectConfig)
    ),
    rpc!(
        INVENTORY_SVC,
        "CreateDeploymentKey",
        "/grdr.api.inventory.v1alpha1.InventoryService/CreateDeploymentKey",
        IdempotencyLevel::Unknown,
        "keys:write",
        AuditClass::CriticalMutation,
        RateClass::Interactive,
        ConfirmClass::Consequence,
        false,
        Some(CollectionKind::Keys)
    ),
    rpc!(
        INVENTORY_SVC,
        "RevokeDeploymentKey",
        "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDeploymentKey",
        IdempotencyLevel::Unknown,
        "keys:write",
        AuditClass::CriticalMutation,
        RateClass::Interactive,
        ConfirmClass::Typed,
        false,
        Some(CollectionKind::Keys)
    ),
    rpc!(
        INVENTORY_SVC,
        "RenderMdmConfig",
        "/grdr.api.inventory.v1alpha1.InventoryService/RenderMdmConfig",
        IdempotencyLevel::NoSideEffects,
        "inventory:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        INVENTORY_SVC,
        "ListIntegrations",
        "/grdr.api.inventory.v1alpha1.InventoryService/ListIntegrations",
        IdempotencyLevel::NoSideEffects,
        "integrations:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        true,
        Some(CollectionKind::Integrations)
    ),
    rpc!(
        INVENTORY_SVC,
        "CheckIntegrationReadiness",
        "/grdr.api.inventory.v1alpha1.InventoryService/CheckIntegrationReadiness",
        IdempotencyLevel::Unknown,
        "integrations:write",
        AuditClass::Mutation,
        RateClass::Interactive,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        SESSION_SVC,
        "ListSessions",
        "/grdr.api.activity.v1alpha1.SessionService/ListSessions",
        IdempotencyLevel::NoSideEffects,
        "activity:read",
        AuditClass::SensitiveRead,
        RateClass::Standard,
        ConfirmClass::None,
        true,
        Some(CollectionKind::Sessions)
    ),
    rpc!(
        SESSION_SVC,
        "GetSession",
        "/grdr.api.activity.v1alpha1.SessionService/GetSession",
        IdempotencyLevel::NoSideEffects,
        "activity:read",
        AuditClass::SensitiveRead,
        RateClass::Interactive,
        ConfirmClass::None,
        true,
        Some(CollectionKind::Sessions)
    ),
    rpc!(
        SESSION_SVC,
        "GetQuerySchema",
        "/grdr.api.activity.v1alpha1.SessionService/GetQuerySchema",
        IdempotencyLevel::NoSideEffects,
        "activity:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        SESSION_SVC,
        "GetQueryEntities",
        "/grdr.api.activity.v1alpha1.SessionService/GetQueryEntities",
        IdempotencyLevel::NoSideEffects,
        "activity:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        SESSION_SVC,
        "GetQueryUserIntent",
        "/grdr.api.activity.v1alpha1.SessionService/GetQueryUserIntent",
        IdempotencyLevel::NoSideEffects,
        "activity:read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        SESSION_SVC,
        "SampleQuery",
        "/grdr.api.activity.v1alpha1.SessionService/SampleQuery",
        IdempotencyLevel::NoSideEffects,
        "activity:read",
        AuditClass::SensitiveRead,
        RateClass::Interactive,
        ConfirmClass::None,
        false,
        None
    ),
];
