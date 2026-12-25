// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use super::collections::CollectionKind;
use crate::generated::grdr::common::v1alpha1::{AuditClass, ConfirmClass, RateClass};

const OVERVIEW_SVC: &str = "grdr.api.overview.v1alpha1.OverviewService";
const VERDICT_SVC: &str = "grdr.api.verdict.v1alpha1.VerdictService";
const INVENTORY_SVC: &str = "grdr.api.inventory.v1alpha1.InventoryService";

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
    pub permission: &'static str,
    pub audit: AuditClass,
    pub rate_class: RateClass,
    pub confirm: ConfirmClass,
    pub mcp_exposed: bool,
    /// Responses carry one-time secrets and must never be cached or replayed.
    pub no_store: bool,
    /// The collection a read returns, or the one a mutation writes: its revision is the etag an
    /// `If-Match` on the mutation names (AIP-154).
    pub collection: Option<CollectionKind>,
}

macro_rules! rpc {
    ($svc:expr, $name:literal, $path:literal, $idem:expr, $permission:literal, $audit:expr, $rate:expr, $confirm:expr, $mcp:expr, $col:expr) => {
        rpc!(
            $svc,
            $name,
            $path,
            $idem,
            $permission,
            $audit,
            $rate,
            $confirm,
            $mcp,
            $col,
            false
        )
    };
    ($svc:expr, $name:literal, $path:literal, $idem:expr, $permission:literal, $audit:expr, $rate:expr, $confirm:expr, $mcp:expr, $col:expr, $no_store:expr) => {
        MethodDescriptor {
            service: $svc,
            method: $name,
            path: $path,
            idempotency: $idem,
            permission: $permission,
            audit: $audit,
            rate_class: $rate,
            confirm: $confirm,
            mcp_exposed: $mcp,
            no_store: $no_store,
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
        "overview.read",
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
        "overview.read",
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
        "keys.read",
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
        "audit.read",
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
        "audit.read",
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
        "overview.read",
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
        "verdict.evaluate",
        AuditClass::Mutation,
        RateClass::Interactive,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        VERDICT_SVC,
        "EvaluateDryRun",
        "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateDryRun",
        IdempotencyLevel::NoSideEffects,
        "policy.read",
        AuditClass::Read,
        RateClass::Bulk,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        VERDICT_SVC,
        "EvaluateBrowser",
        "/grdr.api.verdict.v1alpha1.VerdictService/EvaluateBrowser",
        IdempotencyLevel::Unknown,
        "verdict.evaluate",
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
        "device.self.ingest",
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
        "inventory.read",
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
        "device.self.enrol",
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
        "device.self.rotate_key",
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
        "device.manage",
        AuditClass::CriticalMutation,
        RateClass::Interactive,
        ConfirmClass::Typed,
        false,
        Some(CollectionKind::Devices)
    ),
    rpc!(
        INVENTORY_SVC,
        "RetireDevice",
        "/grdr.api.inventory.v1alpha1.InventoryService/RetireDevice",
        IdempotencyLevel::Unknown,
        "device.manage",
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
        "device.manage",
        AuditClass::CriticalMutation,
        RateClass::Interactive,
        ConfirmClass::Typed,
        false,
        Some(CollectionKind::Devices)
    ),
    rpc!(
        INVENTORY_SVC,
        "ListDeviceAdmissions",
        "/grdr.api.inventory.v1alpha1.InventoryService/ListDeviceAdmissions",
        IdempotencyLevel::NoSideEffects,
        "inventory.read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        INVENTORY_SVC,
        "ApproveDeviceAdmission",
        "/grdr.api.inventory.v1alpha1.InventoryService/ApproveDeviceAdmission",
        IdempotencyLevel::Unknown,
        "device.enrol",
        AuditClass::CriticalMutation,
        RateClass::Interactive,
        ConfirmClass::Consequence,
        false,
        None
    ),
    rpc!(
        INVENTORY_SVC,
        "ReleaseDevice",
        "/grdr.api.inventory.v1alpha1.InventoryService/ReleaseDevice",
        IdempotencyLevel::Unknown,
        "device.manage",
        AuditClass::CriticalMutation,
        RateClass::Interactive,
        ConfirmClass::Consequence,
        false,
        None
    ),
    rpc!(
        INVENTORY_SVC,
        "DeviceCheckin",
        "/grdr.api.inventory.v1alpha1.InventoryService/DeviceCheckin",
        IdempotencyLevel::Unknown,
        "device.self.checkin",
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
        "inventory.read",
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
        "inventory.read",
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
        "inventory.read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        true,
        Some(CollectionKind::Artifacts)
    ),
    rpc!(
        INVENTORY_SVC,
        "GetInventorySummary",
        "/grdr.api.inventory.v1alpha1.InventoryService/GetInventorySummary",
        IdempotencyLevel::NoSideEffects,
        "inventory.read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        false,
        Some(CollectionKind::Devices)
    ),
    rpc!(
        INVENTORY_SVC,
        "GetConnectConfig",
        "/grdr.api.inventory.v1alpha1.InventoryService/GetConnectConfig",
        IdempotencyLevel::NoSideEffects,
        "inventory.read",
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
        "device.enrol",
        AuditClass::CriticalMutation,
        RateClass::Interactive,
        ConfirmClass::Consequence,
        false,
        Some(CollectionKind::Keys),
        true
    ),
    rpc!(
        INVENTORY_SVC,
        "RevokeDeploymentKey",
        "/grdr.api.inventory.v1alpha1.InventoryService/RevokeDeploymentKey",
        IdempotencyLevel::Unknown,
        "device.enrol",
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
        "inventory.read",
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
        "integration.read",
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
        "integration.write",
        AuditClass::Mutation,
        RateClass::Interactive,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        INVENTORY_SVC,
        "ListSuppressedAddresses",
        "/grdr.api.inventory.v1alpha1.InventoryService/ListSuppressedAddresses",
        IdempotencyLevel::NoSideEffects,
        "integration.read",
        AuditClass::Read,
        RateClass::Standard,
        ConfirmClass::None,
        false,
        None
    ),
    rpc!(
        INVENTORY_SVC,
        "DeleteSuppressedAddress",
        "/grdr.api.inventory.v1alpha1.InventoryService/DeleteSuppressedAddress",
        IdempotencyLevel::Unknown,
        "integration.write",
        AuditClass::Mutation,
        RateClass::Interactive,
        ConfirmClass::None,
        false,
        None
    ),
];
