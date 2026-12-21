// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Resource collection identifiers used for ETag revision tracking across server RPC and store paths.

/// Server resource collection bucket keyed in revision and conditional GET tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CollectionKind {
    Overview,
    Keys,
    Packs,
    BrowserPolicies,
    Devices,
    Agents,
    McpServers,
    Artifacts,
    ConnectConfig,
    Integrations,
    Sessions,
    Users,
    PrivacyConfig,
    Approvals,
    Findings,
    Incidents,
    KillSwitch,
    AuditEvents,
    ReviewQueue,
    ComplianceWorkspace,
    ProviderWorkspace,
    OperatorState,
    Suppressions,
    RuleTunables,
    SavedViews,
}
