// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Pass 4 declared-vs-observed inventory reconciliation and ABOM synthesis re-exported from `grdr-discover`.

pub use grdr_discover::abom::{
    AbomComponent, AgentBom, AgentDeclaration, DiffState, DriftKind, InventoryDiffRecord,
    ObservedAgentState, PresenceState, build_agent_bom, reconcile_inventory_diff,
};
