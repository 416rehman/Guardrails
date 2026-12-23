// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! What the daemon and the engine exchange to install and repair agent hooks (`docs/design/05`).
//! The engine merges the hook entries into the agent's configuration and answers with the files
//! to write; the privileged daemon writes them and parses none of the content.

use serde::{Deserialize, Serialize};

use crate::InstallProfile;
use crate::discovery_probe::{DiscoveryProbeSnapshot, ProbeRoot, base64_bytes};

/// One agent whose hook the engine plans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookTarget {
    pub agent_id: String,
    /// Set when the hook goes into the agent's managed-settings file, which a person cannot
    /// remove, instead of the person's own configuration.
    pub managed: Option<ManagedHookFile>,
}

/// The managed-settings file the daemon resolved for an agent, and what it holds now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedHookFile {
    pub path: String,
    /// The file as the daemon read it; `None` when the file does not exist yet.
    pub existing: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookReconcileRequest {
    pub profile: InstallProfile,
    pub snapshot: DiscoveryProbeSnapshot,
    pub targets: Vec<HookTarget>,
    /// Plan the writes. Unset, the engine only says what a write would change.
    pub apply: bool,
}

/// What planning one agent's hook found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
pub enum HookPlanOutcome {
    /// The hook is in place and current.
    AlreadyInstalled,
    /// The hook was added or repaired by the planned writes.
    Applied,
    /// The hook is missing or out of date and no write was planned.
    WouldApply,
    /// The agent cannot take a hook, or its configuration is unsafe to change.
    Refused { reason: String },
    /// The catalogue does not know the agent, for example one found only by what it does.
    NotCatalogued,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookOutcome {
    pub agent_id: String,
    pub managed: bool,
    pub outcome: HookPlanOutcome,
}

/// Where a planned write lands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "place", rename_all = "snake_case")]
pub enum WritePlace {
    Probe { root: ProbeRoot, rel_path: String },
    Absolute { path: String },
}

/// One change to a file, in the order the daemon applies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PlannedOp {
    Write {
        place: WritePlace,
        #[serde(with = "base64_bytes")]
        bytes: Vec<u8>,
        private: bool,
        executable: bool,
    },
    Remove {
        place: WritePlace,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookReconcileResult {
    pub outcomes: Vec<HookOutcome>,
    pub ops: Vec<PlannedOp>,
}
