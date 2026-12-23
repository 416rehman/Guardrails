// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Dedicated D-21 containment launcher (`Delegate`, `WrapTools`, `WrapAgent`).

#[cfg(target_os = "linux")]
pub mod connect_supervisor;
pub mod executor;
pub mod floor_fallback;
pub mod gate;
pub mod ipc_transport;
pub mod linux_probe;
pub mod linux_runtime;
pub(crate) mod peer_channel;
pub mod planner;
pub mod planner_macos;
pub mod steering;
pub mod trust_bundle;

use grdr_model::CodedError;

pub const CODE_RUN_INVALID_PLAN: &str = "GRDR-RUN-0001";
pub const CODE_RUN_POLICY_DENIED: &str = "GRDR-RUN-0002";
pub const CODE_RUN_GATE_UNAVAILABLE: &str = "GRDR-RUN-0003";
pub const CODE_RUN_FLOOR_UNTRUSTED: &str = "GRDR-RUN-0004";
pub const CODE_RUN_SPAWN_FAILED: &str = "GRDR-RUN-0005";
pub const CODE_RUN_SUPERVISOR_UNAVAILABLE: &str = "GRDR-RUN-0006";
pub const CODE_RUN_INPUT_TOO_LARGE: &str = "GRDR-RUN-0007";
pub const CODE_RUN_TRUST_BUNDLE: &str = "GRDR-RUN-0008";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RunError {
    #[error("GRDR-RUN-0001: invalid launch or containment plan: {0}")]
    InvalidPlan(String),
    #[error("GRDR-RUN-0002: launch blocked by policy: {0}")]
    PolicyDenied(String),
    #[error("GRDR-RUN-0003: daemon unavailable and no verified compiled floor available: {0}")]
    GateUnavailable(String),
    #[error("GRDR-RUN-0004: compiled floor signature check failed")]
    FloorUntrusted,
    #[error("GRDR-RUN-0005: failed to prepare or spawn contained process: {0}")]
    SpawnFailed(String),
    #[error(
        "GRDR-RUN-0006: this host cannot run the connect supervisor a Protected launch needs: {0}"
    )]
    SupervisorUnavailable(String),
    #[error(
        "GRDR-RUN-0007: the launch's decision request is {len} bytes, over the {max} byte limit policy can evaluate (endpoint.ipc.max_frame_bytes)"
    )]
    InputTooLarge { len: usize, max: usize },
    #[error(
        "GRDR-RUN-0008: the session cannot be handed the inspection certificate, so it does not start: {0}"
    )]
    TrustBundle(String),
}

impl From<RunError> for CodedError {
    fn from(err: RunError) -> Self {
        let code = match &err {
            RunError::InvalidPlan(_) => CODE_RUN_INVALID_PLAN,
            RunError::PolicyDenied(_) => CODE_RUN_POLICY_DENIED,
            RunError::GateUnavailable(_) => CODE_RUN_GATE_UNAVAILABLE,
            RunError::FloorUntrusted => CODE_RUN_FLOOR_UNTRUSTED,
            RunError::SpawnFailed(_) => CODE_RUN_SPAWN_FAILED,
            RunError::SupervisorUnavailable(_) => CODE_RUN_SUPERVISOR_UNAVAILABLE,
            RunError::InputTooLarge { .. } => CODE_RUN_INPUT_TOO_LARGE,
            RunError::TrustBundle(_) => CODE_RUN_TRUST_BUNDLE,
        };
        CodedError::new(
            code,
            err.to_string(),
            "Verify workspace containment paths, daemon availability, and signed floor keys.",
        )
    }
}
