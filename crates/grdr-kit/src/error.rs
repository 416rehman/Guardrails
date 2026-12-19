// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Error types and registered `GRDR-KIT-<NNNN>` diagnostic codes for `grdr-kit`.

/// Invalid argument supplied to a kit API call.
pub const CODE_INVALID_ARGUMENT: &str = "GRDR-KIT-0001";
/// Caller ABI version does not match the loaded telemetry kit runtime.
pub const CODE_ABI_MISMATCH: &str = "GRDR-KIT-0002";
/// Configuration rejected (missing/short privacy keys, invalid capture level, or bad bounds).
pub const CODE_CONFIG_REJECTED: &str = "GRDR-KIT-0003";
/// Operation attempted in an incompatible lifecycle state (`Stopped`, `Running`, `Stopping`).
pub const CODE_INVALID_STATE: &str = "GRDR-KIT-0004";
/// Configured resource limit reached (`max_subscribers`, `max_sources`, or channel limit).
pub const CODE_RESOURCE_EXCEEDED: &str = "GRDR-KIT-0005";
/// Signed vendor host agent declaration failed validation or Ed25519 signature verification.
pub const CODE_DECLARATION_INVALID: &str = "GRDR-KIT-0006";
/// Capture filter failed while redacting or pseudonymising an outbound kit event.
pub const CODE_CAPTURE_FILTER: &str = "GRDR-KIT-0007";
/// Read-only catalogue loading or discovery pass failed.
pub const CODE_DISCOVERY: &str = "GRDR-KIT-0008";
/// Embedded operational limits contract failed to parse or validate.
pub const CODE_LIMITS: &str = "GRDR-KIT-0009";
/// Internal synchronization or delivery-thread failure caught cleanly without panicking.
pub const CODE_INTERNAL: &str = "GRDR-KIT-0010";

/// Structured, LogSafe error returned by [`crate::Kit`] lifecycle, configuration, and delivery calls.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KitError {
    /// Invalid argument (`GRDR-KIT-0001`).
    #[error("GRDR-KIT-0001: invalid kit argument: {detail}")]
    InvalidArgument { detail: String },
    /// ABI version mismatch (`GRDR-KIT-0002`).
    #[error("GRDR-KIT-0002: kit ABI mismatch: {detail}")]
    AbiMismatch { detail: String },
    /// Configuration validation failure (`GRDR-KIT-0003`).
    #[error("GRDR-KIT-0003: invalid kit configuration: {detail}")]
    ConfigRejected { detail: String },
    /// Invalid lifecycle transition or call for current state (`GRDR-KIT-0004`).
    #[error("GRDR-KIT-0004: invalid kit lifecycle state: {detail}")]
    InvalidState { detail: String },
    /// Resource capacity limit exceeded (`GRDR-KIT-0005`).
    #[error("GRDR-KIT-0005: kit resource limit reached: {detail}")]
    ResourceExceeded { detail: String },
    /// Vendor declaration signature or schema rejection (`GRDR-KIT-0006`).
    #[error("GRDR-KIT-0006: invalid signed vendor agent declaration: {detail}")]
    DeclarationInvalid { detail: String },
    /// P8 capture filter error (`GRDR-KIT-0007`).
    #[error("GRDR-KIT-0007: capture filter rejected event: {detail}")]
    CaptureFilter { detail: String },
    /// Read-only discovery or catalogue failure (`GRDR-KIT-0008`).
    #[error("GRDR-KIT-0008: kit discovery failed: {detail}")]
    Discovery { detail: String },
    /// Limits contract failure (`GRDR-KIT-0009`).
    #[error("GRDR-KIT-0009: kit limits unavailable: {detail}")]
    Limits { detail: String },
    /// Internal runtime synchronization failure (`GRDR-KIT-0010`).
    #[error("GRDR-KIT-0010: internal kit runtime failure: {detail}")]
    Internal { detail: String },
}

impl KitError {
    /// Returns the registered `GRDR-KIT-<NNNN>` code corresponding to this error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument { .. } => CODE_INVALID_ARGUMENT,
            Self::AbiMismatch { .. } => CODE_ABI_MISMATCH,
            Self::ConfigRejected { .. } => CODE_CONFIG_REJECTED,
            Self::InvalidState { .. } => CODE_INVALID_STATE,
            Self::ResourceExceeded { .. } => CODE_RESOURCE_EXCEEDED,
            Self::DeclarationInvalid { .. } => CODE_DECLARATION_INVALID,
            Self::CaptureFilter { .. } => CODE_CAPTURE_FILTER,
            Self::Discovery { .. } => CODE_DISCOVERY,
            Self::Limits { .. } => CODE_LIMITS,
            Self::Internal { .. } => CODE_INTERNAL,
        }
    }
}
