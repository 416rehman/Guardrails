// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Error types and health conditions for `grdr-uplink`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Offline diagnosis reason surfaced through endpoint health status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfflineReason {
    DnsFailure,
    TlsHandshakeFailed,
    ProxyAuthRequired,
    ProxyAuthUserOnly,
    EgressUnlisted,
    Revoked,
    ClockSkew,
    RateLimited,
}

/// Non-fatal or degraded uplink condition surfaced to `grdr-daemon`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UplinkHealthCondition {
    Healthy,
    AckUnverified,
    UplinkDowngraded,
    UplinkOffline(OfflineReason),
    ScheduleClamped,
    ClockSkew,
    EvidenceBudgetExhausted,
    SpoolWatermarkExceeded,
}

/// Coded errors produced by `grdr-uplink`.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum UplinkError {
    #[error("[GRDR-CFG-0020] isolated mode refused unlisted egress to {host}: {reason}")]
    EgressUnlisted { host: String, reason: String },

    #[error("[GRDR-UPLINK-0001] invalid endpoint target: {detail}")]
    InvalidEndpoint { detail: String },

    #[error("[GRDR-UPLINK-0002] schedule validation failed: {detail}")]
    ScheduleRejected { detail: String },

    #[error("[GRDR-UPLINK-0003] retry budget exhausted for origin {origin}")]
    RetryBudgetExhausted { origin: String },

    #[error("[GRDR-UPLINK-0004] circuit breaker open for origin {origin} until {retry_at_ms}ms")]
    CircuitOpen { origin: String, retry_at_ms: u64 },

    #[error("[GRDR-UPLINK-0005] failed to create request signature: {detail}")]
    SignatureCreationFailed { detail: String },

    #[error("[GRDR-UPLINK-0006] server ack failed cryptographic verification: {reason}")]
    AckUnverified { reason: String },

    #[error("[GRDR-UPLINK-0007] transport or response key certificate invalid: {reason}")]
    CertificateInvalid { reason: String },

    #[error("[GRDR-UPLINK-0008] clock reading failed: {detail}")]
    ClockFailed { detail: String },

    #[error("[GRDR-UPLINK-0009] lane batch overflow on {lane} ({size} > {max})")]
    BatchOverflow {
        lane: String,
        size: usize,
        max: usize,
    },

    #[error("[GRDR-UPLINK-0010] opaque artifact staging rejected: {detail}")]
    StagingError { detail: String },

    #[error("[GRDR-UPLINK-0011] proxy requires interactive user credentials: {detail}")]
    ProxyAuthUserOnly { detail: String },

    #[error("[GRDR-UPLINK-0012] local I/O failure: {detail}")]
    Io { detail: String },

    #[error("[GRDR-UPLINK-0013] transport execution failed: {detail}")]
    Transport { detail: String },

    #[error("[GRDR-UPLINK-0014] herd simulator invariant failed: {detail}")]
    HerdSimAssertion { detail: String },

    #[error("[GRDR-UPLINK-0015] --pinned-key refused: {detail}")]
    PinnedKeyRefused { detail: String },

    /// The organisation refused this device (HTTP 403 or 410): the key or device is revoked,
    /// exhausted or not allowed. Retrying the same request will not help.
    #[error("[GRDR-UPLINK-0016] fleet endpoint refused the request with HTTP {status}")]
    Refused { status: u16 },

    /// The server could not authenticate the request (HTTP 401). A fresh signature usually
    /// passes; a device clock far from the server's does not.
    #[error(
        "[GRDR-UPLINK-0017] fleet endpoint could not authenticate the request (HTTP 401); check the device clock if this repeats"
    )]
    Unauthenticated,

    /// The pinned fleet key could not be verified against the pinned deployment root.
    #[error("[GRDR-UPLINK-0018] pinned fleet key failed deployment root verification: {reason}")]
    DeploymentRootUnverified { reason: String },

    /// A spooled record could not be filtered to the organisation's capture level, so nothing
    /// from its batch leaves the machine.
    #[error("[GRDR-UPLINK-0019] spooled record refused by the capture filter: {detail}")]
    CaptureRefused { detail: String },
}

impl UplinkError {
    /// The error for a fleet reply with a non-success `status`. Only a policy refusal (403, 410)
    /// is final; an authentication failure (401) may pass with a fresh proof, and every other
    /// status, including a 404 for a device the server does not know yet, may pass on retry.
    #[must_use]
    pub fn from_status(status: reqwest::StatusCode) -> Self {
        match status {
            reqwest::StatusCode::FORBIDDEN | reqwest::StatusCode::GONE => Self::Refused {
                status: status.as_u16(),
            },
            reqwest::StatusCode::UNAUTHORIZED => Self::Unauthenticated,
            _ => Self::Transport {
                detail: format!("fleet endpoint returned HTTP {}", status.as_u16()),
            },
        }
    }

    /// Whether retrying the same request cannot succeed: the organisation refused it, or the
    /// reply failed the pinned fleet trust.
    #[must_use]
    pub const fn is_final(&self) -> bool {
        matches!(
            self,
            Self::Refused { .. }
                | Self::AckUnverified { .. }
                | Self::CertificateInvalid { .. }
                | Self::PinnedKeyRefused { .. }
                | Self::DeploymentRootUnverified { .. }
        )
    }

    /// Return the stable `GRDR-<AREA>-<NNNN>` error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::EgressUnlisted { .. } => "GRDR-CFG-0020",
            Self::InvalidEndpoint { .. } => "GRDR-UPLINK-0001",
            Self::ScheduleRejected { .. } => "GRDR-UPLINK-0002",
            Self::RetryBudgetExhausted { .. } => "GRDR-UPLINK-0003",
            Self::CircuitOpen { .. } => "GRDR-UPLINK-0004",
            Self::SignatureCreationFailed { .. } => "GRDR-UPLINK-0005",
            Self::AckUnverified { .. } => "GRDR-UPLINK-0006",
            Self::CertificateInvalid { .. } => "GRDR-UPLINK-0007",
            Self::ClockFailed { .. } => "GRDR-UPLINK-0008",
            Self::BatchOverflow { .. } => "GRDR-UPLINK-0009",
            Self::StagingError { .. } => "GRDR-UPLINK-0010",
            Self::ProxyAuthUserOnly { .. } => "GRDR-UPLINK-0011",
            Self::Io { .. } => "GRDR-UPLINK-0012",
            Self::Transport { .. } => "GRDR-UPLINK-0013",
            Self::HerdSimAssertion { .. } => "GRDR-UPLINK-0014",
            Self::PinnedKeyRefused { .. } => "GRDR-UPLINK-0015",
            Self::Refused { .. } => "GRDR-UPLINK-0016",
            Self::Unauthenticated => "GRDR-UPLINK-0017",
            Self::DeploymentRootUnverified { .. } => "GRDR-UPLINK-0018",
            Self::CaptureRefused { .. } => "GRDR-UPLINK-0019",
        }
    }

    /// Map an uplink failure into an endpoint health condition when applicable.
    #[must_use]
    pub const fn health_condition(&self) -> Option<UplinkHealthCondition> {
        match self {
            Self::EgressUnlisted { .. } => Some(UplinkHealthCondition::UplinkOffline(
                OfflineReason::EgressUnlisted,
            )),
            Self::AckUnverified { .. } | Self::DeploymentRootUnverified { .. } => {
                Some(UplinkHealthCondition::AckUnverified)
            }
            Self::ProxyAuthUserOnly { .. } => Some(UplinkHealthCondition::UplinkOffline(
                OfflineReason::ProxyAuthUserOnly,
            )),
            Self::RetryBudgetExhausted { .. } | Self::CircuitOpen { .. } => Some(
                UplinkHealthCondition::UplinkOffline(OfflineReason::RateLimited),
            ),
            Self::InvalidEndpoint { .. }
            | Self::ScheduleRejected { .. }
            | Self::SignatureCreationFailed { .. }
            | Self::CertificateInvalid { .. }
            | Self::ClockFailed { .. }
            | Self::BatchOverflow { .. }
            | Self::StagingError { .. }
            | Self::Io { .. }
            | Self::Transport { .. }
            | Self::HerdSimAssertion { .. }
            | Self::PinnedKeyRefused { .. }
            | Self::Refused { .. }
            | Self::CaptureRefused { .. }
            | Self::Unauthenticated => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::UplinkError;
    use reqwest::StatusCode;

    #[test]
    fn only_policy_refusals_are_final() {
        for status in [StatusCode::FORBIDDEN, StatusCode::GONE] {
            let err = UplinkError::from_status(status);
            assert_eq!(err.code(), "GRDR-UPLINK-0016");
            assert!(err.is_final());
        }
        let unauthenticated = UplinkError::from_status(StatusCode::UNAUTHORIZED);
        assert_eq!(unauthenticated.code(), "GRDR-UPLINK-0017");
        assert!(!unauthenticated.is_final());
        assert!(unauthenticated.to_string().contains("clock"));
        for status in [
            StatusCode::NOT_FOUND,
            StatusCode::BAD_REQUEST,
            StatusCode::REQUEST_TIMEOUT,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_GATEWAY,
        ] {
            let err = UplinkError::from_status(status);
            assert_eq!(err.code(), "GRDR-UPLINK-0013", "{status}");
            assert!(!err.is_final(), "{status}");
        }
    }
}
