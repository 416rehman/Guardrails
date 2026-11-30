// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ApproveError {
    #[error("GRDR-APRV-0001: approval input invalid or denied: {0}")]
    DeniedOrInvalid(String),
    #[error("GRDR-APRV-0002: OS presence or biometric step-up failed: {0}")]
    StepUpFailed(String),
    #[error("GRDR-APRV-0003: daemon IPC or grant issuance failed: {0}")]
    DaemonIpc(String),
    #[error("GRDR-APRV-0004: not available on this device: {0}")]
    Unavailable(String),
}
