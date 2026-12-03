// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

/// Failure of an outgoing delivery. Only `Transient` is worth retrying.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EgressError {
    #[error("GRDR-EGRESS-0001: outbound destination refused: {0}")]
    Denied(String),
    #[error("GRDR-EGRESS-0002: transient outbound failure: {0}")]
    Transient(String),
    #[error("GRDR-EGRESS-0003: invalid outbound request: {0}")]
    InvalidRequest(String),
    #[error("GRDR-EGRESS-0004: destination response rejected: {0}")]
    ResponseRejected(String),
    #[error("GRDR-EGRESS-0005: invalid outbound delivery settings: {0}")]
    Settings(String),
}
