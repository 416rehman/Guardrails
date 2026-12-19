// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use thiserror::Error;

pub const CODE_GATEWAY_REJECTED: &str = "GRDR-GATEWAY-0001";
pub const CODE_GATEWAY_POLICY_DENIED: &str = "GRDR-GATEWAY-0002";
pub const CODE_GATEWAY_MANIFEST: &str = "GRDR-GATEWAY-0003";

/// Why a gateway call was refused before any decision was asked for.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GatewayError {
    /// The payload or its headers are malformed or over a bound.
    #[error("GRDR-GATEWAY-0001: gateway request rejected: {0}")]
    Rejected(String),
    /// The payload tried something the gateway never allows a caller to ask for.
    #[error("GRDR-GATEWAY-0002: gateway request denied: {0}")]
    PolicyDenied(String),
    /// The adapter manifest compiled into the binary does not parse.
    #[error("GRDR-GATEWAY-0003: embedded gateway adapter manifest invalid: {0}")]
    Manifest(String),
}
