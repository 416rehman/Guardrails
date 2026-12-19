// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![forbid(unsafe_code)]
#![deny(clippy::arithmetic_side_effects)]

//! Declarative AI gateway adapters: the manifest of adapters Guardrails answers for (LiteLLM,
//! agentgateway, Agent Router, Kong, AuthZEN), the strict payload normalisers that turn each
//! vendor's request into one [`NormalizedGatewayRequest`], and the replies each vendor expects.
//!
//! The crate holds no policy and opens no socket. A host (the endpoint proxy or the server) proves
//! who is calling, normalises the payload, asks its own decision engine and answers with
//! [`adapter_reply`].

mod error;
mod manifest;
mod normalize;
mod reply;

pub use error::{
    CODE_GATEWAY_MANIFEST, CODE_GATEWAY_POLICY_DENIED, CODE_GATEWAY_REJECTED, GatewayError,
};
pub use manifest::{
    GatewayAdapterManifest, GatewayAdapterSpec, GatewayOnFailure, SensitiveSinkSpec,
    check_forbidden_host_headers, embedded_gateway_manifest,
};
pub use normalize::{
    GatewayBounds, GatewayCaller, NormalizedGatewayRequest, normalize_gateway_payload,
};
pub use reply::{GatewayReply, adapter_reply};

#[cfg(test)]
mod tests;
