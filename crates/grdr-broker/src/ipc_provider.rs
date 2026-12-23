// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
#![deny(clippy::arithmetic_side_effects)]

//! Peer-authenticated IPC `VerdictProvider` client framing (`docs/design/07`, `docs/design/26`).

use std::time::Duration;

use grdr_model::CodedError;

use crate::fanout::{
    ProviderEvalError, ProviderEvalRequest, ProviderVerdictResponse, VerdictProvider,
};
use crate::providers::{
    MAX_PROVIDER_DEADLINE_MS, ProviderCapabilities, ProviderKind, ProviderManifest,
};
use crate::providers_parse::{brk_manifest_err, validate_ipc_endpoint};

pub const MAX_IPC_PROVIDER_RESPONSE_BYTES: usize = 65_536;

/// Platform transport that connects strictly over peer-authenticated local IPC or mTLS,
/// sends a serialized `ProviderEvalRequest`, and returns the bounded serialized response.
pub trait PeerAuthenticatedTransport: Send + Sync + 'static {
    fn call(
        &self,
        endpoint: &str,
        request_bytes: &[u8],
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Vec<u8>, ProviderEvalError>;
}

/// Production `VerdictProvider` backed by a peer-authenticated local IPC or mTLS transport.
pub struct IpcVerdictProvider<T: PeerAuthenticatedTransport> {
    capabilities: ProviderCapabilities,
    endpoint: String,
    transport: T,
    max_response_bytes: usize,
}

impl<T: PeerAuthenticatedTransport> IpcVerdictProvider<T> {
    pub fn new(manifest: &ProviderManifest, transport: T) -> Result<Self, CodedError> {
        Self::with_max_response_bytes(manifest, transport, MAX_IPC_PROVIDER_RESPONSE_BYTES)
    }

    pub fn with_max_response_bytes(
        manifest: &ProviderManifest,
        transport: T,
        max_response_bytes: usize,
    ) -> Result<Self, CodedError> {
        if !matches!(manifest.kind, ProviderKind::Native | ProviderKind::Acs) {
            return Err(brk_manifest_err(format!(
                "provider `{}` kind `{:?}` does not use an IPC VerdictProvider transport",
                manifest.id, manifest.kind
            )));
        }
        validate_ipc_endpoint(&manifest.endpoint)?;
        if manifest.capabilities.timeout_ms == 0
            || manifest.capabilities.timeout_ms > MAX_PROVIDER_DEADLINE_MS
        {
            return Err(brk_manifest_err(format!(
                "provider `{}` timeout_ms={} outside allowed 1..={MAX_PROVIDER_DEADLINE_MS}",
                manifest.id, manifest.capabilities.timeout_ms
            )));
        }
        if max_response_bytes == 0 || max_response_bytes > MAX_IPC_PROVIDER_RESPONSE_BYTES {
            return Err(brk_manifest_err(format!(
                "max_response_bytes={max_response_bytes} outside allowed 1..={MAX_IPC_PROVIDER_RESPONSE_BYTES}"
            )));
        }
        Ok(Self {
            capabilities: manifest.capabilities.clone(),
            endpoint: manifest.endpoint.clone(),
            transport,
            max_response_bytes,
        })
    }

    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl<T: PeerAuthenticatedTransport> VerdictProvider for IpcVerdictProvider<T> {
    fn capabilities(&self) -> &ProviderCapabilities {
        &self.capabilities
    }

    fn evaluate(
        &self,
        request: &ProviderEvalRequest,
    ) -> Result<ProviderVerdictResponse, ProviderEvalError> {
        let budget_ms = request.deadline_ms.min(self.capabilities.timeout_ms);
        if budget_ms == 0 {
            return Err(ProviderEvalError::Timeout);
        }
        let request_bytes = serde_json::to_vec(request).map_err(|err| {
            ProviderEvalError::MalformedResponse(format!("serialize provider request: {err}"))
        })?;
        let raw_response = self.transport.call(
            &self.endpoint,
            &request_bytes,
            Duration::from_millis(budget_ms),
            self.max_response_bytes,
        )?;
        if raw_response.is_empty() || raw_response.len() > self.max_response_bytes {
            return Err(ProviderEvalError::MalformedResponse(
                "provider IPC response empty or exceeds bound".into(),
            ));
        }
        let response: ProviderVerdictResponse =
            serde_json::from_slice(&raw_response).map_err(|_| {
                ProviderEvalError::MalformedResponse("provider IPC response is invalid JSON".into())
            })?;
        if !response.provider_id.is_empty() && response.provider_id != self.capabilities.provider_id
        {
            return Err(ProviderEvalError::MalformedResponse(format!(
                "provider_id mismatch: expected `{}`",
                self.capabilities.provider_id
            )));
        }
        Ok(response)
    }
}
