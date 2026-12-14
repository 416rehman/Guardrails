// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `IntegrationAdapter` implementation for WebAssembly integration components.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::Mutex;

use crate::IntegrationError;
use crate::adapter::{
    AdapterActRequest, AdapterActResponse, AdapterDeliverRequest, AdapterDeliverResponse,
    AdapterFuture, AdapterHealthStatus, AdapterKind, AdapterPollRequest, AdapterPollResponse,
    IntegrationAdapter,
};
use crate::manifest::ConnectorHealth;
use crate::wasm_runtime::{
    ComponentLifecycle, WasmComponentRuntime, WasmExportKind, WasmInvocationReport,
};

pub struct WasmComponentAdapter {
    instance_id: String,
    runtime: Arc<Mutex<WasmComponentRuntime>>,
    delivered_total: AtomicU64,
    error_total: AtomicU64,
}

impl WasmComponentAdapter {
    #[must_use]
    pub fn new(instance_id: String, runtime: Arc<Mutex<WasmComponentRuntime>>) -> Self {
        Self {
            instance_id,
            runtime,
            delivered_total: AtomicU64::new(0),
            error_total: AtomicU64::new(0),
        }
    }
}

fn encode_request<T: Serialize>(req: &T) -> Result<Vec<u8>, IntegrationError> {
    serde_json::to_vec(req).map_err(|e| IntegrationError::MalformedPayload(e.to_string()))
}

fn decode_response<T: DeserializeOwned>(
    bytes: &[u8],
    error_total: &AtomicU64,
) -> Result<T, IntegrationError> {
    serde_json::from_slice(bytes).map_err(|e| {
        error_total.fetch_add(1, Ordering::Relaxed);
        IntegrationError::MalformedPayload(e.to_string())
    })
}

async fn run_component(
    runtime: &Mutex<WasmComponentRuntime>,
    expected: WasmExportKind,
    label: &str,
    input: Vec<u8>,
    error_total: &AtomicU64,
) -> Result<WasmInvocationReport, IntegrationError> {
    let mut rt = runtime.lock().await;
    if rt.manifest().exported_entry != expected {
        return Err(IntegrationError::ForbiddenScope(format!(
            "Wasm component does not export {label} entrypoint"
        )));
    }
    rt.invoke(&input).await.map_err(|failure| {
        error_total.fetch_add(1, Ordering::Relaxed);
        failure.cause
    })
}

impl IntegrationAdapter for WasmComponentAdapter {
    fn adapter_kind(&self) -> AdapterKind {
        AdapterKind::WasmComponent
    }

    fn instance_id(&self) -> &str {
        &self.instance_id
    }

    fn deliver<'a>(
        &'a self,
        req: &'a AdapterDeliverRequest,
    ) -> AdapterFuture<'a, AdapterDeliverResponse> {
        Box::pin(async move {
            let payload = encode_request(req)?;
            let report = run_component(
                &self.runtime,
                WasmExportKind::Deliver,
                "deliver",
                payload,
                &self.error_total,
            )
            .await?;
            let resp: AdapterDeliverResponse = decode_response(&report.output, &self.error_total)?;
            self.delivered_total
                .fetch_add(u64::from(resp.accepted_count), Ordering::Relaxed);
            if resp.rejected_count > 0 {
                self.error_total.fetch_add(1, Ordering::Relaxed);
            }
            Ok(resp)
        })
    }

    fn poll<'a>(&'a self, req: &'a AdapterPollRequest) -> AdapterFuture<'a, AdapterPollResponse> {
        Box::pin(async move {
            let payload = encode_request(req)?;
            let report = run_component(
                &self.runtime,
                WasmExportKind::Poll,
                "poll",
                payload,
                &self.error_total,
            )
            .await?;
            decode_response(&report.output, &self.error_total)
        })
    }

    fn act<'a>(&'a self, req: &'a AdapterActRequest) -> AdapterFuture<'a, AdapterActResponse> {
        Box::pin(async move {
            let payload = encode_request(req)?;
            let report = run_component(
                &self.runtime,
                WasmExportKind::Apply,
                "apply",
                payload,
                &self.error_total,
            )
            .await?;
            decode_response(&report.output, &self.error_total)
        })
    }

    fn health<'a>(&'a self) -> AdapterFuture<'a, AdapterHealthStatus> {
        Box::pin(async move {
            let rt = self.runtime.lock().await;
            let (state, detail) = match rt.lifecycle() {
                ComponentLifecycle::Active => {
                    (ConnectorHealth::Healthy, "Wasm component active".to_owned())
                }
                ComponentLifecycle::PausedWideningGrant => (
                    ConnectorHealth::Paused,
                    "Wasm component paused pending grant widening approval".to_owned(),
                ),
                ComponentLifecycle::Failing => (
                    ConnectorHealth::Failing,
                    "Wasm component failing after repeated aborts".to_owned(),
                ),
            };
            Ok(AdapterHealthStatus {
                state,
                detail,
                uptime_secs: 0,
                delivered_total: self.delivered_total.load(Ordering::Relaxed),
                error_total: self.error_total.load(Ordering::Relaxed),
            })
        })
    }
}
