// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `IntegrationAdapter` implementation for WebAssembly integration components.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use grdr_schema::limits::load_embedded_limits;
use jiff::Timestamp;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::Mutex;

use crate::IntegrationError;
use crate::adapter::{
    AdapterActRequest, AdapterActResponse, AdapterDeliverRequest, AdapterDeliverResponse,
    AdapterFuture, AdapterHealthStatus, AdapterKind, AdapterPollRequest, AdapterPollResponse,
    AdapterPolledEvent, IntegrationAdapter, validate_adapter_scope,
};
use crate::manifest::ConnectorHealth;
use crate::portability::ReconcilePlan;
use crate::wasm_runtime::{
    ComponentLifecycle, EmittedConnectorRecord, WasmComponentRuntime, WasmExportKind,
    WasmInvocationReport,
};

pub struct WasmComponentAdapter {
    instance_id: String,
    organisation_id: String,
    runtime: Arc<Mutex<WasmComponentRuntime>>,
    max_emitted_records: usize,
    emitted_buffer: Mutex<Vec<EmittedConnectorRecord>>,
    delivered_total: AtomicU64,
    error_total: AtomicU64,
}

impl WasmComponentAdapter {
    #[must_use]
    pub fn new(
        instance_id: String,
        organisation_id: String,
        runtime: Arc<Mutex<WasmComponentRuntime>>,
    ) -> Self {
        let max_emitted_records = load_embedded_limits()
            .map(|l| l.server.connector_wasm.max_emitted_records)
            .unwrap_or(10_000);
        Self {
            instance_id,
            organisation_id,
            runtime,
            max_emitted_records,
            emitted_buffer: Mutex::new(Vec::new()),
            delivered_total: AtomicU64::new(0),
            error_total: AtomicU64::new(0),
        }
    }

    pub async fn drain_emitted_records(&self) -> Vec<EmittedConnectorRecord> {
        let mut buf = self.emitted_buffer.lock().await;
        std::mem::take(&mut *buf)
    }

    async fn retain_emitted_records(&self, records: Vec<EmittedConnectorRecord>) {
        if records.is_empty() {
            return;
        }
        let mut buf = self.emitted_buffer.lock().await;
        let remaining = self.max_emitted_records.saturating_sub(buf.len());
        buf.extend(records.into_iter().take(remaining));
    }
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
            validate_adapter_scope(
                &self.organisation_id,
                &self.instance_id,
                &req.organisation_id,
                &req.instance_id,
                "wasm adapter deliver",
            )?;
            let payload = encode_request(req)?;
            let report = run_component(
                &self.runtime,
                WasmExportKind::Deliver,
                "deliver",
                payload,
                &self.error_total,
            )
            .await?;
            self.retain_emitted_records(report.emitted_records).await;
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
            validate_adapter_scope(
                &self.organisation_id,
                &self.instance_id,
                &req.organisation_id,
                &req.instance_id,
                "wasm adapter poll",
            )?;
            let payload = encode_request(req)?;
            let report = run_component(
                &self.runtime,
                WasmExportKind::Poll,
                "poll",
                payload,
                &self.error_total,
            )
            .await?;
            let emitted_events: Vec<AdapterPolledEvent> = report
                .emitted_records
                .iter()
                .enumerate()
                .map(|(idx, rec)| emitted_record_to_polled_event(idx, rec))
                .collect::<Result<Vec<_>, IntegrationError>>()?;
            self.retain_emitted_records(report.emitted_records).await;
            let mut resp = if report.output.is_empty() {
                AdapterPollResponse {
                    events: Vec::new(),
                    next_cursor: req.cursor.clone(),
                    has_more: false,
                }
            } else {
                decode_response(&report.output, &self.error_total)?
            };
            resp.events.extend(emitted_events);
            Ok(resp)
        })
    }

    fn act<'a>(&'a self, req: &'a AdapterActRequest) -> AdapterFuture<'a, AdapterActResponse> {
        Box::pin(async move {
            validate_adapter_scope(
                &self.organisation_id,
                &self.instance_id,
                &req.organisation_id,
                &req.instance_id,
                "wasm adapter act",
            )?;
            if req.action_kind != "apply_plan" {
                return Err(IntegrationError::ForbiddenScope(
                    "WebAssembly connector does not support imperative actions; use apply_plan"
                        .into(),
                ));
            }
            let plan_raw = req.parameters.get("plan_json").ok_or_else(|| {
                IntegrationError::MalformedPayload(
                    "apply_plan action requires parameters.plan_json".into(),
                )
            })?;
            let plan: ReconcilePlan = serde_json::from_str(plan_raw).map_err(|e| {
                IntegrationError::MalformedPayload(format!("invalid plan_json: {e}"))
            })?;
            let payload = encode_request(&plan)?;
            let report = run_component(
                &self.runtime,
                WasmExportKind::Apply,
                "apply",
                payload,
                &self.error_total,
            )
            .await?;
            self.retain_emitted_records(report.emitted_records).await;
            decode_response(&report.output, &self.error_total)
        })
    }

    fn health<'a>(&'a self) -> AdapterFuture<'a, AdapterHealthStatus> {
        Box::pin(async move {
            let rt = self.runtime.lock().await;
            let errors = self.error_total.load(Ordering::Relaxed);
            let (state, detail) = match rt.lifecycle() {
                ComponentLifecycle::Active if errors > 0 => (
                    ConnectorHealth::Degraded,
                    format!("Wasm component degraded after {errors} delivery or decode error(s)"),
                ),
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
                error_total: errors,
            })
        })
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
        error_total.fetch_add(1, Ordering::Relaxed);
        return Err(IntegrationError::ForbiddenScope(format!(
            "Wasm component does not export {label} entrypoint"
        )));
    }
    rt.invoke(&input).await.map_err(|failure| {
        error_total.fetch_add(1, Ordering::Relaxed);
        failure.cause
    })
}

fn emitted_record_to_polled_event(
    idx: usize,
    rec: &EmittedConnectorRecord,
) -> Result<AdapterPolledEvent, IntegrationError> {
    let event_id = rec
        .record
        .get("event_id")
        .or_else(|| rec.record.get("id"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("wasm-emitted-{idx}"));
    let source_kind = rec
        .record
        .get("source_kind")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            serde_json::to_value(rec.control_point)
                .ok()
                .and_then(|v| v.as_str().map(ToOwned::to_owned))
                .unwrap_or_else(|| "connector".to_owned())
        });
    let observed_raw = rec
        .record
        .get("observed_at")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            IntegrationError::MalformedPayload(format!(
                "wasm emitted record `{event_id}` missing observed_at"
            ))
        })?;
    let observed_at = observed_raw.parse::<Timestamp>().map_err(|_| {
        IntegrationError::MalformedPayload(format!(
            "wasm emitted record `{event_id}` has invalid observed_at"
        ))
    })?;
    let payload_json = serde_json::to_vec(&rec.record)
        .map_err(|e| IntegrationError::MalformedPayload(e.to_string()))?;
    Ok(AdapterPolledEvent {
        event_id,
        source_kind,
        observed_at,
        payload_json,
    })
}
