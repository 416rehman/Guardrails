// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `IntegrationAdapter` implementation for WebAssembly integration components.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use grdr_egress::{EgressPolicy, HttpRequest};
use jiff::Timestamp;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::IntegrationError;
use crate::adapter::{
    AdapterActRequest, AdapterActResponse, AdapterDeliverRequest, AdapterDeliverResponse,
    AdapterFuture, AdapterHealthStatus, AdapterKind, AdapterPollRequest, AdapterPollResponse,
    IntegrationAdapter,
};
use crate::manifest::ConnectorHealth;
use crate::wasm_runtime::{ComponentLifecycle, WasmComponentRuntime, WasmExportKind};

pub struct WasmComponentAdapter {
    instance_id: String,
    endpoint_url: String,
    runtime: Arc<Mutex<WasmComponentRuntime>>,
    egress: EgressPolicy,
    delivered_total: AtomicU64,
    error_total: AtomicU64,
}

impl WasmComponentAdapter {
    #[must_use]
    pub fn new(
        instance_id: String,
        endpoint_url: String,
        runtime: Arc<Mutex<WasmComponentRuntime>>,
        egress: EgressPolicy,
    ) -> Self {
        Self {
            instance_id,
            endpoint_url,
            runtime,
            egress,
            delivered_total: AtomicU64::new(0),
            error_total: AtomicU64::new(0),
        }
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
            let mut rt = self.runtime.lock().await;
            if rt.manifest.exported_entry != WasmExportKind::Deliver {
                return Err(IntegrationError::ForbiddenScope(
                    "Wasm component does not export deliver entrypoint".into(),
                ));
            }
            rt.start_invocation(Timestamp::now());
            let payload = serde_json::to_vec(req)
                .map_err(|e| IntegrationError::MalformedPayload(e.to_string()))?;
            let secret_name = rt.manifest.allowed_secret_refs.iter().next().cloned();
            let secret_ref = secret_name.map(|key| crate::manifest::SecretRef {
                key,
                store: "keystore".to_owned(),
            });
            let http_req = HttpRequest {
                method: "POST".to_owned(),
                url: self.endpoint_url.clone(),
                content_type: "application/json".to_owned(),
                headers: BTreeMap::new(),
                body: payload,
            };
            match rt
                .host_send(&http_req, secret_ref.as_ref(), &self.egress)
                .await
            {
                Ok(report) => {
                    let status = report
                        .get("http_status")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    if (200..300).contains(&status) {
                        let count = u32::try_from(req.items.len()).unwrap_or(u32::MAX);
                        self.delivered_total
                            .fetch_add(u64::from(count), Ordering::Relaxed);
                        Ok(AdapterDeliverResponse {
                            accepted_count: count,
                            rejected_count: 0,
                            rejected_keys: Vec::new(),
                            retryable: false,
                            error_message: String::new(),
                        })
                    } else {
                        self.error_total.fetch_add(1, Ordering::Relaxed);
                        Ok(AdapterDeliverResponse {
                            accepted_count: 0,
                            rejected_count: u32::try_from(req.items.len()).unwrap_or(u32::MAX),
                            rejected_keys: req.items.iter().map(|i| i.dedup_key.clone()).collect(),
                            retryable: status == 429 || status >= 500,
                            error_message: format!("Wasm host_send HTTP {status}"),
                        })
                    }
                }
                Err(err) => {
                    self.error_total.fetch_add(1, Ordering::Relaxed);
                    Err(err)
                }
            }
        })
    }

    fn poll<'a>(&'a self, req: &'a AdapterPollRequest) -> AdapterFuture<'a, AdapterPollResponse> {
        Box::pin(async move {
            let mut rt = self.runtime.lock().await;
            if rt.manifest.exported_entry != WasmExportKind::Poll {
                return Err(IntegrationError::ForbiddenScope(
                    "Wasm component does not export poll entrypoint".into(),
                ));
            }
            rt.start_invocation(Timestamp::now());
            let secret_name = rt.manifest.allowed_secret_refs.iter().next().cloned();
            let secret_ref = secret_name.map(|key| crate::manifest::SecretRef {
                key,
                store: "keystore".to_owned(),
            });
            let url = if req.cursor.is_empty() {
                self.endpoint_url.clone()
            } else {
                format!("{}?cursor={}", self.endpoint_url, req.cursor)
            };
            let http_req = HttpRequest {
                method: "GET".to_owned(),
                url,
                content_type: String::new(),
                headers: BTreeMap::new(),
                body: Vec::new(),
            };
            let _ = rt
                .host_send(&http_req, secret_ref.as_ref(), &self.egress)
                .await?;
            Ok(AdapterPollResponse {
                events: Vec::new(),
                next_cursor: req.cursor.clone(),
                has_more: false,
            })
        })
    }

    fn act<'a>(&'a self, req: &'a AdapterActRequest) -> AdapterFuture<'a, AdapterActResponse> {
        Box::pin(async move {
            let mut rt = self.runtime.lock().await;
            if rt.manifest.exported_entry != WasmExportKind::Apply {
                return Err(IntegrationError::ForbiddenScope(
                    "Wasm component does not export apply entrypoint".into(),
                ));
            }
            rt.start_invocation(Timestamp::now());
            let payload = serde_json::to_vec(req)
                .map_err(|e| IntegrationError::MalformedPayload(e.to_string()))?;
            let http_req = HttpRequest {
                method: "POST".to_owned(),
                url: self.endpoint_url.clone(),
                content_type: "application/json".to_owned(),
                headers: BTreeMap::new(),
                body: payload,
            };
            let out = rt.host_send(&http_req, None, &self.egress).await?;
            let status = out.get("http_status").and_then(Value::as_u64).unwrap_or(0);
            Ok(AdapterActResponse {
                succeeded: (200..300).contains(&status),
                external_action_id: req.idempotency_key.clone(),
                summary: format!("Wasm apply HTTP {status}"),
                retryable: status >= 500,
            })
        })
    }

    fn health<'a>(&'a self) -> AdapterFuture<'a, AdapterHealthStatus> {
        Box::pin(async move {
            let rt = self.runtime.lock().await;
            let (state, detail) = match rt.lifecycle {
                ComponentLifecycle::Active => {
                    (ConnectorHealth::Healthy, "Wasm component active".to_owned())
                }
                ComponentLifecycle::PausedWideningGrant => (
                    ConnectorHealth::Paused,
                    "Wasm component paused pending grant widening approval".to_owned(),
                ),
                ComponentLifecycle::FailingThreeAborts => (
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
