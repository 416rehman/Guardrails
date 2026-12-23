// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Shared integration adapter interface across manifest sinks, Wasm components, and gRPC plugins.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_egress::{EgressPolicy, HttpRequest, send, validate_url};
use grdr_proto::canonical::telemetry::export::ExportRecord;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use url::Url;

use crate::IntegrationError;
pub use crate::adapter_wasm::WasmComponentAdapter;
use crate::manifest::{
    ConnectorDirection, ConnectorHealth, ConnectorManifest, IntegrationInstance,
};

pub type AdapterFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, IntegrationError>> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    ManifestSink,
    WasmComponent,
    GrpcPlugin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterDeliveryItem {
    pub dedup_key: String,
    pub stream: String,
    pub record_id: String,
    pub revision: u64,
    pub emitted_at: Timestamp,
    pub payload_json: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_record: Option<ExportRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterDeliverRequest {
    pub instance_id: String,
    pub organisation_id: String,
    pub items: Vec<AdapterDeliveryItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterDeliverResponse {
    pub accepted_count: u32,
    pub rejected_count: u32,
    pub rejected_keys: Vec<String>,
    pub retryable: bool,
    pub error_message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterPollRequest {
    pub instance_id: String,
    pub organisation_id: String,
    pub cursor: String,
    pub max_events: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterPolledEvent {
    pub event_id: String,
    pub source_kind: String,
    pub observed_at: Timestamp,
    pub payload_json: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterPollResponse {
    pub events: Vec<AdapterPolledEvent>,
    pub next_cursor: String,
    pub has_more: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterActRequest {
    pub instance_id: String,
    pub organisation_id: String,
    pub action_kind: String,
    pub target_ref: String,
    pub parameters: BTreeMap<String, String>,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterActResponse {
    pub succeeded: bool,
    pub external_action_id: String,
    pub summary: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterHealthStatus {
    pub state: ConnectorHealth,
    pub detail: String,
    pub uptime_secs: u64,
    pub delivered_total: u64,
    pub error_total: u64,
}

pub trait IntegrationAdapter: Send + Sync {
    fn adapter_kind(&self) -> AdapterKind;
    fn instance_id(&self) -> &str;
    fn deliver<'a>(
        &'a self,
        req: &'a AdapterDeliverRequest,
    ) -> AdapterFuture<'a, AdapterDeliverResponse>;
    fn poll<'a>(&'a self, req: &'a AdapterPollRequest) -> AdapterFuture<'a, AdapterPollResponse>;
    fn act<'a>(&'a self, req: &'a AdapterActRequest) -> AdapterFuture<'a, AdapterActResponse>;
    fn health<'a>(&'a self) -> AdapterFuture<'a, AdapterHealthStatus>;
}

pub struct ManifestSinkAdapter {
    manifest: ConnectorManifest,
    instance: IntegrationInstance,
    egress: EgressPolicy,
    health_state: Mutex<ConnectorHealth>,
    last_detail: Mutex<String>,
    delivered_total: AtomicU64,
    error_total: AtomicU64,
}

impl ManifestSinkAdapter {
    pub fn new(
        manifest: ConnectorManifest,
        instance: IntegrationInstance,
        egress: EgressPolicy,
    ) -> Result<Self, IntegrationError> {
        let host_constraints: Vec<String> = manifest
            .config
            .iter()
            .flat_map(|c| c.host_constraints.iter().cloned())
            .collect();
        let scoped = egress
            .try_narrow_host_constraints(&host_constraints)
            .map_err(|e| IntegrationError::EgressDenied(e.to_string()))?;
        let base = validate_url(&instance.base_url, &scoped)?;
        crate::manifest::validate_manifest_request_path(&base, &manifest.request_path)?;
        Ok(Self {
            manifest,
            instance,
            egress: scoped,
            health_state: Mutex::new(ConnectorHealth::Healthy),
            last_detail: Mutex::new("manifest sink initialized".to_owned()),
            delivered_total: AtomicU64::new(0),
            error_total: AtomicU64::new(0),
        })
    }

    fn target_url(&self) -> String {
        format!(
            "{}{}",
            self.instance.base_url.trim_end_matches('/'),
            self.manifest.request_path
        )
    }

    async fn record_success(&self, count: u64, detail: String) {
        self.delivered_total.fetch_add(count, Ordering::Relaxed);
        *self.health_state.lock().await = ConnectorHealth::Healthy;
        *self.last_detail.lock().await = detail;
    }

    async fn record_failure(&self, retryable: bool, detail: String) {
        self.error_total.fetch_add(1, Ordering::Relaxed);
        let next = if retryable {
            ConnectorHealth::Degraded
        } else {
            ConnectorHealth::Failing
        };
        *self.health_state.lock().await = next;
        *self.last_detail.lock().await = detail;
    }
}

impl IntegrationAdapter for ManifestSinkAdapter {
    fn adapter_kind(&self) -> AdapterKind {
        AdapterKind::ManifestSink
    }

    fn instance_id(&self) -> &str {
        &self.instance.instance_id
    }

    fn deliver<'a>(
        &'a self,
        req: &'a AdapterDeliverRequest,
    ) -> AdapterFuture<'a, AdapterDeliverResponse> {
        Box::pin(async move {
            if !matches!(
                self.manifest.direction,
                ConnectorDirection::Out | ConnectorDirection::Both
            ) {
                return Err(IntegrationError::ForbiddenScope(
                    "manifest connector does not declare outbound delivery".into(),
                ));
            }
            validate_adapter_scope(
                &self.instance.org_id,
                &self.instance.instance_id,
                &req.organisation_id,
                &req.instance_id,
                "manifest adapter deliver",
            )?;
            let payload = serde_json::to_vec(&json!({
                "instance_id": req.instance_id,
                "organisation_id": req.organisation_id,
                "items": req.items.iter().map(|i| json!({
                    "dedup_key": i.dedup_key,
                    "stream": i.stream,
                    "record_id": i.record_id,
                    "revision": i.revision,
                    "payload_b64": STANDARD.encode(&i.payload_json),
                })).collect::<Vec<_>>(),
            }))
            .map_err(|e| IntegrationError::MalformedPayload(e.to_string()))?;
            let http_req = HttpRequest {
                method: "POST".to_owned(),
                url: self.target_url(),
                content_type: "application/json".to_owned(),
                headers: BTreeMap::new(),
                body: payload,
            };
            match send(&http_req, &self.egress).await {
                Ok(resp) if (200..300).contains(&resp.http_status) => {
                    let count = u32::try_from(req.items.len()).unwrap_or(u32::MAX);
                    self.record_success(
                        u64::from(count),
                        format!("manifest HTTP {} accepted batch", resp.http_status),
                    )
                    .await;
                    Ok(AdapterDeliverResponse {
                        accepted_count: count,
                        rejected_count: 0,
                        rejected_keys: Vec::new(),
                        retryable: false,
                        error_message: String::new(),
                    })
                }
                Ok(resp) => {
                    let retryable = crate::is_retryable_http_status(resp.http_status);
                    let msg = format!("manifest sink returned HTTP {}", resp.http_status);
                    self.record_failure(retryable, msg.clone()).await;
                    Ok(AdapterDeliverResponse {
                        accepted_count: 0,
                        rejected_count: u32::try_from(req.items.len()).unwrap_or(u32::MAX),
                        rejected_keys: req.items.iter().map(|i| i.dedup_key.clone()).collect(),
                        retryable,
                        error_message: msg,
                    })
                }
                Err(err) => {
                    let mapped: IntegrationError = err.into();
                    let retryable = matches!(mapped, IntegrationError::Transient(_));
                    self.record_failure(retryable, mapped.to_string()).await;
                    Err(mapped)
                }
            }
        })
    }

    fn poll<'a>(&'a self, req: &'a AdapterPollRequest) -> AdapterFuture<'a, AdapterPollResponse> {
        Box::pin(async move {
            if !matches!(
                self.manifest.direction,
                ConnectorDirection::In | ConnectorDirection::Both
            ) {
                return Err(IntegrationError::ForbiddenScope(
                    "manifest connector does not declare pull polling".into(),
                ));
            }
            validate_adapter_scope(
                &self.instance.org_id,
                &self.instance.instance_id,
                &req.organisation_id,
                &req.instance_id,
                "manifest adapter poll",
            )?;
            let url = build_poll_url(&self.target_url(), &req.cursor)?;
            let http_req = HttpRequest {
                method: "GET".to_owned(),
                url,
                content_type: String::new(),
                headers: BTreeMap::new(),
                body: Vec::new(),
            };
            let resp = match send(&http_req, &self.egress).await {
                Ok(resp) => resp,
                Err(err) => {
                    let mapped: IntegrationError = err.into();
                    let retryable = matches!(mapped, IntegrationError::Transient(_));
                    self.record_failure(retryable, mapped.to_string()).await;
                    return Err(mapped);
                }
            };
            if !(200..300).contains(&resp.http_status) {
                let msg = format!("manifest poll HTTP {}", resp.http_status);
                let retryable = crate::is_retryable_http_status(resp.http_status);
                self.record_failure(retryable, msg.clone()).await;
                return Err(if retryable {
                    IntegrationError::Transient(msg)
                } else {
                    IntegrationError::MalformedPayload(msg)
                });
            }
            let body: Value = match serde_json::from_slice(&resp.body) {
                Ok(body) => body,
                Err(e) => {
                    let msg = format!("malformed manifest poll JSON: {e}");
                    self.record_failure(false, msg.clone()).await;
                    return Err(IntegrationError::MalformedPayload(e.to_string()));
                }
            };
            let next_cursor = body
                .get("next_cursor")
                .and_then(Value::as_str)
                .unwrap_or(&req.cursor)
                .to_owned();
            let has_more = body
                .get("has_more")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let events = match parse_polled_events(&body, req.max_events) {
                Ok(events) => events,
                Err(err) => {
                    self.record_failure(false, err.to_string()).await;
                    return Err(err);
                }
            };
            let event_count = u64::try_from(events.len()).unwrap_or(0);
            self.record_success(
                event_count,
                format!(
                    "manifest poll HTTP {} returned {event_count} events",
                    resp.http_status
                ),
            )
            .await;
            Ok(AdapterPollResponse {
                events,
                next_cursor,
                has_more,
            })
        })
    }

    fn act<'a>(&'a self, req: &'a AdapterActRequest) -> AdapterFuture<'a, AdapterActResponse> {
        Box::pin(async move {
            validate_adapter_scope(
                &self.instance.org_id,
                &self.instance.instance_id,
                &req.organisation_id,
                &req.instance_id,
                "manifest adapter act",
            )?;
            Err(IntegrationError::ForbiddenScope(
                "declarative manifest sink does not execute imperative actions".into(),
            ))
        })
    }

    fn health<'a>(&'a self) -> AdapterFuture<'a, AdapterHealthStatus> {
        Box::pin(async move {
            Ok(AdapterHealthStatus {
                state: *self.health_state.lock().await,
                detail: self.last_detail.lock().await.clone(),
                uptime_secs: 0,
                delivered_total: self.delivered_total.load(Ordering::Relaxed),
                error_total: self.error_total.load(Ordering::Relaxed),
            })
        })
    }
}

pub(crate) fn validate_adapter_scope(
    expected_org: &str,
    expected_instance: &str,
    req_org: &str,
    req_instance: &str,
    op: &str,
) -> Result<(), IntegrationError> {
    if req_org != expected_org {
        return Err(IntegrationError::ForbiddenScope(format!(
            "organisation mismatch on {op}: expected `{expected_org}`, got `{req_org}`"
        )));
    }
    if req_instance != expected_instance {
        return Err(IntegrationError::ForbiddenScope(format!(
            "instance mismatch on {op}: expected `{expected_instance}`, got `{req_instance}`"
        )));
    }
    Ok(())
}

fn build_poll_url(base_url: &str, cursor: &str) -> Result<String, IntegrationError> {
    if cursor.is_empty() {
        return Ok(base_url.to_owned());
    }
    let mut url = Url::parse(base_url)
        .map_err(|e| IntegrationError::InvalidManifest(format!("invalid poll URL: {e}")))?;
    url.query_pairs_mut().append_pair("cursor", cursor);
    Ok(url.into())
}

fn parse_polled_events(
    body: &Value,
    max_events: u32,
) -> Result<Vec<AdapterPolledEvent>, IntegrationError> {
    let Some(raw_events) = body.get("events") else {
        return Ok(Vec::new());
    };
    let arr = raw_events.as_array().ok_or_else(|| {
        IntegrationError::MalformedPayload("manifest poll `events` must be an array".into())
    })?;
    let cap = usize::try_from(max_events).unwrap_or(usize::MAX);
    let mut out = Vec::with_capacity(arr.len().min(cap));
    for item in arr.iter().take(cap) {
        let obj = item.as_object().ok_or_else(|| {
            IntegrationError::MalformedPayload("manifest poll event entry must be an object".into())
        })?;
        let event_id = obj
            .get("event_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                IntegrationError::MalformedPayload("manifest poll event missing event_id".into())
            })?
            .to_owned();
        let source_kind = obj
            .get("source_kind")
            .and_then(Value::as_str)
            .unwrap_or("manifest_poll")
            .to_owned();
        let observed_at = match obj.get("observed_at").and_then(Value::as_str) {
            Some(ts) => ts.parse::<Timestamp>().map_err(|e| {
                IntegrationError::MalformedPayload(format!("invalid event observed_at: {e}"))
            })?,
            None => Timestamp::UNIX_EPOCH,
        };
        let payload_json = if let Some(b64) = obj.get("payload_b64").and_then(Value::as_str) {
            STANDARD.decode(b64.trim()).map_err(|e| {
                IntegrationError::MalformedPayload(format!("invalid event payload_b64: {e}"))
            })?
        } else if let Some(raw_payload) = obj.get("payload_json") {
            match raw_payload {
                Value::String(s) => s.as_bytes().to_vec(),
                other => serde_json::to_vec(other)
                    .map_err(|e| IntegrationError::MalformedPayload(e.to_string()))?,
            }
        } else {
            Vec::new()
        };
        out.push(AdapterPolledEvent {
            event_id,
            source_kind,
            observed_at,
            payload_json,
        });
    }
    Ok(out)
}
