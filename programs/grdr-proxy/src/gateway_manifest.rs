// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Declarative cloud gateway adapter manifest (`P14`), CVE-2026-37004 header guard,
//! N-23 template-injection / master-key protection, caller binding, and assurance records.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use axum::http::HeaderMap;
use grdr_crypto::constant_time_eq;
use grdr_model::ControlPoint;
use grdr_strings::sanitize_untrusted_text;
use serde::{Deserialize, Serialize};

use crate::ProxyError;
use crate::sr39::InstanceTokenRegistry;

const EMBEDDED_GATEWAY_MANIFEST_JSON: &str = include_str!("../manifests/gateway_adapters.json");
pub const MAX_GATEWAY_BODY_BYTES: usize = 1_048_576;

static CACHED_GATEWAY_MANIFEST: OnceLock<Result<GatewayAdapterManifest, String>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatewayOnFailure {
    #[default]
    Closed,
    Open,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayAdapterSpec {
    pub id: String,
    pub display_name: String,
    pub route_path: String,
    #[serde(default)]
    pub default_on_failure: GatewayOnFailure,
    pub visibility: String,
    pub control_strength: String,
    pub tamper_grade: String,
    #[serde(default)]
    pub supports_authzen: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveSinkSpec {
    pub sink_kind: String,
    pub method_names: Vec<String>,
    pub blocked_session_labels: Vec<String>,
    pub rule_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayAdapterManifest {
    pub schema_version: u32,
    #[serde(default)]
    pub adapters: Vec<GatewayAdapterSpec>,
    #[serde(default)]
    pub sensitive_sinks: Vec<SensitiveSinkSpec>,
    #[serde(default)]
    pub host_bypass_forbidden_headers: Vec<String>,
    #[serde(default)]
    pub template_injection_tokens: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayAssuranceRecord {
    pub adapter_id: String,
    pub control_point: ControlPoint,
    pub visibility: String,
    pub control_strength: String,
    pub tamper_grade: String,
    pub on_failure: GatewayOnFailure,
    pub invocations: u64,
    pub blocked_count: u64,
    pub fail_open_events: u64,
}

#[derive(Debug, Default)]
pub struct GatewayAssuranceTracker {
    records: BTreeMap<String, GatewayAssuranceRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayCallerBinding {
    pub bound_session_id: Option<String>,
    pub agent_name: String,
    pub device_id: String,
    pub via_shared_secret: bool,
    pub session_owner: Option<crate::SessionPrincipal>,
}

impl GatewayAssuranceTracker {
    #[must_use]
    pub fn new(manifest: &GatewayAdapterManifest) -> Self {
        let mut records = BTreeMap::new();
        for adapter in &manifest.adapters {
            records.insert(
                adapter.id.clone(),
                GatewayAssuranceRecord {
                    adapter_id: adapter.id.clone(),
                    control_point: ControlPoint::Gateway,
                    visibility: adapter.visibility.clone(),
                    control_strength: adapter.control_strength.clone(),
                    tamper_grade: adapter.tamper_grade.clone(),
                    on_failure: adapter.default_on_failure,
                    invocations: 0,
                    blocked_count: 0,
                    fail_open_events: 0,
                },
            );
        }
        Self { records }
    }

    pub fn record_outcome(
        &mut self,
        adapter_id: &str,
        on_failure: GatewayOnFailure,
        blocked: bool,
        failed_open: bool,
    ) {
        let entry = self
            .records
            .entry(adapter_id.to_owned())
            .or_insert_with(|| GatewayAssuranceRecord {
                adapter_id: adapter_id.to_owned(),
                control_point: ControlPoint::Gateway,
                visibility: "observed".into(),
                control_strength: "scoped_boundary".into(),
                tamper_grade: "user".into(),
                on_failure,
                invocations: 0,
                blocked_count: 0,
                fail_open_events: 0,
            });
        entry.on_failure = on_failure;
        entry.invocations = entry.invocations.saturating_add(1);
        if blocked {
            entry.blocked_count = entry.blocked_count.saturating_add(1);
        }
        if failed_open {
            entry.fail_open_events = entry.fail_open_events.saturating_add(1);
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<GatewayAssuranceRecord> {
        self.records.values().cloned().collect()
    }
}

pub fn embedded_gateway_manifest() -> Result<&'static GatewayAdapterManifest, ProxyError> {
    CACHED_GATEWAY_MANIFEST
        .get_or_init(|| {
            serde_json::from_str::<GatewayAdapterManifest>(EMBEDDED_GATEWAY_MANIFEST_JSON)
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|err| {
            ProxyError::Transport(format!(
                "GRDR-PROXY-0005: embedded gateway manifest invalid: {err}"
            ))
        })
}

pub fn check_forbidden_host_headers(
    headers: &HeaderMap,
    manifest: &GatewayAdapterManifest,
) -> Result<(), ProxyError> {
    for forbidden in &manifest.host_bypass_forbidden_headers {
        let lower = forbidden.trim().to_ascii_lowercase();
        if !lower.is_empty() && headers.contains_key(lower.as_str()) {
            return Err(ProxyError::Sr39Rejected(format!(
                "CVE-2026-37004 guard rejected spoofable host/routing header `{lower}`"
            )));
        }
    }
    Ok(())
}

pub fn check_template_injection_and_master_key(
    texts: &[String],
    manifest: &GatewayAdapterManifest,
) -> Result<(), ProxyError> {
    for raw in texts {
        let lower = raw.to_ascii_lowercase();
        for tok in &manifest.template_injection_tokens {
            if !tok.is_empty() && lower.contains(&tok.to_ascii_lowercase()) {
                return Err(ProxyError::PolicyDenied(format!(
                    "GRDR-PROXY-0003: gateway rejected template injection or master-key token `{}`",
                    sanitize_untrusted_text(tok)
                )));
            }
        }
    }
    Ok(())
}

pub fn bind_gateway_caller(
    headers: &HeaderMap,
    registry: &InstanceTokenRegistry,
    shared_secret: Option<&str>,
) -> Result<GatewayCallerBinding, ProxyError> {
    let presented = headers
        .get("x-grdr-instance-token")
        .and_then(|v| v.to_str().ok())
        .or_else(|| extract_bearer_token(headers))
        .or_else(|| headers.get("x-litellm-api-key").and_then(|v| v.to_str().ok()))
        .ok_or_else(|| {
            ProxyError::Sr39Rejected(
                "gateway endpoint requires caller binding token (Bearer, x-grdr-instance-token, or x-litellm-api-key)"
                    .into(),
            )
        })?;

    if let Some(secret) = shared_secret
        && !secret.is_empty()
        && constant_time_eq(presented.as_bytes(), secret.as_bytes())
    {
        return Ok(GatewayCallerBinding {
            bound_session_id: None,
            agent_name: "gateway-service".into(),
            device_id: "dev-gateway".into(),
            via_shared_secret: true,
            session_owner: None,
        });
    }

    let reg = registry.verify_tunnel_token(presented)?;
    Ok(GatewayCallerBinding {
        bound_session_id: Some(reg.session_id),
        agent_name: reg.agent_name,
        device_id: reg.device_id,
        via_shared_secret: false,
        session_owner: reg.session_owner,
    })
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let auth = headers.get("authorization").and_then(|v| v.to_str().ok())?;
    let trimmed = auth.trim();
    if trimmed.len() > 7
        && let Some(pfx) = trimmed.get(..7)
        && pfx.eq_ignore_ascii_case("bearer ")
    {
        return trimmed.get(7..).map(str::trim);
    }
    None
}
