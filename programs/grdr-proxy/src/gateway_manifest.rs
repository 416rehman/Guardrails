// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The proxy's side of the cloud gateway adapters: caller binding to a session instance token or
//! the deployment shared secret, and assurance records. The adapter manifest, normalisers and
//! replies are shared with the server through `grdr-gateway`.

use std::collections::BTreeMap;

use axum::http::HeaderMap;
use grdr_crypto::constant_time_eq;
use grdr_gateway::{
    GatewayAdapterManifest, GatewayBounds, GatewayCaller, GatewayError, GatewayOnFailure,
};
use grdr_llm_proto::strict_json::MAX_JSON_DEPTH;
use grdr_model::ControlPoint;
use serde::{Deserialize, Serialize};

use crate::ProxyError;
use crate::sr39::InstanceTokenRegistry;

pub const MAX_GATEWAY_BODY_BYTES: usize = 1_048_576;
const MAX_GATEWAY_STRINGS: usize = 16_384;

pub const GATEWAY_BOUNDS: GatewayBounds = GatewayBounds {
    max_body_bytes: MAX_GATEWAY_BODY_BYTES,
    max_inspected_strings: MAX_GATEWAY_STRINGS,
    max_json_depth: MAX_JSON_DEPTH,
};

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

impl From<GatewayError> for ProxyError {
    fn from(err: GatewayError) -> Self {
        match err {
            GatewayError::Rejected(msg) => Self::Sr39Rejected(msg),
            GatewayError::PolicyDenied(msg) => Self::PolicyDenied(msg),
            GatewayError::Manifest(msg) => Self::Transport(format!("gateway manifest: {msg}")),
        }
    }
}

impl GatewayCallerBinding {
    /// The caller as `grdr-gateway` normalises payloads for it.
    pub fn as_caller(&self) -> GatewayCaller<'_> {
        match &self.bound_session_id {
            Some(session_id) => GatewayCaller::Session {
                session_id,
                agent_name: &self.agent_name,
            },
            None => GatewayCaller::Service {
                fallback_session_id: None,
            },
        }
    }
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
