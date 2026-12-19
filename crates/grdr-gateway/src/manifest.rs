// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::OnceLock;

use grdr_strings::sanitize_untrusted_text;
use serde::{Deserialize, Serialize};

use crate::error::GatewayError;

const EMBEDDED_GATEWAY_MANIFEST_JSON: &str = include_str!("../manifests/gateway_adapters.json");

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
    #[serde(default)]
    pub default_on_failure: GatewayOnFailure,
    pub visibility: String,
    pub control_strength: String,
    pub tamper_grade: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitiveSinkSpec {
    pub sink_kind: String,
    pub method_names: Vec<String>,
    pub blocked_session_labels: Vec<String>,
    pub rule_id: String,
}

/// The adapters a gateway host serves, and the rules every adapter call passes before a decision.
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

impl GatewayAdapterManifest {
    #[must_use]
    pub fn adapter(&self, adapter_id: &str) -> Option<&GatewayAdapterSpec> {
        self.adapters.iter().find(|a| a.id == adapter_id)
    }

    /// Whether `method` is a sensitive sink that a session carrying a blocked label may not reach.
    #[must_use]
    pub fn is_sensitive_sink(&self, method: &str) -> bool {
        let lower = method.trim().to_ascii_lowercase();
        self.sensitive_sinks.iter().any(|sink| {
            sink.method_names
                .iter()
                .any(|m| m.to_ascii_lowercase() == lower)
        })
    }
}

pub fn embedded_gateway_manifest() -> Result<&'static GatewayAdapterManifest, GatewayError> {
    CACHED_GATEWAY_MANIFEST
        .get_or_init(|| {
            serde_json::from_str::<GatewayAdapterManifest>(EMBEDDED_GATEWAY_MANIFEST_JSON)
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|err| GatewayError::Manifest(err.clone()))
}

/// Refuses a request that carries a header a caller could use to spoof the host or route
/// (CVE-2026-37004). `header_names` are the request's header names in lower case.
pub fn check_forbidden_host_headers<'a>(
    header_names: impl IntoIterator<Item = &'a str>,
    manifest: &GatewayAdapterManifest,
) -> Result<(), GatewayError> {
    let present: Vec<&str> = header_names.into_iter().collect();
    for forbidden in &manifest.host_bypass_forbidden_headers {
        let lower = forbidden.trim().to_ascii_lowercase();
        if !lower.is_empty() && present.iter().any(|name| name.eq_ignore_ascii_case(&lower)) {
            return Err(GatewayError::Rejected(format!(
                "CVE-2026-37004 guard rejected spoofable host/routing header `{lower}`"
            )));
        }
    }
    Ok(())
}

pub(crate) fn check_template_injection_and_master_key(
    texts: &[String],
    manifest: &GatewayAdapterManifest,
) -> Result<(), GatewayError> {
    for raw in texts {
        let lower = raw.to_ascii_lowercase();
        for tok in &manifest.template_injection_tokens {
            if !tok.is_empty() && lower.contains(&tok.to_ascii_lowercase()) {
                return Err(GatewayError::PolicyDenied(format!(
                    "template injection or master-key token `{}`",
                    sanitize_untrusted_text(tok)
                )));
            }
        }
    }
    Ok(())
}
