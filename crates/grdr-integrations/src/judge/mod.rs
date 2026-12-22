// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Production HTTP `JudgeBackend` adapters (`openai-compatible` and `anthropic`) routed through
//! `grdr-egress` (`docs/design/19-ai-and-ml.md`, `P14`, `P16`).

mod budget;
pub mod service;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use grdr_egress::{
    EgressError, EgressPolicy, HttpRequest, OrgEgressSettings, pin_url, send_pinned,
};
use grdr_ports::{
    ANTHROPIC_API_VERSION, AnthropicMessagesWire, BackendInfo, BackendProtocol, BatchHandle,
    BatchState, JudgeBackend, JudgeError, JudgeFuture, JudgePayer, JudgeRequest, JudgeResponse,
    JudgeSecretRef, OpenAiCompatibleWire, OrgId, ResidencyClass, SecretBytes,
    is_floating_model_alias, validate_org_judge_setting_with_limits,
};
use grdr_schema::json_scan::{JsonBounds, parse_json_bytes};
use grdr_schema::limits::embedded_limits;
use serde_json::Value;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub use service::{CachedJudgeOutcome, CachedJudgeService};

/// Unwraps an organisation's judge API key from its secret store per job (`docs/design/21`).
/// Returned bytes are zeroized on drop and must never be logged or persisted in settings.
pub trait JudgeCredentialUnwrapper: Send + Sync {
    fn unwrap_credential<'a>(
        &'a self,
        org_id: &'a OrgId,
        endpoint_origin: &'a str,
        secret_ref: &'a JudgeSecretRef,
    ) -> JudgeFuture<'a, Result<SecretBytes, JudgeError>>;
}

/// Configuration used to build an [`HttpJudgeAdapter`].
#[derive(Clone)]
pub struct HttpJudgeConfig {
    pub org_id: OrgId,
    pub setting: grdr_ports::OrgJudgeSetting,
    pub adapter_name: String,
    pub context_window_tokens: u32,
    pub allowed_internal_ranges: Vec<String>,
    pub custom_ca_pem: Option<Vec<u8>>,
}

/// Transport-only HTTP judge adapter sharing `grdr-egress` pinning, TLS, timeout, and redirect
/// refusal rules across both `openai-compatible` and `anthropic` protocols.
pub struct HttpJudgeAdapter {
    org_id: OrgId,
    adapter_name: String,
    protocol: BackendProtocol,
    base_url: Url,
    endpoint_origin: String,
    pinned_model_id: String,
    residency: ResidencyClass,
    context_window_tokens: u32,
    allow_loopback_http: bool,
    credential_ref: Option<JudgeSecretRef>,
    unwrapper: Option<Arc<dyn JudgeCredentialUnwrapper>>,
    egress_policy: EgressPolicy,
    max_raw_json_bytes: usize,
    response_body_ceiling_factor: usize,
    max_json_depth: usize,
    max_json_items: usize,
}

impl fmt::Debug for HttpJudgeAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpJudgeAdapter")
            .field("org_id", &self.org_id)
            .field("adapter_name", &self.adapter_name)
            .field("protocol", &self.protocol)
            .field("endpoint_origin", &self.endpoint_origin)
            .field("pinned_model_id", &self.pinned_model_id)
            .field("residency", &self.residency)
            .field("allow_loopback_http", &self.allow_loopback_http)
            .field("has_credential_ref", &self.credential_ref.is_some())
            .finish_non_exhaustive()
    }
}

impl HttpJudgeAdapter {
    /// Builds a validated adapter. Refuses missing base URLs, floating model aliases, plain HTTP
    /// except loopback when `allow_loopback_http` is set, and missing credential unwrappers for
    /// non-`Local` payers.
    pub fn new(
        cfg: HttpJudgeConfig,
        unwrapper: Option<Arc<dyn JudgeCredentialUnwrapper>>,
    ) -> Result<Self, JudgeError> {
        let limits = embedded_limits().map_err(|e| {
            JudgeError::invalid_request(format!("embedded limits unavailable: {e}"))
        })?;
        let judge_limits = &limits.server.judge;
        validate_org_judge_setting_with_limits(&cfg.setting, judge_limits)?;
        if is_floating_model_alias(&cfg.setting.pinned_model_id) {
            return Err(JudgeError::invalid_request(
                "pinned_model_id must not be a floating alias",
            ));
        }
        let base_url = Url::parse(&cfg.setting.endpoint_url)
            .map_err(|_| JudgeError::policy_denied("endpoint_url is not a valid URL"))?;
        if !base_url.username().is_empty() || base_url.password().is_some() {
            return Err(JudgeError::policy_denied(
                "endpoint_url must not embed credentials",
            ));
        }
        let scheme = base_url.scheme();
        if scheme == "http" && !cfg.setting.allow_loopback_http {
            return Err(JudgeError::policy_denied(
                "plain http judge endpoints are refused unless allow_loopback_http is set",
            ));
        }
        let host = base_url
            .host_str()
            .ok_or_else(|| JudgeError::policy_denied("endpoint_url has no host"))?;
        let port = base_url
            .port_or_known_default()
            .ok_or_else(|| JudgeError::policy_denied("endpoint_url has no port"))?;
        let endpoint_origin = format!("{scheme}://{host}:{port}");

        if cfg.setting.credential_ref.is_some() && unwrapper.is_none() {
            return Err(JudgeError::invalid_request(
                "credential unwrapper is required whenever credential_ref is configured",
            ));
        }
        if matches!(
            cfg.setting.payer,
            JudgePayer::CustomerKey | JudgePayer::PlatformCapped
        ) && unwrapper.is_none()
        {
            return Err(JudgeError::invalid_request(
                "credential unwrapper is required when payer is customer-key or platform-capped",
            ));
        }

        let mut allowed_ranges = cfg.allowed_internal_ranges;
        // Loopback exemption applies only to plain HTTP opt-in, never widening HTTPS SSRF rules.
        if scheme == "http"
            && cfg.setting.allow_loopback_http
            && !allowed_ranges.iter().any(|r| r == "127.0.0.1/32")
        {
            allowed_ranges.push("127.0.0.1/32".to_owned());
        }
        let body_cap = judge_limits
            .max_raw_json_bytes
            .saturating_mul(judge_limits.response_body_ceiling_factor);
        let org_egress = OrgEgressSettings {
            allowed_internal_ranges: allowed_ranges,
            request_timeout_ms: Some(u64::from(judge_limits.max_timeout_ms)),
            smtp_timeout_ms: None,
        };
        let mut egress_policy = EgressPolicy::for_org(&org_egress)
            .map_err(|e| JudgeError::policy_denied(format!("judge egress policy invalid: {e}")))?
            .with_request_timeout_cap(Duration::from_millis(u64::from(
                judge_limits.max_timeout_ms,
            )))
            .with_max_response_bytes_cap(body_cap);
        if let Some(pem) = cfg.custom_ca_pem.as_deref() {
            egress_policy = egress_policy
                .with_custom_ca_pem(pem)
                .map_err(|e| JudgeError::policy_denied(format!("custom judge CA invalid: {e}")))?;
        }

        Ok(Self {
            org_id: cfg.org_id,
            adapter_name: cfg.adapter_name,
            protocol: cfg.setting.backend_kind,
            base_url,
            endpoint_origin,
            pinned_model_id: cfg.setting.pinned_model_id,
            residency: cfg.setting.residency,
            context_window_tokens: cfg.context_window_tokens,
            allow_loopback_http: cfg.setting.allow_loopback_http,
            credential_ref: cfg.setting.credential_ref,
            unwrapper,
            egress_policy,
            max_raw_json_bytes: judge_limits.max_raw_json_bytes,
            response_body_ceiling_factor: judge_limits.response_body_ceiling_factor,
            max_json_depth: judge_limits.max_json_depth,
            max_json_items: judge_limits.max_json_items,
        })
    }

    fn build_request_url(&self) -> Result<Url, JudgeError> {
        let mut url = self.base_url.clone();
        let trimmed = url.path().trim_end_matches('/');
        let suffix = match self.protocol {
            BackendProtocol::OpenAiCompatible => {
                if trimmed.ends_with("/v1") {
                    "/chat/completions"
                } else {
                    "/v1/chat/completions"
                }
            }
            BackendProtocol::Anthropic => {
                if trimmed.ends_with("/v1") {
                    "/messages"
                } else {
                    "/v1/messages"
                }
            }
        };
        let next_path = if trimmed.is_empty() {
            suffix.to_owned()
        } else {
            format!("{trimmed}{suffix}")
        };
        url.set_path(&next_path);
        url.set_query(None);
        url.set_fragment(None);
        if url.scheme() != self.base_url.scheme()
            || url.host_str() != self.base_url.host_str()
            || url.port_or_known_default() != self.base_url.port_or_known_default()
        {
            return Err(JudgeError::policy_denied(
                "judge request URL drifted from configured host and port",
            ));
        }
        Ok(url)
    }

    async fn complete_inner(&self, req: JudgeRequest) -> Result<JudgeResponse, JudgeError> {
        if req.model_id != self.pinned_model_id {
            return Err(JudgeError::invalid_request(
                "request model_id does not match configured pinned_model_id",
            ));
        }
        let target_url = self.build_request_url()?;
        let per_req_timeout = Duration::from_millis(u64::from(req.timeout_ms));
        let policy = self
            .egress_policy
            .clone()
            .with_request_timeout_cap(per_req_timeout);

        let pinned = pin_url(target_url.as_str(), &policy)
            .await
            .map_err(map_egress_err)?;
        if target_url.scheme() == "http"
            && (!self.allow_loopback_http || !pinned.addrs.iter().all(|a| a.ip().is_loopback()))
        {
            return Err(JudgeError::policy_denied(
                "plain http judge request refused for non-loopback resolved address",
            ));
        }

        let payload = match self.protocol {
            BackendProtocol::OpenAiCompatible => OpenAiCompatibleWire::encode_chat_request(&req)?,
            BackendProtocol::Anthropic => AnthropicMessagesWire::encode_messages_request(&req)?,
        };
        let body = serde_json::to_vec(&payload)
            .map_err(|_| JudgeError::malformed("failed to encode judge request JSON"))?;
        let body_cap = self
            .max_raw_json_bytes
            .saturating_mul(self.response_body_ceiling_factor);
        if body.len() > body_cap {
            return Err(JudgeError::invalid_request(
                "judge request body exceeds bound",
            ));
        }

        let mut headers = BTreeMap::new();
        if let Some(secret_ref) = &self.credential_ref {
            let unwrapper = self.unwrapper.as_ref().ok_or_else(|| {
                JudgeError::invalid_request("missing credential unwrapper for judge secret_ref")
            })?;
            let secret = unwrapper
                .unwrap_credential(&self.org_id, &self.endpoint_origin, secret_ref)
                .await?;
            let secret_str = std::str::from_utf8(secret.expose()).map_err(|_| {
                JudgeError::invalid_request("unwrapped judge credential is not UTF-8")
            })?;
            if secret_str.is_empty() || secret_str.chars().any(char::is_control) {
                return Err(JudgeError::invalid_request(
                    "unwrapped judge credential is empty or contains control characters",
                ));
            }
            match self.protocol {
                BackendProtocol::OpenAiCompatible => {
                    let header_val = Zeroizing::new(format!("Bearer {secret_str}"));
                    headers.insert("authorization".to_owned(), header_val.as_str().to_owned());
                }
                BackendProtocol::Anthropic => {
                    let header_val = Zeroizing::new(secret_str.to_owned());
                    headers.insert("x-api-key".to_owned(), header_val.as_str().to_owned());
                }
            }
        }
        if self.protocol == BackendProtocol::Anthropic {
            headers.insert(
                "anthropic-version".to_owned(),
                ANTHROPIC_API_VERSION.to_owned(),
            );
        }

        let http_req = ZeroizingHttpRequest(HttpRequest {
            method: "POST".to_owned(),
            url: target_url.to_string(),
            content_type: "application/json".to_owned(),
            headers,
            body,
        });

        let started = Instant::now();
        let send_res = send_pinned(&pinned, &http_req.0, &policy).await;
        drop(http_req);
        let http_resp = send_res.map_err(map_egress_err)?;
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        if !(200..300).contains(&http_resp.http_status) {
            return Err(map_http_status(http_resp.http_status));
        }

        let bounds = JsonBounds {
            max_bytes: body_cap,
            max_depth: self.max_json_depth,
            max_items: self.max_json_items,
        };
        let parsed: Value = parse_json_bytes(&http_resp.body, bounds)
            .map_err(|_| JudgeError::malformed("judge backend returned invalid or unsafe JSON"))?;
        let now_ms = jiff::Timestamp::now().as_millisecond();
        let mut resp = match self.protocol {
            BackendProtocol::OpenAiCompatible => OpenAiCompatibleWire::decode_chat_response(
                &parsed,
                &self.adapter_name,
                req.purpose,
                latency_ms,
                now_ms,
            )?,
            BackendProtocol::Anthropic => AnthropicMessagesWire::decode_messages_response_for_tool(
                &parsed,
                &self.adapter_name,
                req.purpose,
                &req.json_schema_name,
                latency_ms,
                now_ms,
            )?,
        };
        if resp.reported_model != self.pinned_model_id
            || resp.usage.model_id != self.pinned_model_id
        {
            return Err(JudgeError::malformed(
                "judge backend response model does not match configured pinned_model_id",
            ));
        }
        resp.usage.org_id = Some(self.org_id.as_str().to_owned());
        Ok(resp)
    }
}

impl JudgeBackend for HttpJudgeAdapter {
    fn describe(&self) -> BackendInfo {
        BackendInfo {
            adapter: self.adapter_name.clone(),
            protocol: self.protocol,
            endpoint_origin: self.endpoint_origin.clone(),
            pinned_model_revision: self.pinned_model_id.clone(),
            residency: self.residency,
            context_window_tokens: self.context_window_tokens,
            supports_json_schema: true,
            supports_batch: false,
            org_id: Some(self.org_id.clone()),
        }
    }

    fn complete(&self, req: JudgeRequest) -> JudgeFuture<'_, Result<JudgeResponse, JudgeError>> {
        Box::pin(async move { self.complete_inner(req).await })
    }

    fn submit_batch(
        &self,
        _reqs: Vec<JudgeRequest>,
    ) -> JudgeFuture<'_, Result<BatchHandle, JudgeError>> {
        Box::pin(async {
            Err(JudgeError::unsupported(
                "batch execution is not configured for this HTTP judge adapter",
            ))
        })
    }

    fn poll_batch(&self, _handle: &BatchHandle) -> JudgeFuture<'_, Result<BatchState, JudgeError>> {
        Box::pin(async {
            Err(JudgeError::unsupported(
                "batch execution is not configured for this HTTP judge adapter",
            ))
        })
    }
}

struct ZeroizingHttpRequest(HttpRequest);

impl Drop for ZeroizingHttpRequest {
    fn drop(&mut self) {
        for val in self.0.headers.values_mut() {
            val.zeroize();
        }
    }
}

fn map_egress_err(err: EgressError) -> JudgeError {
    match err {
        EgressError::Denied(msg) | EgressError::Settings(msg) => JudgeError::policy_denied(msg),
        EgressError::Transient(msg) if msg.to_ascii_lowercase().contains("timed out") => {
            JudgeError::timeout(msg)
        }
        EgressError::Transient(msg) => JudgeError::unavailable(msg),
        EgressError::InvalidRequest(msg) => JudgeError::invalid_request(msg),
        EgressError::ResponseRejected(msg) => JudgeError::malformed(msg),
    }
}

fn map_http_status(status: u16) -> JudgeError {
    match status {
        401 | 403 => JudgeError::policy_denied(format!(
            "judge backend rejected credentials with HTTP {status}"
        )),
        408 | 504 => JudgeError::timeout(format!("judge backend timed out with HTTP {status}")),
        429 | 500..=599 => {
            JudgeError::unavailable(format!("judge backend unavailable with HTTP {status}"))
        }
        _ => JudgeError::malformed(format!("judge backend returned HTTP {status}")),
    }
}
