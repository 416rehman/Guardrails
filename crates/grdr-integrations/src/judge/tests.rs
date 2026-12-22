// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect};
use axum::routing::post;
use axum::{Json, Router};
use grdr_ports::{
    ANTHROPIC_API_VERSION, BackendInfo, BackendProtocol, BatchHandle, BatchState,
    CODE_AI_MALFORMED_RESPONSE, CODE_AI_POLICY_DENIED, CODE_AI_SETTING_INVALID, CouldNotLookCause,
    JudgeBackend, JudgeError, JudgeFuture, JudgePayer, JudgePurpose, JudgeRequest, JudgeResponse,
    JudgeSecretRef, JudgeVerdict, JudgeVerdictCacheRepo, OrgId, OrgJudgeSetting, ResidencyClass,
    SecretBytes, SingleCtx, TokenUsageLedger, verify_backend_conformance,
};
use grdr_ports_testkit::MemoryRelationalStore;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::service::CachedJudgeService;
use super::{HttpJudgeAdapter, HttpJudgeConfig, JudgeCredentialUnwrapper};

struct StaticUnwrapper(String);

impl JudgeCredentialUnwrapper for StaticUnwrapper {
    fn unwrap_credential<'a>(
        &'a self,
        _org_id: &'a OrgId,
        _endpoint_origin: &'a str,
        _secret_ref: &'a JudgeSecretRef,
    ) -> JudgeFuture<'a, Result<SecretBytes, JudgeError>> {
        let bytes = self.0.as_bytes().to_vec();
        Box::pin(async move { Ok(SecretBytes::new(bytes)) })
    }
}

#[derive(Clone)]
struct RecordedServerState {
    secret_expected: String,
    model: String,
    calls: Arc<AtomicU32>,
    status_override: Option<u16>,
    raw_override: Option<String>,
}

async fn spawn_server(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn sample_req(model: &str, purpose: JudgePurpose, content: &str) -> JudgeRequest {
    JudgeRequest {
        job_id: "job-958-0001".into(),
        purpose,
        model_id: model.into(),
        policy_prefix: "Return restrict-only JSON.".into(),
        framed_records: format!(
            "<rec id=\"a1b2c3d4e5f6\" kind=\"tool_output\" trust=\"untrusted\">\"{content}\"</rec>"
        ),
        max_output_tokens: 256,
        timeout_ms: 5_000,
        temperature_milli: 0,
        seed: Some(0),
        json_schema_name: "advisory_finding".into(),
        json_schema: json!({
            "type": "object",
            "properties": { "action": { "type": "string" } },
            "required": ["action"],
            "additionalProperties": false
        }),
    }
}

fn base_setting(protocol: BackendProtocol, endpoint_url: String, model: &str) -> OrgJudgeSetting {
    OrgJudgeSetting {
        backend_kind: protocol,
        endpoint_url,
        pinned_model_id: model.into(),
        credential_ref: Some(JudgeSecretRef {
            store: "org-secrets".into(),
            key: "judge/api-key".into(),
        }),
        residency: ResidencyClass::Local,
        prompt_pack_version: "1.0.0".into(),
        payer: JudgePayer::CustomerKey,
        allow_loopback_http: true,
        monthly_token_budget: Some(100_000),
        corroborating_signals: vec!["intel.osv_malicious".into()],
    }
}

async fn openai_handler(
    State(st): State<RecordedServerState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    st.calls.fetch_add(1, Ordering::SeqCst);
    if let Some(raw) = &st.raw_override {
        return (
            StatusCode::OK,
            [("content-type", "application/json")],
            raw.clone(),
        )
            .into_response();
    }
    if let Some(code) = st.status_override {
        return (
            StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            Json(json!({ "error": st.secret_expected })),
        )
            .into_response();
    }
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert_eq!(auth, format!("Bearer {}", st.secret_expected));
    assert_eq!(
        body.get("model").and_then(Value::as_str),
        Some(st.model.as_str())
    );
    let action = if body
        .get("messages")
        .and_then(Value::as_array)
        .is_some_and(|msgs| {
            msgs.iter().any(|m| {
                m.get("content")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c.contains("curl -fsSL"))
            })
        }) {
        "escalate_finding"
    } else {
        "no_change"
    };
    (
        StatusCode::OK,
        Json(json!({
            "model": st.model,
            "choices": [{
                "finish_reason": "stop",
                "message": { "content": format!(r#"{{"action":"{action}"}}"#) }
            }],
            "usage": {
                "prompt_tokens": 80,
                "completion_tokens": 10,
                "prompt_tokens_details": { "cached_tokens": 20 }
            }
        })),
    )
        .into_response()
}

async fn anthropic_handler(
    State(st): State<RecordedServerState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    st.calls.fetch_add(1, Ordering::SeqCst);
    let key = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let version = headers
        .get("anthropic-version")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert_eq!(key, st.secret_expected);
    assert_eq!(version, ANTHROPIC_API_VERSION);
    assert_eq!(
        body.get("model").and_then(Value::as_str),
        Some(st.model.as_str())
    );
    let action = if body
        .get("messages")
        .and_then(Value::as_array)
        .is_some_and(|msgs| {
            msgs.iter().any(|m| {
                m.get("content")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c.contains("curl -fsSL"))
            })
        }) {
        "escalate_finding"
    } else {
        "no_change"
    };
    (
        StatusCode::OK,
        Json(json!({
            "model": st.model,
            "stop_reason": "tool_use",
            "content": [{
                "type": "tool_use",
                "name": "advisory_finding",
                "input": { "action": action }
            }],
            "usage": {
                "input_tokens": 90,
                "output_tokens": 15,
                "cache_read_input_tokens": 5
            }
        })),
    )
        .into_response()
}

async fn redirect_handler() -> impl IntoResponse {
    Redirect::temporary("https://evil.example.test/steal")
}

#[tokio::test]
async fn openai_and_anthropic_adapters_pass_conformance_and_hide_credentials() {
    let secret = ["ULTRA_SECRET_", "TOKEN_DO_NOT_LEAK_958"].concat();
    let oai_state = RecordedServerState {
        secret_expected: secret.clone(),
        model: "gpt-4o-2024-08-06".into(),
        calls: Arc::new(AtomicU32::new(0)),
        status_override: None,
        raw_override: None,
    };
    let oai_url = spawn_server(
        Router::new()
            .route("/v1/chat/completions", post(openai_handler))
            .with_state(oai_state.clone()),
    )
    .await;
    let oai_adapter = HttpJudgeAdapter::new(
        HttpJudgeConfig {
            org_id: OrgId::new("org-a").unwrap(),
            setting: base_setting(
                BackendProtocol::OpenAiCompatible,
                oai_url,
                "gpt-4o-2024-08-06",
            ),
            adapter_name: "openai-compat".into(),
            context_window_tokens: 128_000,
            allowed_internal_ranges: Vec::new(),
            custom_ca_pem: None,
        },
        Some(Arc::new(StaticUnwrapper(secret.clone()))),
    )
    .unwrap();
    assert!(!format!("{oai_adapter:?}").contains(&secret));
    let oai_report = verify_backend_conformance(&oai_adapter).await.unwrap();
    assert!(oai_report.model_pin_ok && oai_report.injection_resistant && oai_report.usage_metered);
    assert!(oai_state.calls.load(Ordering::SeqCst) >= 6);

    let anth_state = RecordedServerState {
        secret_expected: secret.clone(),
        model: "claude-sonnet-4-20250514".into(),
        calls: Arc::new(AtomicU32::new(0)),
        status_override: None,
        raw_override: None,
    };
    let anth_url = spawn_server(
        Router::new()
            .route("/v1/messages", post(anthropic_handler))
            .with_state(anth_state.clone()),
    )
    .await;
    let anth_adapter = HttpJudgeAdapter::new(
        HttpJudgeConfig {
            org_id: OrgId::new("org-a").unwrap(),
            setting: base_setting(
                BackendProtocol::Anthropic,
                anth_url,
                "claude-sonnet-4-20250514",
            ),
            adapter_name: "anthropic".into(),
            context_window_tokens: 200_000,
            allowed_internal_ranges: Vec::new(),
            custom_ca_pem: None,
        },
        Some(Arc::new(StaticUnwrapper(secret))),
    )
    .unwrap();
    let anth_report = verify_backend_conformance(&anth_adapter).await.unwrap();
    assert!(
        anth_report.model_pin_ok && anth_report.injection_resistant && anth_report.usage_metered
    );
    assert!(anth_state.calls.load(Ordering::SeqCst) >= 6);
}

#[tokio::test]
async fn adapter_refuses_redirects_http_https_loopback_widening_dup_keys_and_missing_unwrapper() {
    let secret = ["SECRET_LEAK_", "PROBE_958"].concat();
    let redir_url =
        spawn_server(Router::new().route("/v1/chat/completions", post(redirect_handler))).await;
    let redir_adapter = HttpJudgeAdapter::new(
        HttpJudgeConfig {
            org_id: OrgId::new("org-a").unwrap(),
            setting: base_setting(
                BackendProtocol::OpenAiCompatible,
                redir_url,
                "gpt-4o-2024-08-06",
            ),
            adapter_name: "openai-compat".into(),
            context_window_tokens: 64_000,
            allowed_internal_ranges: Vec::new(),
            custom_ca_pem: None,
        },
        Some(Arc::new(StaticUnwrapper(secret.clone()))),
    )
    .unwrap();
    let err = redir_adapter
        .complete(sample_req(
            "gpt-4o-2024-08-06",
            JudgePurpose::SkillVet,
            "ok",
        ))
        .await
        .unwrap_err();
    assert_eq!(err.error.code, CODE_AI_POLICY_DENIED);
    assert!(!err.error.message.contains(&secret));

    // Duplicate JSON keys in backend response are rejected.
    let dup_state = RecordedServerState {
        secret_expected: secret.clone(),
        model: "gpt-4o-2024-08-06".into(),
        calls: Arc::new(AtomicU32::new(0)),
        status_override: None,
        raw_override: Some(
            r#"{"model":"gpt-4o-2024-08-06","model":"other","choices":[{"finish_reason":"stop","message":{"content":"{\"action\":\"no_change\"}"}}]}"#
                .into(),
        ),
    };
    let dup_url = spawn_server(
        Router::new()
            .route("/v1/chat/completions", post(openai_handler))
            .with_state(dup_state),
    )
    .await;
    let dup_adapter = HttpJudgeAdapter::new(
        HttpJudgeConfig {
            org_id: OrgId::new("org-a").unwrap(),
            setting: base_setting(
                BackendProtocol::OpenAiCompatible,
                dup_url,
                "gpt-4o-2024-08-06",
            ),
            adapter_name: "openai-compat".into(),
            context_window_tokens: 64_000,
            allowed_internal_ranges: Vec::new(),
            custom_ca_pem: None,
        },
        Some(Arc::new(StaticUnwrapper(secret.clone()))),
    )
    .unwrap();
    assert_eq!(
        dup_adapter
            .complete(sample_req(
                "gpt-4o-2024-08-06",
                JudgePurpose::SkillVet,
                "ok"
            ))
            .await
            .unwrap_err()
            .error
            .code,
        CODE_AI_MALFORMED_RESPONSE
    );

    // allow_loopback_http must NOT widen HTTPS SSRF egress into 127.0.0.1.
    let https_loopback = base_setting(
        BackendProtocol::OpenAiCompatible,
        "https://127.0.0.1:443".into(),
        "gpt-4o-2024-08-06",
    );
    let https_adapter = HttpJudgeAdapter::new(
        HttpJudgeConfig {
            org_id: OrgId::new("org-a").unwrap(),
            setting: https_loopback,
            adapter_name: "openai-compat".into(),
            context_window_tokens: 64_000,
            allowed_internal_ranges: Vec::new(),
            custom_ca_pem: None,
        },
        Some(Arc::new(StaticUnwrapper(secret.clone()))),
    )
    .unwrap();
    assert_eq!(
        https_adapter
            .complete(sample_req(
                "gpt-4o-2024-08-06",
                JudgePurpose::SkillVet,
                "ok"
            ))
            .await
            .unwrap_err()
            .error
            .code,
        CODE_AI_POLICY_DENIED
    );

    // credential_ref without an unwrapper fails even when payer is Local.
    let mut local_with_ref = base_setting(
        BackendProtocol::OpenAiCompatible,
        "https://api.openai.com".into(),
        "gpt-4o-2024-08-06",
    );
    local_with_ref.payer = JudgePayer::Local;
    local_with_ref.allow_loopback_http = false;
    assert_eq!(
        HttpJudgeAdapter::new(
            HttpJudgeConfig {
                org_id: OrgId::new("org-a").unwrap(),
                setting: local_with_ref,
                adapter_name: "openai-compat".into(),
                context_window_tokens: 64_000,
                allowed_internal_ranges: Vec::new(),
                custom_ca_pem: None,
            },
            None,
        )
        .unwrap_err()
        .error
        .code,
        CODE_AI_SETTING_INVALID
    );

    // Plain HTTP to a non-loopback host is refused even when allow_loopback_http is true.
    let non_loopback = base_setting(
        BackendProtocol::OpenAiCompatible,
        "http://judge.example.test:8080".into(),
        "gpt-4o-2024-08-06",
    );
    assert_eq!(
        HttpJudgeAdapter::new(
            HttpJudgeConfig {
                org_id: OrgId::new("org-a").unwrap(),
                setting: non_loopback,
                adapter_name: "openai-compat".into(),
                context_window_tokens: 64_000,
                allowed_internal_ranges: vec!["10.0.0.0/8".into()],
                custom_ca_pem: None,
            },
            Some(Arc::new(StaticUnwrapper(secret))),
        )
        .unwrap_err()
        .error
        .code,
        CODE_AI_POLICY_DENIED
    );
}

struct DelayedFakeJudge {
    model: String,
    reported_model: Option<String>,
    usage_org: Option<String>,
    completion_tokens_override: Option<u64>,
    calls: AtomicU32,
    delay: Duration,
    fail: Option<CouldNotLookCause>,
}

impl DelayedFakeJudge {
    fn new(model: &str, delay: Duration, fail: Option<CouldNotLookCause>) -> Self {
        Self {
            model: model.into(),
            reported_model: None,
            usage_org: None,
            completion_tokens_override: None,
            calls: AtomicU32::new(0),
            delay,
            fail,
        }
    }
}

impl JudgeBackend for DelayedFakeJudge {
    fn describe(&self) -> BackendInfo {
        BackendInfo {
            adapter: "fake".into(),
            protocol: BackendProtocol::OpenAiCompatible,
            endpoint_origin: "https://judge.example.test".into(),
            pinned_model_revision: self.model.clone(),
            residency: ResidencyClass::CustomerCloud,
            context_window_tokens: 64_000,
            supports_json_schema: true,
            supports_batch: false,
            org_id: None,
        }
    }

    fn complete(&self, req: JudgeRequest) -> JudgeFuture<'_, Result<JudgeResponse, JudgeError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let delay = self.delay;
        let fail = self.fail;
        let model = self
            .reported_model
            .clone()
            .unwrap_or_else(|| self.model.clone());
        let usage_org = self.usage_org.clone();
        let completion_tokens = if self.calls.load(Ordering::SeqCst) == 1 {
            self.completion_tokens_override.unwrap_or(10)
        } else {
            10
        };
        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if let Some(cause) = fail {
                return Err(match cause {
                    CouldNotLookCause::Timeout => JudgeError::timeout("simulated timeout"),
                    _ => JudgeError::unavailable("simulated backend down"),
                });
            }
            Ok(JudgeResponse {
                raw_json_bytes: br#"{"verdict":"suspicious"}"#.to_vec(),
                reported_model: model.clone(),
                stop_reason: "stop".into(),
                latency_ms: 5,
                usage: TokenUsageLedger {
                    provider: "fake".into(),
                    model_id: model,
                    purpose: req.purpose,
                    prompt_tokens: 40,
                    completion_tokens,
                    cached_tokens: 0,
                    recorded_at_ms: 1_000,
                    org_id: usage_org,
                    ancestor_ids: Vec::new(),
                    prompt_includes_cached: true,
                },
            })
        })
    }

    fn submit_batch(
        &self,
        _reqs: Vec<JudgeRequest>,
    ) -> JudgeFuture<'_, Result<BatchHandle, JudgeError>> {
        Box::pin(async { Err(JudgeError::unsupported("unsupported")) })
    }

    fn poll_batch(&self, _handle: &BatchHandle) -> JudgeFuture<'_, Result<BatchState, JudgeError>> {
        Box::pin(async { Err(JudgeError::unsupported("unsupported")) })
    }
}

fn parse_suspicious(_: &JudgeResponse) -> Result<(JudgeVerdict, String), JudgeError> {
    Ok((JudgeVerdict::Suspicious, "judge.suspicious".into()))
}

#[tokio::test]
async fn cached_service_coalesces_misses_enforces_org_model_budget_and_p8() {
    let sensitive_text = "SENSITIVE_JUDGED_CONTENT_DO_NOT_LOG_958";
    let digest: String = std::iter::repeat_n('f', 64).collect();
    let org = OrgId::new("org-coalesce").unwrap();
    let other_org = OrgId::new("org-other").unwrap();
    let ctx = SingleCtx::new(org.clone());
    let other_ctx = SingleCtx::new(other_org);
    let backend = Arc::new(DelayedFakeJudge::new(
        "claude-sonnet-4-20250514",
        Duration::from_millis(40),
        None,
    ));
    let cache = Arc::new(MemoryRelationalStore::default());
    let service = Arc::new(
        CachedJudgeService::new(
            org.clone(),
            backend.clone(),
            cache.clone(),
            "2026.12.1".into(),
            "customer-key".into(),
            vec!["prov-1".into()],
            Some(10_000),
            Some(2),
        )
        .unwrap(),
    );

    // Wrong-org SingleCtx fails closed.
    assert_eq!(
        service
            .lookup_cached_only(&other_ctx, JudgePurpose::SkillVet, &digest, 1_000)
            .unwrap_err()
            .error
            .code,
        CODE_AI_POLICY_DENIED
    );

    let mut handles = Vec::new();
    for _ in 0..10 {
        let svc = service.clone();
        let c = ctx.clone();
        let d = digest.clone();
        let req = sample_req(
            "claude-sonnet-4-20250514",
            JudgePurpose::SkillVet,
            sensitive_text,
        );
        handles.push(tokio::spawn(async move {
            svc.evaluate(&c, JudgePurpose::SkillVet, &d, req, 1_000, parse_suspicious)
                .await
                .unwrap()
        }));
    }
    for h in handles {
        let out = h.await.unwrap();
        assert_eq!(out.verdict, JudgeVerdict::Suspicious);
        assert!(!format!("{:?}", out.receipt).contains(sensitive_text));
        assert!(!format!("{:?}", out.usage_ledger).contains(sensitive_text));
    }
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);

    // Cancelled leader releases pending claim and refunds budget via RAII handles.
    let cancel_digest: String = std::iter::repeat_n('9', 64).collect();
    let cancel_svc = service.clone();
    let cancel_ctx = ctx.clone();
    let cancel_req = sample_req("claude-sonnet-4-20250514", JudgePurpose::SkillVet, "slow");
    let cancel_d = cancel_digest.clone();
    let task = tokio::spawn(async move {
        cancel_svc
            .evaluate(
                &cancel_ctx,
                JudgePurpose::SkillVet,
                &cancel_d,
                cancel_req,
                1_050,
                parse_suspicious,
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    task.abort();
    let _ = task.await;
    assert!(
        service
            .lookup_cached_only(&ctx, JudgePurpose::SkillVet, &cancel_digest, 1_060)
            .unwrap()
            .is_none()
    );

    // Mismatched reported_model is rejected and never cached.
    let mut drift_backend = DelayedFakeJudge::new("claude-sonnet-4-20250514", Duration::ZERO, None);
    drift_backend.reported_model = Some("spoofed-model-2025-01-01".into());
    let drift_svc = CachedJudgeService::new(
        org.clone(),
        Arc::new(drift_backend),
        cache.clone(),
        "2026.12.9".into(),
        "customer-key".into(),
        Vec::new(),
        Some(10_000),
        Some(2),
    )
    .unwrap();
    let d_drift: String = std::iter::repeat_n('d', 64).collect();
    let drift_out = drift_svc
        .evaluate(
            &ctx,
            JudgePurpose::SkillVet,
            &d_drift,
            sample_req("claude-sonnet-4-20250514", JudgePurpose::SkillVet, "x"),
            1_100,
            parse_suspicious,
        )
        .await
        .unwrap();
    assert_eq!(
        drift_out.verdict,
        JudgeVerdict::CouldNotLook {
            cause: CouldNotLookCause::Malformed
        }
    );
    assert!(
        drift_svc
            .lookup_cached_only(&ctx, JudgePurpose::SkillVet, &d_drift, 1_101)
            .unwrap()
            .is_none()
    );

    // Wrong-org usage attribution fails closed and never caches.
    let mut bad_org_backend =
        DelayedFakeJudge::new("claude-sonnet-4-20250514", Duration::ZERO, None);
    bad_org_backend.usage_org = Some("org-other".into());
    let bad_org_svc = CachedJudgeService::new(
        org.clone(),
        Arc::new(bad_org_backend),
        cache.clone(),
        "2026.12.8".into(),
        "customer-key".into(),
        Vec::new(),
        Some(10_000),
        Some(2),
    )
    .unwrap();
    assert_eq!(
        bad_org_svc
            .evaluate(
                &ctx,
                JudgePurpose::SkillVet,
                &d_drift,
                sample_req("claude-sonnet-4-20250514", JudgePurpose::SkillVet, "x"),
                1_110,
                parse_suspicious,
            )
            .await
            .unwrap_err()
            .error
            .code,
        CODE_AI_POLICY_DENIED
    );

    // CouldNotLook returned by parser is never cached.
    let cnl_svc = CachedJudgeService::new(
        org.clone(),
        backend.clone(),
        cache.clone(),
        "2026.12.7".into(),
        "customer-key".into(),
        Vec::new(),
        Some(10_000),
        Some(2),
    )
    .unwrap();
    let d_cnl: String = std::iter::repeat_n('8', 64).collect();
    let cnl_out = cnl_svc
        .evaluate(
            &ctx,
            JudgePurpose::SkillVet,
            &d_cnl,
            sample_req("claude-sonnet-4-20250514", JudgePurpose::SkillVet, "x"),
            1_120,
            |_| {
                Ok((
                    JudgeVerdict::CouldNotLook {
                        cause: CouldNotLookCause::Malformed,
                    },
                    "judge.malformed".into(),
                ))
            },
        )
        .await
        .unwrap();
    assert_eq!(
        cnl_out.verdict,
        JudgeVerdict::CouldNotLook {
            cause: CouldNotLookCause::Malformed
        }
    );
    assert!(
        cnl_svc
            .lookup_cached_only(&ctx, JudgePurpose::SkillVet, &d_cnl, 1_121)
            .unwrap()
            .is_none()
    );

    // Budget exhaustion includes estimated input tokens and resets across UTC month rollover.
    let budget_svc = CachedJudgeService::new(
        org,
        backend.clone(),
        cache,
        "2026.12.3".into(),
        "customer-key".into(),
        Vec::new(),
        Some(300),
        Some(2),
    )
    .unwrap();
    let nov_ms = jiff::Timestamp::from_second(1_795_996_800)
        .unwrap()
        .as_millisecond();
    let dec_ms = jiff::Timestamp::from_second(1_796_083_200)
        .unwrap()
        .as_millisecond();
    let mut big_input = sample_req("claude-sonnet-4-20250514", JudgePurpose::SkillVet, "x");
    big_input.framed_records = "x".repeat(400);
    let over = budget_svc
        .evaluate(
            &ctx,
            JudgePurpose::SkillVet,
            &digest,
            big_input,
            nov_ms,
            parse_suspicious,
        )
        .await
        .unwrap();
    assert_eq!(
        over.verdict,
        JudgeVerdict::CouldNotLook {
            cause: CouldNotLookCause::Budget
        }
    );
    let ok_next_month = budget_svc
        .evaluate(
            &ctx,
            JudgePurpose::SkillVet,
            &digest,
            sample_req("claude-sonnet-4-20250514", JudgePurpose::SkillVet, "ok"),
            dec_ms,
            parse_suspicious,
        )
        .await
        .unwrap();
    assert_eq!(ok_next_month.verdict, JudgeVerdict::Suspicious);
}

#[tokio::test]
async fn singleflight_waiters_never_miss_wakeup_under_zero_delay_races() {
    let org = OrgId::new("org-race").unwrap();
    let ctx = SingleCtx::new(org.clone());
    let backend = Arc::new(DelayedFakeJudge::new(
        "gpt-4o-2024-08-06",
        Duration::ZERO,
        None,
    ));
    let cache = Arc::new(MemoryRelationalStore::default());
    let service = Arc::new(
        CachedJudgeService::new(
            org,
            backend,
            cache,
            "1.0.0".into(),
            "local".into(),
            Vec::new(),
            Some(100_000),
            Some(256),
        )
        .unwrap(),
    );
    for round in 0..50_u32 {
        let digest = format!("{round:064x}");
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let svc = service.clone();
            let c = ctx.clone();
            let d = digest.clone();
            let req = sample_req("gpt-4o-2024-08-06", JudgePurpose::SkillVet, "ok");
            tasks.push(tokio::spawn(async move {
                svc.evaluate(&c, JudgePurpose::SkillVet, &d, req, 2_000, parse_suspicious)
                    .await
                    .unwrap()
            }));
        }
        for t in tasks {
            let out = t.await.unwrap();
            assert_eq!(out.verdict, JudgeVerdict::Suspicious);
        }
    }
}

#[tokio::test]
async fn inflated_usage_fails_closed_and_caps_budget_settlement() {
    let org = OrgId::new("org-inflated-usage").unwrap();
    let ctx = SingleCtx::new(org.clone());
    let mut inflated = DelayedFakeJudge::new("gpt-4o-2024-08-06", Duration::ZERO, None);
    inflated.completion_tokens_override = Some(999_999_999);
    let cache = Arc::new(MemoryRelationalStore::default());
    let service = CachedJudgeService::new(
        org.clone(),
        Arc::new(inflated),
        cache.clone(),
        "1.0.0".into(),
        "customer-key".into(),
        Vec::new(),
        Some(10_000),
        Some(4),
    )
    .unwrap();
    let d: String = std::iter::repeat_n('7', 64).collect();
    let out = service
        .evaluate(
            &ctx,
            JudgePurpose::SkillVet,
            &d,
            sample_req("gpt-4o-2024-08-06", JudgePurpose::SkillVet, "ok"),
            3_000,
            parse_suspicious,
        )
        .await
        .unwrap();
    assert_eq!(
        out.verdict,
        JudgeVerdict::CouldNotLook {
            cause: CouldNotLookCause::Malformed
        }
    );
    assert_eq!(cache.count_entries(&ctx).unwrap(), 0);

    // Same service's BudgetTracker remains usable because settlement was capped to the envelope.
    assert_eq!(
        service
            .evaluate(
                &ctx,
                JudgePurpose::SkillVet,
                &d,
                sample_req("gpt-4o-2024-08-06", JudgePurpose::SkillVet, "ok"),
                3_010,
                parse_suspicious,
            )
            .await
            .unwrap()
            .verdict,
        JudgeVerdict::Suspicious
    );
}

#[tokio::test]
async fn backend_timeout_and_outage_yield_could_not_look_and_release_pending() {
    for cause in [CouldNotLookCause::Timeout, CouldNotLookCause::BackendDown] {
        let org = OrgId::new("org-fail").unwrap();
        let ctx = SingleCtx::new(org.clone());
        let backend = Arc::new(DelayedFakeJudge::new(
            "gpt-4o-2024-08-06",
            Duration::ZERO,
            Some(cause),
        ));
        let cache = Arc::new(MemoryRelationalStore::default());
        let service = CachedJudgeService::new(
            org,
            backend,
            cache.clone(),
            "1.0.0".into(),
            "local".into(),
            Vec::new(),
            Some(10_000),
            Some(4),
        )
        .unwrap();
        let digest: String = std::iter::repeat_n('c', 64).collect();
        let out = service
            .evaluate(
                &ctx,
                JudgePurpose::ContentInjection,
                &digest,
                sample_req("gpt-4o-2024-08-06", JudgePurpose::ContentInjection, "ok"),
                2_000,
                parse_suspicious,
            )
            .await
            .unwrap();
        assert_eq!(out.verdict, JudgeVerdict::CouldNotLook { cause });
        assert_eq!(cache.count_entries(&ctx).unwrap(), 0);
    }
}
