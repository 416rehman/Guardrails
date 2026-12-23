// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Loopback OTLP v1.11.1 telemetry receiver (`R-68`, `EXP-2`) decoding standard
//! protobuf/JSON signals strictly under `ProvenanceSource::Claimed` with pack-driven redaction.

use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;
use url::Url;
use uuid::Uuid;

use grdr_model::{ActionAttempt, ActionClass, ControlPoint, ProvenanceSource};
use grdr_os_clock::{Clock, SystemClock};

use crate::ProxyError;
use crate::egress::{EgressGuardConfig, LoopbackUpstreamPolicy};
use crate::otlp_proto::{parse_otlp_payload, redact_otlp_text, try_otlp_secret_patterns};
use crate::router_otlp::send_sanitized_otlp_event;

pub const MAX_OTLP_BODY_BYTES: usize = 512 * 1024;
pub const MAX_OTLP_SUMMARY_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtlpSignalKind {
    Traces,
    Logs,
    Metrics,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtlpWireFormat {
    Json,
    Protobuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedOtlpEvent {
    pub signal: OtlpSignalKind,
    pub format: OtlpWireFormat,
    pub attempt: ActionAttempt,
    pub sanitized_bytes: usize,
    pub sanitized_otlp_json: Value,
}

#[derive(Debug, Clone)]
pub struct OtlpCollectorConfig {
    pub endpoint_base_url: Url,
    pub egress_config: EgressGuardConfig,
    pub queue_capacity: usize,
}

#[derive(Clone, Debug)]
pub struct OtlpUpstreamShipper {
    sender: mpsc::Sender<SanitizedOtlpEvent>,
    collector_url: String,
}

impl OtlpSignalKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Traces => "traces",
            Self::Logs => "logs",
            Self::Metrics => "metrics",
        }
    }
}

impl OtlpWireFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Protobuf => "protobuf",
        }
    }
}

impl OtlpUpstreamShipper {
    pub fn spawn(config: OtlpCollectorConfig) -> Result<Self, ProxyError> {
        if !config.endpoint_base_url.username().is_empty()
            || config.endpoint_base_url.password().is_some()
            || config.endpoint_base_url.query().is_some()
            || config.endpoint_base_url.fragment().is_some()
        {
            return Err(ProxyError::Sr39Rejected(
                "OTLP collector URL must not contain credentials, query, or fragment".into(),
            ));
        }
        let scheme = config.endpoint_base_url.scheme();
        let raw_host = config
            .endpoint_base_url
            .host_str()
            .ok_or_else(|| ProxyError::Sr39Rejected("OTLP collector missing host".into()))?;
        let host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host)
            .to_owned();
        let allow_loopback_http = config.egress_config.loopback_policy
            == LoopbackUpstreamPolicy::AllowExplicitLoopbackUpstreams
            && (host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost"));
        if scheme != "https" && !(scheme == "http" && allow_loopback_http) {
            return Err(ProxyError::Sr39Rejected(format!(
                "OTLP collector requires HTTPS (got scheme `{scheme}`)"
            )));
        }
        let port = config
            .endpoint_base_url
            .port_or_known_default()
            .ok_or_else(|| ProxyError::Sr39Rejected("OTLP collector missing port".into()))?;
        let base_str = config
            .endpoint_base_url
            .as_str()
            .trim_end_matches('/')
            .to_owned();
        let (tx, mut rx) = mpsc::channel::<SanitizedOtlpEvent>(config.queue_capacity.max(16));
        let egress_cfg = config.egress_config;
        let collector_label = base_str.clone();

        tokio::spawn(async move {
            while let Some(event) = rx.recv().await {
                if let Err(err) =
                    send_sanitized_otlp_event(&base_str, &host, port, &egress_cfg, &event).await
                {
                    tracing::warn!(error = %err, "OTLP upstream collector export failed");
                }
            }
        });

        Ok(Self {
            sender: tx,
            collector_url: collector_label,
        })
    }

    #[must_use]
    pub fn collector_url(&self) -> &str {
        &self.collector_url
    }

    pub fn try_enqueue(&self, event: SanitizedOtlpEvent) -> bool {
        self.sender.try_send(event).is_ok()
    }
}

pub fn ingest_otlp_payload(
    headers: &HeaderMap,
    signal: OtlpSignalKind,
    body: &[u8],
) -> Result<SanitizedOtlpEvent, ProxyError> {
    if headers.contains_key("origin") {
        return Err(ProxyError::Sr39Rejected(
            "Origin header rejected on loopback OTLP listener".into(),
        ));
    }
    if body.is_empty() || body.len() > MAX_OTLP_BODY_BYTES {
        return Err(ProxyError::Sr39Rejected(format!(
            "OTLP body length {} out of allowed bounds",
            body.len()
        )));
    }

    let ctype = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ProxyError::Sr39Rejected("OTLP requires Content-Type header".into()))?
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let format = match ctype.as_str() {
        "application/json" => OtlpWireFormat::Json,
        "application/x-protobuf" | "application/protobuf" => OtlpWireFormat::Protobuf,
        other => {
            return Err(ProxyError::Sr39Rejected(format!(
                "unsupported OTLP Content-Type `{other}`"
            )));
        }
    };

    let decoded = parse_otlp_payload(signal, format, body)?;
    let now = SystemClock::new()
        .now_wall()
        .map_err(|e| ProxyError::Transport(format!("wall clock unavailable: {e}")))?;

    let attempt = ActionAttempt {
        id: format!("att_{}", Uuid::now_v7().simple()),
        session_id: decoded.session_id,
        device_id: "dev-local".into(),
        device_name: "local-host".into(),
        agent_name: decoded.agent_name,
        action_class: ActionClass::DataFlow,
        control_point: ControlPoint::Connector,
        target: format!("otlp://{}/{}", signal.as_str(), format.as_str()),
        summary: decoded.summary,
        timestamp: now,
        provenance: ProvenanceSource::Claimed,
        ..Default::default()
    };

    Ok(SanitizedOtlpEvent {
        signal,
        format,
        attempt,
        sanitized_bytes: body.len(),
        sanitized_otlp_json: decoded.sanitized_otlp_json,
    })
}

pub fn redact_secret_tokens(input: &str) -> Result<String, ProxyError> {
    Ok(redact_otlp_text(input, try_otlp_secret_patterns()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::otlp_json::{OtlpExportOutcome, parse_otlp_partial_success};
    use crate::otlp_proto::OtlpSecretPatternsManifest;
    use crate::otlp_redact::redact_otlp_attr_key;
    use crate::otlp_wire::{
        AnyValue, Exemplar, ExponentialHistogramDataPoint, ExponentialHistogramDataPoints,
        ExportLogsServiceRequest, ExportMetricsServiceRequest, ExportTraceServiceRequest,
        InstrumentationScope, KeyValue, KeyValueList, LogRecord, Metric, MetricDataPoints,
        MetricNumberPoint, Resource, ResourceLogs, ResourceMetrics, ResourceSpans, ScopeLogs,
        ScopeMetrics, ScopeSpans, Span, SpanEvent, SpanLink, SummaryDataPoint, SummaryDataPoints,
        any_value,
    };
    use axum::http::{HeaderName, HeaderValue};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use prost::Message;

    fn pb_headers() -> HeaderMap {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/x-protobuf"),
        );
        hdrs
    }

    fn kv_str(k: &str, v: &str) -> KeyValue {
        KeyValue {
            key: k.into(),
            value: Some(AnyValue {
                value: Some(any_value::Value::StringValue(v.into())),
            }),
        }
    }

    #[test]
    fn decodes_otlp_v1_protobuf_traces_logs_and_metrics_with_pack_redaction() {
        let hdrs = pb_headers();
        let traces = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![
                        kv_str("session.id", "sess-pb-1"),
                        kv_str("gen_ai.agent.name", "claude"),
                    ],
                }),
                scope_spans: vec![ScopeSpans {
                    scope: Some(InstrumentationScope {
                        name: "agent".into(),
                        version: "1.0".into(),
                        attributes: vec![],
                    }),
                    spans: vec![Span {
                        trace_id: vec![1; 16],
                        span_id: vec![2; 8],
                        name: "llm.request sk-ant-api03-secretsecretsecret99999999".into(),
                        attributes: vec![kv_str("api_key", "raw-key-abc")],
                        events: vec![],
                        links: vec![],
                    }],
                }],
                schema_url: String::new(),
            }],
        };
        let trace_ev =
            ingest_otlp_payload(&hdrs, OtlpSignalKind::Traces, &traces.encode_to_vec()).unwrap();
        assert_eq!(trace_ev.attempt.session_id, "sess-pb-1");
        assert_eq!(trace_ev.attempt.agent_name, "claude");
        assert_eq!(trace_ev.attempt.control_point, ControlPoint::Connector);
        assert_eq!(trace_ev.attempt.provenance, ProvenanceSource::Claimed);
        assert!(
            !trace_ev
                .attempt
                .summary
                .contains("sk-ant-api03-secretsecretsecret99999999")
        );
        assert!(!trace_ev.attempt.summary.contains("raw-key-abc"));
        assert!(trace_ev.sanitized_otlp_json.get("resourceSpans").is_some());

        let logs = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: vec![kv_str("grdr.session_id", "sess-pb-2")],
                }),
                scope_logs: vec![ScopeLogs {
                    scope: None,
                    log_records: vec![LogRecord {
                        body: Some(AnyValue {
                            value: Some(any_value::Value::StringValue(
                                "token ghp_supersecretvalue123456789".into(),
                            )),
                        }),
                        ..Default::default()
                    }],
                }],
                schema_url: String::new(),
            }],
        };
        let log_ev =
            ingest_otlp_payload(&hdrs, OtlpSignalKind::Logs, &logs.encode_to_vec()).unwrap();
        assert_eq!(log_ev.attempt.session_id, "sess-pb-2");
        assert!(
            !log_ev
                .attempt
                .summary
                .contains("ghp_supersecretvalue123456789")
        );

        let metrics = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: vec![kv_str("service.name", "codex-metrics")],
                }),
                scope_metrics: vec![ScopeMetrics {
                    scope: None,
                    metrics: vec![Metric {
                        name: "gen_ai.client.token.usage".into(),
                        gauge: Some(MetricDataPoints {
                            data_points: vec![MetricNumberPoint {
                                exemplars: vec![],
                                attributes: vec![kv_str("authorization", "Bearer leak123")],
                            }],
                        }),
                        ..Default::default()
                    }],
                }],
                schema_url: String::new(),
            }],
        };
        let met_ev =
            ingest_otlp_payload(&hdrs, OtlpSignalKind::Metrics, &metrics.encode_to_vec()).unwrap();
        assert_eq!(met_ev.attempt.agent_name, "codex-metrics");
        assert!(!met_ev.attempt.summary.contains("leak123"));
        assert!(met_ev.sanitized_otlp_json.get("resourceMetrics").is_some());
    }

    #[test]
    fn rejects_nonstandard_3field_otlp_json_and_handles_partial_success() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );
        let legacy = br#"{"session_id":"s","agent_name":"a","summary":"hello"}"#;
        assert!(ingest_otlp_payload(&hdrs, OtlpSignalKind::Logs, legacy).is_err());

        let partial = br#"{"partialSuccess":{"rejectedLogRecords":2,"errorMessage":"drop invalid timestamp"}}"#;
        match parse_otlp_partial_success(partial) {
            OtlpExportOutcome::PartialSuccessNonRetryable(rep) => {
                assert_eq!(rep.rejected_items, 2);
                assert!(rep.error_message.contains("drop invalid timestamp"));
            }
            OtlpExportOutcome::Accepted => panic!("expected partialSuccess report"),
        }
        assert_eq!(
            parse_otlp_partial_success(b"{}"),
            OtlpExportOutcome::Accepted
        );
    }

    #[test]
    fn secret_names_and_shapes_come_from_the_shared_lists_not_the_local_manifest() {
        let local: serde_json::Value =
            serde_json::from_str(include_str!("../manifests/otlp_secret_patterns.json")).unwrap();
        for key in ["secret_prefixes", "secret_key_names", "auth_scheme_tokens"] {
            assert!(local.get(key).is_none(), "{key} is a shared pack list now");
        }
        let aws_key = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
        let scrubbed =
            redact_secret_tokens(&format!("id={aws_key} tok=ghs_abcdefghijklmnopqrstuvwxyz"))
                .unwrap();
        assert!(!scrubbed.contains(&aws_key));
        assert!(!scrubbed.contains("ghs_abcdefghijklmnopqrstuvwxyz"));
    }

    #[test]
    fn token_shapes_the_proxy_used_to_list_are_redacted_by_the_shared_recognisers() {
        let pypi = format!("pypi-{}", "AgEIcHlwaS5vcmc".repeat(4));
        for secret in [
            "grdr_wk_Zm9vYmFyYmF6cXV4",
            "grdr_ph_Zm9vYmFyYmF6cXV4",
            "ya29.a0AfH6SMBxExampleOAuthAccessToken",
            pypi.as_str(),
        ] {
            for text in [
                format!("tok={secret}"),
                format!("see {secret} here"),
                format!("?sig={secret}&safe=ok"),
            ] {
                let scrubbed = redact_secret_tokens(&text).unwrap();
                assert!(
                    !scrubbed.contains(secret),
                    "a token shape survived redaction in a {}-byte text",
                    text.len()
                );
            }
        }
    }

    #[test]
    fn names_and_schemes_of_the_shared_marker_list_drive_attribute_redaction() {
        let hdrs = pb_headers();
        let logs = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: vec![
                        kv_str("dd-api-key", "rawvalue-dd-1"),
                        kv_str("authorization", "Splunk rawvalue-splunk-2"),
                    ],
                }),
                scope_logs: vec![],
                schema_url: String::new(),
            }],
        };
        let ev = ingest_otlp_payload(&hdrs, OtlpSignalKind::Logs, &logs.encode_to_vec()).unwrap();
        for raw in ["rawvalue-dd-1", "rawvalue-splunk-2"] {
            assert!(!ev.attempt.summary.contains(raw), "{raw}");
        }
        let text = redact_secret_tokens("authorization: token opaquevalue99").unwrap();
        assert!(!text.contains("opaquevalue99"));
    }

    #[test]
    fn an_unavailable_secret_list_hides_every_value() {
        let cfg = OtlpSecretPatternsManifest {
            redacted_marker: "[REDACTED_TOKEN]".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            redact_otlp_text("plain harmless text", &cfg),
            "[REDACTED_TOKEN]"
        );
        assert!(cfg.is_secret_key("service.name"));
        assert_eq!(
            redact_otlp_attr_key("service.name", &cfg),
            "[REDACTED_TOKEN]"
        );
    }

    #[test]
    fn redacts_marker_spoof_query_secrets_keys_bytes_kvlist_links_and_exemplars() {
        let scrubbed_spoof =
            redact_secret_tokens("[REDACTED]_sk-ant-api03-secret1234567890123456789]")
                .expect("embedded OTLP patterns parse");
        assert!(
            !scrubbed_spoof.contains("sk-ant-api03-secret1234567890123456789"),
            "spoofed [REDACTED prefix must not bypass redaction: {scrubbed_spoof}"
        );

        let scrubbed_url = redact_secret_tokens(
            "https://u:p@api.example.com/v1/chat?api_key=rawval99&sig=ghp_secretabc123456789012345&safe=ok",
        )
        .expect("embedded OTLP patterns parse");
        assert!(!scrubbed_url.contains("u:p"));
        assert!(!scrubbed_url.contains("rawval99"));
        assert!(!scrubbed_url.contains("ghp_secretabc123456789012345"));
        assert!(scrubbed_url.contains("safe=ok"));

        let hdrs = pb_headers();
        let nested_kv = AnyValue {
            value: Some(any_value::Value::KvlistValue(KeyValueList {
                values: vec![kv_str("token", "nested-secret-xyz")],
            })),
        };
        let secret_bytes = AnyValue {
            value: Some(any_value::Value::BytesValue(
                b"Bearer ghp_bytesecret888123456789012".to_vec(),
            )),
        };
        let traces = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![
                        kv_str("session.id", "sess-pb-adv"),
                        kv_str("bearer sk-ant-api03-inkey1234567890123456789", "ok"),
                    ],
                }),
                scope_spans: vec![ScopeSpans {
                    scope: Some(InstrumentationScope {
                        name: "scope sk-proj-scope1234567890123456789".into(),
                        version: "1.0".into(),
                        attributes: vec![KeyValue {
                            key: "meta".into(),
                            value: Some(nested_kv.clone()),
                        }],
                    }),
                    spans: vec![Span {
                        trace_id: vec![3; 16],
                        span_id: vec![4; 8],
                        name: "span".into(),
                        attributes: vec![KeyValue {
                            key: "blob".into(),
                            value: Some(secret_bytes),
                        }],
                        events: vec![SpanEvent {
                            name: "evt ghp_evsecret1234567890123456789".into(),
                            attributes: vec![kv_str("authorization", "Bearer ev-auth-1")],
                        }],
                        links: vec![SpanLink {
                            trace_id: vec![5; 16],
                            span_id: vec![6; 8],
                            attributes: vec![kv_str("note", "sk-live-linksecret7712345678901234")],
                        }],
                    }],
                }],
                schema_url: "https://user:pass@schema.example/v1?api_key=qsecret".into(),
            }],
        };
        let trace_ev =
            ingest_otlp_payload(&hdrs, OtlpSignalKind::Traces, &traces.encode_to_vec()).unwrap();
        let trace_str = trace_ev.sanitized_otlp_json.to_string();
        for forbidden in [
            "sk-ant-api03-inkey1234567890123456789",
            "sk-proj-scope1234567890123456789",
            "nested-secret-xyz",
            "ghp_bytesecret888123456789012",
            "ghp_evsecret1234567890123456789",
            "ev-auth-1",
            "sk-live-linksecret7712345678901234",
            "qsecret",
            "user:pass",
        ] {
            assert!(
                !trace_str.contains(forbidden),
                "trace JSON leaked `{forbidden}`: {trace_str}"
            );
            assert!(
                !trace_ev.attempt.summary.contains(forbidden),
                "trace summary leaked `{forbidden}`: {}",
                trace_ev.attempt.summary
            );
        }

        let metrics = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: None,
                scope_metrics: vec![ScopeMetrics {
                    scope: None,
                    metrics: vec![Metric {
                        name: "m".into(),
                        exponential_histogram: Some(ExponentialHistogramDataPoints {
                            data_points: vec![ExponentialHistogramDataPoint {
                                attributes: vec![kv_str("note", "ghp_ehattr1234567890123456789")],
                                exemplars: vec![Exemplar {
                                    filtered_attributes: vec![kv_str(
                                        "x",
                                        "sk-ant-api03-exemplar9123456789012345",
                                    )],
                                }],
                            }],
                        }),
                        summary: Some(SummaryDataPoints {
                            data_points: vec![SummaryDataPoint {
                                attributes: vec![kv_str(
                                    "note",
                                    "github_pat_sum1234567890123456789",
                                )],
                            }],
                        }),
                        ..Default::default()
                    }],
                }],
                schema_url: String::new(),
            }],
        };
        let met_ev =
            ingest_otlp_payload(&hdrs, OtlpSignalKind::Metrics, &metrics.encode_to_vec()).unwrap();
        let met_str = met_ev.sanitized_otlp_json.to_string();
        for forbidden in [
            "ghp_ehattr1234567890123456789",
            "sk-ant-api03-exemplar9123456789012345",
            "github_pat_sum1234567890123456789",
        ] {
            assert!(
                !met_str.contains(forbidden),
                "metric JSON leaked `{forbidden}`"
            );
        }

        let mut json_hdrs = HeaderMap::new();
        json_hdrs.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );
        let b64_secret = BASE64_STANDARD.encode(b"token=sk-ant-api03-b64secret1234567890123456");
        let json_payload = serde_json::json!({
            "resourceLogs": [{
                "scopeLogs": [{
                    "scope": { "name": "s", "attributes": [{ "key": "secret_k", "value": { "bytesValue": b64_secret } }] },
                    "logRecords": [{
                        "body": { "kvlistValue": { "values": [{ "key": "bearer ghp_keysecret1234567890123456789", "value": { "stringValue": "ok" } }] } },
                        "attributes": [{ "key": "payload", "value": { "bytesValue": BASE64_STANDARD.encode(b"Authorization: Bearer tok999") } }]
                    }]
                }]
            }]
        });
        let json_bytes = serde_json::to_vec(&json_payload).unwrap();
        let log_ev = ingest_otlp_payload(&json_hdrs, OtlpSignalKind::Logs, &json_bytes).unwrap();
        let log_str = log_ev.sanitized_otlp_json.to_string();
        assert!(!log_str.contains(&b64_secret));
        assert!(!log_str.contains("ghp_keysecret1234567890123456789"));
        assert!(!log_str.contains("tok999"));
        assert!(!log_str.contains(&BASE64_STANDARD.encode(b"Authorization: Bearer tok999")));
    }

    #[test]
    fn rejects_excessive_protobuf_anyvalue_depth_fail_closed() {
        let mut node = AnyValue {
            value: Some(any_value::Value::StringValue("leaf".into())),
        };
        for _ in 0..70 {
            node = AnyValue {
                value: Some(any_value::Value::ArrayValue(crate::otlp_wire::ArrayValue {
                    values: vec![node],
                })),
            };
        }
        let logs = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: None,
                scope_logs: vec![ScopeLogs {
                    scope: None,
                    log_records: vec![LogRecord {
                        body: Some(node),
                        ..Default::default()
                    }],
                }],
                schema_url: String::new(),
            }],
        };
        let err = ingest_otlp_payload(&pb_headers(), OtlpSignalKind::Logs, &logs.encode_to_vec())
            .expect_err("deeply nested OTLP protobuf must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("depth") || msg.contains("recursion limit"),
            "unexpected depth error: {msg}"
        );

        let mut json_val = serde_json::json!({ "stringValue": "leaf" });
        for _ in 0..70 {
            json_val = serde_json::json!({ "arrayValue": { "values": [json_val] } });
        }
        let deep_json = serde_json::json!({
            "resourceLogs": [{
                "scopeLogs": [{
                    "logRecords": [{ "body": json_val }]
                }]
            }]
        });
        let mut json_hdrs = HeaderMap::new();
        json_hdrs.insert(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("application/json"),
        );
        let json_err = ingest_otlp_payload(
            &json_hdrs,
            OtlpSignalKind::Logs,
            deep_json.to_string().as_bytes(),
        )
        .expect_err("deeply nested OTLP JSON must fail closed");
        assert!(json_err.to_string().contains("depth"));

        let rel_json = serde_json::json!({
            "resourceLogs": [{
                "scopeLogs": [{
                    "logRecords": [{
                        "body": { "stringValue": "/v1/chat?api_key=rawval99&model=gpt-4#access_token=frag99" }
                    }]
                }]
            }]
        });
        let rel_ev = ingest_otlp_payload(
            &json_hdrs,
            OtlpSignalKind::Logs,
            rel_json.to_string().as_bytes(),
        )
        .unwrap();
        let rel_str = rel_ev.sanitized_otlp_json.to_string();
        assert!(
            !rel_str.contains("rawval99"),
            "relative URL query leaked: {rel_str}"
        );
        assert!(
            !rel_str.contains("frag99"),
            "relative URL fragment leaked: {rel_str}"
        );
        assert!(
            rel_str.contains("model=gpt-4"),
            "safe query parameter should remain: {rel_str}"
        );
    }
}
