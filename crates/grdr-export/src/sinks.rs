// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::{OnceLock, mpsc};

use grdr_crypto::SigningKeypair;
use jiff::Timestamp;
use reqwest::Method;
use reqwest::header::{
    AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, RETRY_AFTER,
};
use serde::{Deserialize, Serialize};
use tokio::runtime::{Handle, Runtime, RuntimeFlavor};
use url::Host;

use crate::codecs::{
    StreamExportEnvelope, encode_otlp_logs_protobuf, format_agent365_otlp_payload,
    format_otlp_logs_json, format_splunk_hec_payload, parse_elastic_bulk_errors,
    parse_otlp_partial_success, validate_chronicle_url,
};
use crate::egress::{
    EgressPolicy, ValidatedEgressTarget, build_pinned_http_client, read_bounded_http_body,
    resolve_and_pin_target,
};
use crate::signatures::{
    AwsSigV4Credentials, sign_aws_sigv4_put, sign_standard_webhook_ed25519,
    sign_standard_webhook_hmac,
};
use crate::{ExportError, ExportSink, SignedExportBundle};

type ExportBridgeTx = mpsc::Sender<Box<dyn FnOnce() + Send>>;
static SHARED_EXPORT_RT: OnceLock<Result<Runtime, String>> = OnceLock::new();
static CURRENT_THREAD_BRIDGE: OnceLock<Result<ExportBridgeTx, String>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum DeliveryOutcome {
    Delivered {
        http_status: u16,
        bytes_sent: usize,
    },
    RetryableFailure {
        http_status: u16,
        retry_after_secs: Option<u64>,
        reason: String,
    },
    DeadLetter {
        http_status: u16,
        reason: String,
    },
    PartialSuccessRejected {
        rejected_count: u64,
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtlpWireFormat {
    Json,
    Protobuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpExportConfig {
    pub endpoint_url: String,
    pub egress: EgressPolicy,
    pub extra_headers: BTreeMap<String, String>,
}

#[derive(Clone)]
pub struct LiveWebhookSink {
    pub sink_id: String,
    pub endpoint_url: String,
    pub egress: EgressPolicy,
    pub signing_key: SigningKeypair,
}

struct HttpRawResponse {
    http_status: u16,
    retry_after_secs: Option<u64>,
    bytes_sent: usize,
    body_text: String,
}

impl std::fmt::Debug for LiveWebhookSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveWebhookSink")
            .field("sink_id", &self.sink_id)
            .field("endpoint_url", &self.endpoint_url)
            .field("egress", &self.egress)
            .field("signing_key_id", &self.signing_key.key_id())
            .finish()
    }
}

pub async fn deliver_http_post(
    cfg: &HttpExportConfig,
    content_type: &str,
    body: Vec<u8>,
) -> Result<DeliveryOutcome, ExportError> {
    let raw = execute_pinned_request(
        &cfg.endpoint_url,
        &cfg.egress,
        Method::POST,
        content_type,
        &cfg.extra_headers,
        body,
    )
    .await?;
    Ok(classify_http_status(&raw))
}

pub async fn deliver_webhook_ed25519(
    cfg: &HttpExportConfig,
    dedup_key: &str,
    body_json: &str,
    keypair: &SigningKeypair,
    now_secs: i64,
) -> Result<DeliveryOutcome, ExportError> {
    let hdr = sign_standard_webhook_ed25519(dedup_key, now_secs, body_json, keypair)?;
    let mut signed_cfg = cfg.clone();
    signed_cfg
        .extra_headers
        .insert("webhook-id".to_owned(), hdr.webhook_id);
    signed_cfg.extra_headers.insert(
        "webhook-timestamp".to_owned(),
        hdr.webhook_timestamp.to_string(),
    );
    signed_cfg
        .extra_headers
        .insert("webhook-signature".to_owned(), hdr.webhook_signature);
    deliver_http_post(
        &signed_cfg,
        "application/json",
        body_json.as_bytes().to_vec(),
    )
    .await
}

pub async fn deliver_webhook_hmac(
    cfg: &HttpExportConfig,
    dedup_key: &str,
    body_json: &str,
    secret_key: &[u8],
    now_secs: i64,
) -> Result<DeliveryOutcome, ExportError> {
    let hdr = sign_standard_webhook_hmac(dedup_key, now_secs, body_json, secret_key)?;
    let mut signed_cfg = cfg.clone();
    signed_cfg
        .extra_headers
        .insert("webhook-id".to_owned(), hdr.webhook_id);
    signed_cfg.extra_headers.insert(
        "webhook-timestamp".to_owned(),
        hdr.webhook_timestamp.to_string(),
    );
    signed_cfg
        .extra_headers
        .insert("webhook-signature".to_owned(), hdr.webhook_signature);
    deliver_http_post(
        &signed_cfg,
        "application/json",
        body_json.as_bytes().to_vec(),
    )
    .await
}

pub async fn deliver_splunk_hec(
    cfg: &HttpExportConfig,
    hec_token: &str,
    index: &str,
    envelopes: &[StreamExportEnvelope],
) -> Result<DeliveryOutcome, ExportError> {
    let payload = format_splunk_hec_payload(envelopes, index)?;
    let mut authed = cfg.clone();
    strip_auth_headers(&mut authed.extra_headers);
    authed.extra_headers.insert(
        AUTHORIZATION.as_str().to_owned(),
        format!("Splunk {hec_token}"),
    );
    deliver_http_post(&authed, "application/json", payload.into_bytes()).await
}

pub async fn deliver_otlp_http(
    cfg: &HttpExportConfig,
    wire: OtlpWireFormat,
    envelopes: &[StreamExportEnvelope],
) -> Result<DeliveryOutcome, ExportError> {
    let (content_type, bytes) = match wire {
        OtlpWireFormat::Json => {
            let val = format_otlp_logs_json(envelopes, None);
            let body =
                serde_json::to_vec(&val).map_err(|e| ExportError::Serialization(e.to_string()))?;
            ("application/json", body)
        }
        OtlpWireFormat::Protobuf => (
            "application/x-protobuf",
            encode_otlp_logs_protobuf(envelopes),
        ),
    };
    let raw = execute_pinned_request(
        &cfg.endpoint_url,
        &cfg.egress,
        Method::POST,
        content_type,
        &cfg.extra_headers,
        bytes,
    )
    .await?;
    Ok(classify_otlp_response(&raw))
}

pub async fn deliver_agent365_otlp(
    cfg: &HttpExportConfig,
    app_id: &str,
    bearer_token: &str,
    envelopes: &[StreamExportEnvelope],
) -> Result<DeliveryOutcome, ExportError> {
    let body = format_agent365_otlp_payload(envelopes, app_id)?;
    let mut authed = cfg.clone();
    strip_auth_headers(&mut authed.extra_headers);
    authed
        .extra_headers
        .insert("authorization".to_owned(), format!("Bearer {bearer_token}"));
    let raw = execute_pinned_request(
        &authed.endpoint_url,
        &authed.egress,
        Method::POST,
        "application/json",
        &authed.extra_headers,
        body.into_bytes(),
    )
    .await?;
    Ok(classify_otlp_response(&raw))
}

pub async fn deliver_chronicle_udm(
    cfg: &HttpExportConfig,
    bearer_token: &str,
    body_json: &str,
) -> Result<DeliveryOutcome, ExportError> {
    validate_chronicle_url(&cfg.endpoint_url)?;
    let mut authed = cfg.clone();
    strip_auth_headers(&mut authed.extra_headers);
    authed
        .extra_headers
        .insert("authorization".to_owned(), format!("Bearer {bearer_token}"));
    deliver_http_post(&authed, "application/json", body_json.as_bytes().to_vec()).await
}

pub async fn deliver_elastic_bulk(
    cfg: &HttpExportConfig,
    ndjson_body: &str,
) -> Result<DeliveryOutcome, ExportError> {
    let raw = execute_pinned_request(
        &cfg.endpoint_url,
        &cfg.egress,
        Method::POST,
        "application/x-ndjson",
        &cfg.extra_headers,
        ndjson_body.as_bytes().to_vec(),
    )
    .await?;
    if (200..300).contains(&raw.http_status)
        && let Ok(errs) = parse_elastic_bulk_errors(&raw.body_text)
        && let Some(first) = errs.first()
    {
        return Ok(DeliveryOutcome::PartialSuccessRejected {
            rejected_count: u64::try_from(errs.len()).unwrap_or(1),
            reason: format!("{}: {}", first.item_id, first.reason),
        });
    }
    Ok(classify_http_status(&raw))
}

pub async fn deliver_s3_sigv4_put(
    endpoint_url: &str,
    egress: &EgressPolicy,
    creds: &AwsSigV4Credentials,
    amz_date: &str,
    content_type: &str,
    payload: Vec<u8>,
) -> Result<DeliveryOutcome, ExportError> {
    let target = resolve_and_pin_target(endpoint_url, egress).await?;
    let host_authority = match target.url.host() {
        Some(Host::Ipv6(v6)) => format!("[{v6}]"),
        _ => target.host.clone(),
    };
    let host_header = match target.url.port() {
        Some(p) => format!("{host_authority}:{p}"),
        None => host_authority,
    };
    let signed = sign_aws_sigv4_put(target.url.path(), &host_header, &payload, amz_date, creds)?;
    let raw = execute_resolved_request(target, egress, Method::PUT, content_type, &signed, payload)
        .await?;
    Ok(classify_http_status(&raw))
}

impl ExportSink for LiveWebhookSink {
    fn sink_name(&self) -> &'static str {
        "live-webhook-export-sink"
    }

    fn emit_bundle(&mut self, bundle: &SignedExportBundle) -> Result<(), ExportError> {
        let cfg = HttpExportConfig {
            endpoint_url: self.endpoint_url.clone(),
            egress: self.egress.clone(),
            extra_headers: BTreeMap::new(),
        };
        let body =
            serde_json::to_string(bundle).map_err(|e| ExportError::Serialization(e.to_string()))?;
        let bundle_id = bundle.bundle_id.clone();
        let now_secs = Timestamp::now().as_second();
        let keypair = self.signing_key.clone();

        let outcome = run_blocking_export(async move {
            deliver_webhook_ed25519(&cfg, &bundle_id, &body, &keypair, now_secs).await
        })?;
        match outcome {
            DeliveryOutcome::Delivered { .. } => Ok(()),
            DeliveryOutcome::RetryableFailure { reason, .. }
            | DeliveryOutcome::DeadLetter { reason, .. }
            | DeliveryOutcome::PartialSuccessRejected { reason, .. } => {
                Err(ExportError::SinkUnavailable(reason))
            }
        }
    }
}

async fn execute_pinned_request(
    endpoint_url: &str,
    egress: &EgressPolicy,
    method: Method,
    content_type: &str,
    extra_headers: &BTreeMap<String, String>,
    body: Vec<u8>,
) -> Result<HttpRawResponse, ExportError> {
    let target = resolve_and_pin_target(endpoint_url, egress).await?;
    execute_resolved_request(target, egress, method, content_type, extra_headers, body).await
}

async fn execute_resolved_request(
    target: ValidatedEgressTarget,
    egress: &EgressPolicy,
    method: Method,
    content_type: &str,
    extra_headers: &BTreeMap<String, String>,
    body: Vec<u8>,
) -> Result<HttpRawResponse, ExportError> {
    let client = build_pinned_http_client(&target, egress)?;
    let headers = build_header_map(content_type, extra_headers)?;
    let bytes_sent = body.len();

    let resp = client
        .request(method, target.url)
        .headers(headers)
        .body(body)
        .send()
        .await
        .map_err(|e| ExportError::SinkUnavailable(format!("HTTP request failed: {e}")))?;

    let http_status = resp.status().as_u16();
    let retry_after_secs = resp
        .headers()
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());
    let resp_bytes = read_bounded_http_body(resp, egress.max_response_bytes).await?;
    let body_text = String::from_utf8_lossy(&resp_bytes).into_owned();

    Ok(HttpRawResponse {
        http_status,
        retry_after_secs,
        bytes_sent,
        body_text,
    })
}

fn strip_auth_headers(headers: &mut BTreeMap<String, String>) {
    headers.retain(|k, _| !k.eq_ignore_ascii_case("authorization"));
}

fn run_blocking_export<F, T>(fut: F) -> Result<T, ExportError>
where
    F: Future<Output = Result<T, ExportError>> + Send + 'static,
    T: Send + 'static,
{
    if let Ok(handle) = Handle::try_current() {
        if handle.runtime_flavor() == RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(|| handle.block_on(fut));
        }
        let sender_res = CURRENT_THREAD_BRIDGE.get_or_init(|| {
            let (tx, rx) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
            std::thread::Builder::new()
                .name("grdr-export-sync".to_owned())
                .spawn(move || {
                    for job in rx {
                        job();
                    }
                })
                .map(|_| tx)
                .map_err(|e| format!("shared export worker thread failed: {e}"))
        });
        let sender = sender_res
            .as_ref()
            .map_err(|e| ExportError::SinkUnavailable(e.clone()))?;
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        sender
            .send(Box::new(move || {
                let res = match shared_export_runtime() {
                    Ok(rt) => rt.block_on(fut),
                    Err(e) => Err(e),
                };
                if let Err(err) = done_tx.send(res) {
                    drop(err);
                }
            }))
            .map_err(|_| {
                ExportError::SinkUnavailable("shared export runtime worker stopped".to_owned())
            })?;
        return done_rx.recv().map_err(|_| {
            ExportError::SinkUnavailable("shared export runtime worker aborted".to_owned())
        })?;
    }
    shared_export_runtime()?.block_on(fut)
}

fn shared_export_runtime() -> Result<&'static Runtime, ExportError> {
    let res = SHARED_EXPORT_RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| format!("shared export runtime init failed: {e}"))
    });
    res.as_ref()
        .map_err(|e| ExportError::SinkUnavailable(e.clone()))
}

fn build_header_map(
    content_type: &str,
    extra: &BTreeMap<String, String>,
) -> Result<HeaderMap, ExportError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_str(content_type)
            .map_err(|e| ExportError::Serialization(e.to_string()))?,
    );
    for (k, v) in extra {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| ExportError::Serialization(e.to_string()))?;
        let val =
            HeaderValue::from_str(v).map_err(|e| ExportError::Serialization(e.to_string()))?;
        headers.insert(name, val);
    }
    Ok(headers)
}

fn classify_otlp_response(raw: &HttpRawResponse) -> DeliveryOutcome {
    if raw.http_status == 200
        && let Ok(Some(partial)) = parse_otlp_partial_success(&raw.body_text)
        && partial.rejected_log_records > 0
    {
        return DeliveryOutcome::PartialSuccessRejected {
            rejected_count: partial.rejected_log_records,
            reason: partial.error_message,
        };
    }
    classify_http_status(raw)
}

fn classify_http_status(raw: &HttpRawResponse) -> DeliveryOutcome {
    if (200..300).contains(&raw.http_status) {
        return DeliveryOutcome::Delivered {
            http_status: raw.http_status,
            bytes_sent: raw.bytes_sent,
        };
    }
    let snippet: String = raw.body_text.chars().take(240).collect();
    if raw.http_status == 408 || raw.http_status == 429 || raw.http_status >= 500 {
        return DeliveryOutcome::RetryableFailure {
            http_status: raw.http_status,
            retry_after_secs: raw.retry_after_secs,
            reason: format!("HTTP {}: {snippet}", raw.http_status),
        };
    }
    DeliveryOutcome::DeadLetter {
        http_status: raw.http_status,
        reason: format!("HTTP {}: {snippet}", raw.http_status),
    }
}
