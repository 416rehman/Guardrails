// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::SigningKeypair;
use grdr_egress::{
    DeliveryOutcome, EgressPolicy, HttpRequest, HttpResponse, pin_url, send, send_pinned,
};
use serde::{Deserialize, Serialize};
use url::Host;

use crate::ExportError;
use crate::codecs::{
    StreamExportEnvelope, encode_otlp_logs_protobuf, format_agent365_otlp_payload,
    format_otlp_logs_json, format_splunk_hec_payload, parse_elastic_bulk_errors,
    parse_otlp_partial_success, validate_chronicle_url,
};
use crate::signatures::{
    AwsSigV4Credentials, WebhookSigningKey, sign_aws_sigv4_put, sign_standard_webhook,
};

const SPLUNK_CHANNEL: &str = "x-splunk-request-channel";
const SPLUNK_ACK_PATH: &str = "/services/collector/ack";
const POST: &str = "POST";
const PUT: &str = "PUT";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OtlpWireFormat {
    Json,
    Protobuf,
}

/// How a sink's answer is read after the HTTP status: which bodies carry rejected records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseClass {
    HttpStatus,
    OtlpPartialSuccess,
    ElasticBulkItems,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpExportConfig {
    pub endpoint_url: String,
    pub egress: EgressPolicy,
    pub extra_headers: BTreeMap<String, String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SplunkSubmission {
    AwaitingAck { ack_id: u64, bytes_sent: usize },
    Outcome(DeliveryOutcome),
}

struct Exchange {
    bytes_sent: usize,
    resp: HttpResponse,
}

pub async fn deliver_http_post(
    cfg: &HttpExportConfig,
    content_type: &str,
    body: Vec<u8>,
) -> Result<DeliveryOutcome, ExportError> {
    let ex = post(cfg, content_type, body).await?;
    Ok(DeliveryOutcome::from_http(&ex.resp, ex.bytes_sent))
}

/// Posts `body` and reads the answer by `class`.
pub async fn deliver_classified(
    cfg: &HttpExportConfig,
    content_type: &str,
    body: Vec<u8>,
    class: ResponseClass,
) -> Result<DeliveryOutcome, ExportError> {
    let ex = post(cfg, content_type, body).await?;
    Ok(match class {
        ResponseClass::HttpStatus => DeliveryOutcome::from_http(&ex.resp, ex.bytes_sent),
        ResponseClass::OtlpPartialSuccess => classify_otlp_response(&ex),
        ResponseClass::ElasticBulkItems => classify_elastic_response(&ex),
    })
}

/// Signs `body_json` as a Standard Webhooks message with every key in `keys` (two during a
/// rotation overlap) and posts it.
pub async fn deliver_webhook_signed(
    cfg: &HttpExportConfig,
    message_id: &str,
    body_json: &str,
    keys: &[WebhookSigningKey<'_>],
    now_secs: i64,
) -> Result<DeliveryOutcome, ExportError> {
    let body = body_json.as_bytes();
    let headers = sign_standard_webhook(message_id, now_secs, body, keys)?.into_http_headers();
    let mut signed_cfg = cfg.clone();
    signed_cfg
        .extra_headers
        .retain(|name, _| !headers.keys().any(|key| name.eq_ignore_ascii_case(key)));
    signed_cfg.extra_headers.extend(headers);
    deliver_http_post(&signed_cfg, "application/json", body.to_vec()).await
}

pub async fn deliver_webhook_ed25519(
    cfg: &HttpExportConfig,
    dedup_key: &str,
    body_json: &str,
    keypair: &SigningKeypair,
    now_secs: i64,
) -> Result<DeliveryOutcome, ExportError> {
    deliver_webhook(
        cfg,
        dedup_key,
        body_json,
        WebhookSigningKey::Ed25519(keypair),
        now_secs,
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
    deliver_webhook(
        cfg,
        dedup_key,
        body_json,
        WebhookSigningKey::HmacSha256(secret_key),
        now_secs,
    )
    .await
}

async fn deliver_webhook(
    cfg: &HttpExportConfig,
    dedup_key: &str,
    body_json: &str,
    key: WebhookSigningKey<'_>,
    now_secs: i64,
) -> Result<DeliveryOutcome, ExportError> {
    deliver_webhook_signed(cfg, dedup_key, body_json, &[key], now_secs).await
}

pub async fn deliver_splunk_hec(
    cfg: &HttpExportConfig,
    hec_token: &str,
    index: &str,
    envelopes: &[StreamExportEnvelope],
) -> Result<DeliveryOutcome, ExportError> {
    let payload = format_splunk_hec_payload(envelopes, index)?;
    let authed = splunk_config(cfg, hec_token, None);
    deliver_http_post(&authed, "application/json", payload.into_bytes()).await
}

pub async fn submit_splunk_hec_ack(
    cfg: &HttpExportConfig,
    hec_token: &str,
    index: &str,
    channel: &str,
    envelopes: &[StreamExportEnvelope],
) -> Result<SplunkSubmission, ExportError> {
    let payload = format_splunk_hec_payload(envelopes, index)?;
    let ex = post(
        &splunk_config(cfg, hec_token, Some(channel)),
        "application/json",
        payload.into_bytes(),
    )
    .await?;
    if !(200..300).contains(&ex.resp.http_status) {
        return Ok(SplunkSubmission::Outcome(DeliveryOutcome::from_http(
            &ex.resp,
            ex.bytes_sent,
        )));
    }
    let body: serde_json::Value = serde_json::from_slice(&ex.resp.body).map_err(|_| {
        ExportError::Transient("Splunk HEC returned an invalid acknowledgement response".into())
    })?;
    let ack_id = body
        .get("ackId")
        .and_then(|id| id.as_u64().or_else(|| id.as_str()?.parse().ok()))
        .filter(|_| body.get("code").and_then(serde_json::Value::as_i64) == Some(0))
        .ok_or_else(|| {
            ExportError::Transient("Splunk HEC did not accept the batch for acknowledgement".into())
        })?;
    Ok(SplunkSubmission::AwaitingAck {
        ack_id,
        bytes_sent: ex.bytes_sent,
    })
}

pub async fn poll_splunk_hec_ack(
    cfg: &HttpExportConfig,
    hec_token: &str,
    channel: &str,
    ack_id: u64,
) -> Result<bool, ExportError> {
    let mut url = url::Url::parse(&cfg.endpoint_url)
        .map_err(|_| ExportError::SinkUnavailable("Invalid Splunk HEC endpoint".into()))?;
    url.set_path(SPLUNK_ACK_PATH);
    url.set_query(None);
    url.set_fragment(None);
    let mut authed = splunk_config(cfg, hec_token, Some(channel));
    authed.endpoint_url = url.into();
    let payload = serde_json::json!({ "acks": [ack_id] });
    let ex = post(
        &authed,
        "application/json",
        payload.to_string().into_bytes(),
    )
    .await?;
    if !(200..300).contains(&ex.resp.http_status) {
        return Err(ExportError::Transient(
            "Splunk HEC acknowledgement poll was unsuccessful".into(),
        ));
    }
    let body: serde_json::Value = serde_json::from_slice(&ex.resp.body).map_err(|_| {
        ExportError::Transient("Splunk HEC returned an invalid acknowledgement response".into())
    })?;
    Ok(body
        .get("acks")
        .and_then(|acks| acks.get(ack_id.to_string()))
        .and_then(serde_json::Value::as_bool)
        == Some(true))
}

fn splunk_config(
    cfg: &HttpExportConfig,
    hec_token: &str,
    channel: Option<&str>,
) -> HttpExportConfig {
    let mut authed = cfg.clone();
    strip_auth_headers(&mut authed.extra_headers);
    authed
        .extra_headers
        .retain(|key, _| !key.eq_ignore_ascii_case(SPLUNK_CHANNEL));
    authed
        .extra_headers
        .insert("authorization".into(), format!("Splunk {hec_token}"));
    if let Some(channel) = channel {
        authed
            .extra_headers
            .insert(SPLUNK_CHANNEL.into(), channel.into());
    }
    authed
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
    let ex = post(cfg, content_type, bytes).await?;
    Ok(classify_otlp_response(&ex))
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
    let ex = post(&authed, "application/json", body.into_bytes()).await?;
    Ok(classify_otlp_response(&ex))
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
    deliver_classified(
        cfg,
        "application/x-ndjson",
        ndjson_body.as_bytes().to_vec(),
        ResponseClass::ElasticBulkItems,
    )
    .await
}

pub async fn deliver_s3_sigv4_put(
    endpoint_url: &str,
    egress: &EgressPolicy,
    creds: &AwsSigV4Credentials,
    amz_date: &str,
    content_type: &str,
    payload: Vec<u8>,
) -> Result<DeliveryOutcome, ExportError> {
    let target = pin_url(endpoint_url, egress).await?;
    let host_authority = match target.url.host() {
        Some(Host::Ipv6(v6)) => format!("[{v6}]"),
        _ => target.host.clone(),
    };
    let host_header = match target.url.port() {
        Some(p) => format!("{host_authority}:{p}"),
        None => host_authority,
    };
    let headers = sign_aws_sigv4_put(target.url.path(), &host_header, &payload, amz_date, creds)?;
    let bytes_sent = payload.len();
    let req = HttpRequest {
        method: PUT.to_owned(),
        url: target.url.to_string(),
        content_type: content_type.to_owned(),
        headers,
        body: payload,
    };
    let resp = send_pinned(&target, &req, egress).await?;
    Ok(DeliveryOutcome::from_http(&resp, bytes_sent))
}

async fn post(
    cfg: &HttpExportConfig,
    content_type: &str,
    body: Vec<u8>,
) -> Result<Exchange, ExportError> {
    let bytes_sent = body.len();
    let req = HttpRequest {
        method: POST.to_owned(),
        url: cfg.endpoint_url.clone(),
        content_type: content_type.to_owned(),
        headers: cfg.extra_headers.clone(),
        body,
    };
    let resp = send(&req, &cfg.egress).await?;
    Ok(Exchange { bytes_sent, resp })
}

fn body_text(resp: &HttpResponse) -> String {
    String::from_utf8_lossy(&resp.body).into_owned()
}

fn strip_auth_headers(headers: &mut BTreeMap<String, String>) {
    headers.retain(|k, _| !k.eq_ignore_ascii_case("authorization"));
}

fn classify_elastic_response(ex: &Exchange) -> DeliveryOutcome {
    if (200..300).contains(&ex.resp.http_status)
        && let Ok(errs) = parse_elastic_bulk_errors(&body_text(&ex.resp))
        && let Some(first) = errs.first()
    {
        return DeliveryOutcome::PartialSuccessRejected {
            rejected_count: u64::try_from(errs.len()).unwrap_or(1),
            reason: format!("{}: {}", first.item_id, first.reason),
        };
    }
    DeliveryOutcome::from_http(&ex.resp, ex.bytes_sent)
}

fn classify_otlp_response(ex: &Exchange) -> DeliveryOutcome {
    if ex.resp.http_status == 200
        && let Ok(Some(partial)) = parse_otlp_partial_success(&body_text(&ex.resp))
        && partial.rejected_log_records > 0
    {
        return DeliveryOutcome::PartialSuccessRejected {
            rejected_count: partial.rejected_log_records,
            reason: partial.error_message,
        };
    }
    DeliveryOutcome::from_http(&ex.resp, ex.bytes_sent)
}
