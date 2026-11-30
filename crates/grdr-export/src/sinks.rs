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
    AwsSigV4Credentials, sign_aws_sigv4_put, sign_standard_webhook_ed25519,
    sign_standard_webhook_hmac,
};

const POST: &str = "POST";
const PUT: &str = "PUT";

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

/// A sent request and the answer, kept together so the outcome can report the bytes sent.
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
    authed
        .extra_headers
        .insert("authorization".to_owned(), format!("Splunk {hec_token}"));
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
    let ex = post(cfg, "application/x-ndjson", ndjson_body.as_bytes().to_vec()).await?;
    if (200..300).contains(&ex.resp.http_status)
        && let Ok(errs) = parse_elastic_bulk_errors(&body_text(&ex.resp))
        && let Some(first) = errs.first()
    {
        return Ok(DeliveryOutcome::PartialSuccessRejected {
            rejected_count: u64::try_from(errs.len()).unwrap_or(1),
            reason: format!("{}: {}", first.item_id, first.reason),
        });
    }
    Ok(DeliveryOutcome::from_http(&ex.resp, ex.bytes_sent))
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
