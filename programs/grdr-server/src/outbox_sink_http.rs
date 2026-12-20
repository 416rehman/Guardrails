// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::SigningKeypair;
use grdr_egress::{DeliveryOutcome, EgressPolicy};
use grdr_export::codecs::{
    encode_otlp_logs_protobuf, format_otlp_logs_json, format_splunk_hec_payload,
    validate_chronicle_url,
};
use grdr_export::signatures::WebhookSigningKey;
use grdr_export::sinks::{HttpExportConfig, deliver_classified, deliver_webhook_signed};
use jiff::Timestamp;

use super::deliver::DispatchError;
use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload};
use super::relay::relay_url;
use super::sink_auth::HttpAuthContext;
use super::sink_manifest::{Codec, SinkManifest};
use super::sink_signing::resolve_signing_keys;

const JSON: &str = "application/json";
const NDJSON: &str = "application/x-ndjson";
const PROTOBUF: &str = "application/x-protobuf";

/// One delivery over HTTP: the declared kind, where it goes and what it is signed with.
pub(super) struct HttpDelivery<'a> {
    pub(super) manifest: &'a SinkManifest,
    pub(super) codec: Codec,
    pub(super) dest: &'a OutboxDestinationSpec,
    pub(super) signing_key: &'a SigningKeypair,
    pub(super) org_secrets: &'a BTreeMap<String, String>,
    pub(super) webhook_id: &'a str,
    pub(super) egress: &'a EgressPolicy,
    pub(super) now: Timestamp,
}

struct Body {
    content_type: &'static str,
    bytes: Vec<u8>,
}

/// What a codec turns a queued payload into before the request is signed or authenticated.
enum Prepared {
    Signed {
        message_id: String,
        body_json: String,
    },
    Plain(Body),
    Relay {
        endpoint_url: String,
        body: Body,
    },
}

/// Sends one queued payload the way the sink kind declares: its fixed headers, its
/// authentication, its codec, and its reading of the receiver's answer.
pub(super) async fn deliver_http(
    delivery: &HttpDelivery<'_>,
    dispatch: &OutboxDispatchPayload,
) -> Result<DeliveryOutcome, DispatchError> {
    let prepared = prepare(delivery, dispatch)?;
    let cfg = HttpExportConfig {
        endpoint_url: delivery.dest.endpoint_url.clone(),
        egress: delivery.egress.clone(),
        extra_headers: request_headers(delivery).await?,
    };
    match prepared {
        Prepared::Signed {
            message_id,
            body_json,
        } => deliver_signed_webhook(delivery, &cfg, &message_id, &body_json).await,
        Prepared::Plain(body) => deliver_classified(
            &cfg,
            body.content_type,
            body.bytes,
            delivery.manifest.response,
        )
        .await
        .map_err(DispatchError::from),
        Prepared::Relay { endpoint_url, body } => {
            let relay_cfg = HttpExportConfig {
                endpoint_url,
                ..cfg
            };
            deliver_classified(
                &relay_cfg,
                body.content_type,
                body.bytes,
                delivery.manifest.response,
            )
            .await
            .map_err(DispatchError::from)
        }
    }
}

async fn request_headers(
    delivery: &HttpDelivery<'_>,
) -> Result<BTreeMap<String, String>, DispatchError> {
    let mut headers: BTreeMap<String, String> = delivery
        .manifest
        .headers
        .iter()
        .map(|(name, value)| (name.to_ascii_lowercase(), value.clone()))
        .collect();
    let context = HttpAuthContext {
        secrets: delivery.org_secrets,
        egress: delivery.egress,
        authorization_word: delivery.manifest.auth.authorization_word.as_deref(),
        now: delivery.now,
    };
    headers.extend(delivery.dest.sink_kind.auth.http_headers(&context).await?);
    Ok(headers)
}

async fn deliver_signed_webhook(
    delivery: &HttpDelivery<'_>,
    cfg: &HttpExportConfig,
    message_id: &str,
    body_json: &str,
) -> Result<DeliveryOutcome, DispatchError> {
    let declared = resolve_signing_keys(
        delivery.dest.sink_kind.settings.signing.as_ref(),
        delivery.org_secrets,
        Timestamp::now(),
    )?;
    let keys = if declared.is_empty() {
        vec![WebhookSigningKey::Ed25519(delivery.signing_key)]
    } else {
        declared.iter().map(|key| key.as_webhook_key()).collect()
    };
    deliver_webhook_signed(cfg, message_id, body_json, &keys, delivery.now.as_second())
        .await
        .map_err(DispatchError::from)
}

fn prepare(
    delivery: &HttpDelivery<'_>,
    dispatch: &OutboxDispatchPayload,
) -> Result<Prepared, DispatchError> {
    let manifest = delivery.manifest;
    match (delivery.codec, dispatch) {
        (Codec::StandardWebhook, OutboxDispatchPayload::GrcEnvelope(env)) => Ok(Prepared::Signed {
            message_id: env.dedup_key.clone(),
            body_json: serde_json::to_string(env)?,
        }),
        (Codec::StandardWebhook, OutboxDispatchPayload::ExportEnvelopes { envelopes }) => {
            Ok(Prepared::Signed {
                message_id: delivery.webhook_id.to_owned(),
                body_json: serde_json::to_string(envelopes)?,
            })
        }
        (Codec::SplunkHec, OutboxDispatchPayload::ExportEnvelopes { envelopes }) => {
            let index = delivery
                .dest
                .sink_kind
                .settings
                .index
                .as_deref()
                .ok_or_else(|| missing_setting(manifest, "index"))?;
            Ok(Prepared::Plain(Body {
                content_type: JSON,
                bytes: format_splunk_hec_payload(envelopes, index)?.into_bytes(),
            }))
        }
        (Codec::OtlpJson, OutboxDispatchPayload::ExportEnvelopes { envelopes }) => {
            Ok(Prepared::Plain(Body {
                content_type: JSON,
                bytes: serde_json::to_vec(&format_otlp_logs_json(envelopes, None))?,
            }))
        }
        (Codec::OtlpProtobuf, OutboxDispatchPayload::ExportEnvelopes { envelopes }) => {
            Ok(Prepared::Plain(Body {
                content_type: PROTOBUF,
                bytes: encode_otlp_logs_protobuf(envelopes),
            }))
        }
        (Codec::OtlpRelay, OutboxDispatchPayload::OtlpRelay(batch)) => {
            let signals = delivery
                .dest
                .sink_kind
                .settings
                .signals
                .as_ref()
                .ok_or_else(|| missing_setting(manifest, "signals"))?;
            if !signals.contains(&batch.signal) {
                return Err(mismatch(manifest));
            }
            let bytes = batch.body().map_err(|_| {
                DispatchError::Permanent("The queued OTLP batch is not valid base64.".into())
            })?;
            Ok(Prepared::Relay {
                endpoint_url: relay_url(&delivery.dest.endpoint_url, batch.signal)?,
                body: Body {
                    content_type: batch.encoding.content_type(),
                    bytes,
                },
            })
        }
        (Codec::ElasticBulk, OutboxDispatchPayload::ElasticBulk { ndjson_body }) => {
            Ok(Prepared::Plain(Body {
                content_type: NDJSON,
                bytes: ndjson_body.clone().into_bytes(),
            }))
        }
        (Codec::ChronicleUdm, OutboxDispatchPayload::JsonBatch { body_json }) => {
            validate_chronicle_url(&delivery.dest.endpoint_url)?;
            Ok(Prepared::Plain(json_body(body_json)))
        }
        (Codec::SentinelLogs, OutboxDispatchPayload::JsonBatch { body_json }) => {
            Ok(Prepared::Plain(json_body(body_json)))
        }
        _ => Err(mismatch(manifest)),
    }
}

fn json_body(body_json: &str) -> Body {
    Body {
        content_type: JSON,
        bytes: body_json.as_bytes().to_vec(),
    }
}

pub(super) fn mismatch(manifest: &SinkManifest) -> DispatchError {
    DispatchError::Permanent(format!(
        "the queued item does not fit a `{}` destination",
        manifest.kind
    ))
}

fn missing_setting(manifest: &SinkManifest, name: &str) -> DispatchError {
    DispatchError::Permanent(format!(
        "a `{}` destination needs the `{name}` setting",
        manifest.kind
    ))
}
