// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use grdr_crypto::SigningKeypair;
use grdr_egress::{DeliveryOutcome, EgressPolicy};
use grdr_export::replay::deliver_syslog_rfc5425;
use grdr_export::signatures::{AwsSigV4Credentials, WebhookSigningKey, WebhookSigningScheme};
use grdr_export::sinks::{
    HttpExportConfig, OtlpWireFormat, SplunkSubmission, deliver_chronicle_udm,
    deliver_elastic_bulk, deliver_http_post, deliver_otlp_http, deliver_s3_sigv4_put,
    deliver_splunk_hec, deliver_webhook_ed25519, poll_splunk_hec_ack, submit_splunk_hec_ack,
};
use grdr_export::{ExportError, compress_ndjson_zstd_frame};
use grdr_integrations::IntegrationError;
use grdr_integrations::mailer::{AddressSuppressionLedger, SmtpAuthMode, SmtpSmartHostMailer};
use grdr_integrations::manifest::SecretRef;
use grdr_integrations::notifications::{
    NotificationRoute, NotificationSigningKeyRef, NotificationSigningKeys, dispatch_notification,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload, OutboxSinkKind};
use super::relay::relay_url;
use super::tuning::{seconds_to_ms, tuning};

const S3_SERVICE: &str = "s3";
const AMZ_DATE_FORMAT: &str = "%Y%m%dT%H%M%SZ";
const OBJECT_CONTENT_TYPE: &str = "application/zstd";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchError {
    Transient(String),
    Permanent(String),
    SecretUnresolved(String),
}

enum NotificationSigningKey {
    Ed25519(Box<SigningKeypair>),
    HmacSha256(Zeroizing<Vec<u8>>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PendingAck {
    AwaitingAck {
        ack_id: u64,
        expires_at: Timestamp,
        channel: String,
        bytes_sent: usize,
    },
}

pub enum OutboxSend {
    Outcome(DeliveryOutcome),
    AwaitingAck(PendingAck),
}

impl NotificationSigningKey {
    fn resolve(
        key: &NotificationSigningKeyRef,
        org_secrets: &BTreeMap<String, String>,
    ) -> Result<Self, DispatchError> {
        let value = require_secret(org_secrets, &key.secret_ref)?;
        let invalid = || IntegrationError::WebhookSigning("signing key has an invalid format");
        match key.scheme {
            WebhookSigningScheme::V1aEd25519 => SigningKeypair::from_seed_b64(value)
                .map(|key| Self::Ed25519(Box::new(key)))
                .map_err(|_| invalid().into()),
            WebhookSigningScheme::V1HmacSha256 => {
                let secret = value
                    .strip_prefix("whsec_")
                    .and_then(|encoded| STANDARD.decode(encoded).ok())
                    .filter(|bytes| !bytes.is_empty())
                    .ok_or_else(invalid)?;
                Ok(Self::HmacSha256(Zeroizing::new(secret)))
            }
        }
    }

    fn as_webhook_key(&self) -> WebhookSigningKey<'_> {
        match self {
            Self::Ed25519(key) => WebhookSigningKey::Ed25519(key),
            Self::HmacSha256(secret) => WebhookSigningKey::HmacSha256(secret),
        }
    }
}

pub async fn splunk_indexer_ack(
    dispatch: &OutboxDispatchPayload,
    dest: &OutboxDestinationSpec,
    org_secrets: &BTreeMap<String, String>,
    egress: &EgressPolicy,
    ack: Option<&PendingAck>,
    now: Timestamp,
) -> Option<Result<OutboxSend, DispatchError>> {
    let (
        OutboxDispatchPayload::ExportEnvelopes { envelopes },
        OutboxSinkKind::SplunkHec {
            secret_ref,
            index,
            use_ack: true,
        },
    ) = (dispatch, &dest.sink_kind)
    else {
        return None;
    };
    let cfg = HttpExportConfig {
        endpoint_url: dest.endpoint_url.clone(),
        egress: egress.clone(),
        extra_headers: BTreeMap::new(),
    };
    let started = Instant::now();
    Some(
        async {
            let token = require_secret(org_secrets, secret_ref)?;
            if let Some(PendingAck::AwaitingAck {
                ack_id,
                expires_at,
                channel,
                bytes_sent,
            }) = ack
            {
                if now >= *expires_at {
                    return Err(DispatchError::Transient(
                        "Splunk HEC acknowledgement expired".into(),
                    ));
                }
                return match poll_splunk_hec_ack(&cfg, token, channel, *ack_id).await {
                    Ok(true) => Ok(OutboxSend::Outcome(DeliveryOutcome::Delivered {
                        http_status: 200,
                        bytes_sent: *bytes_sent,
                    })),
                    Ok(false) | Err(ExportError::Transient(_)) => {
                        Ok(OutboxSend::AwaitingAck(PendingAck::AwaitingAck {
                            ack_id: *ack_id,
                            expires_at: *expires_at,
                            channel: channel.clone(),
                            bytes_sent: *bytes_sent,
                        }))
                    }
                    Err(err) => Err(err.into()),
                };
            }
            let channel = uuid::Uuid::now_v7().to_string();
            match submit_splunk_hec_ack(&cfg, token, index, &channel, envelopes).await? {
                SplunkSubmission::Outcome(outcome) => Ok(OutboxSend::Outcome(outcome)),
                SplunkSubmission::AwaitingAck { ack_id, bytes_sent } => {
                    let timeout = seconds_to_ms(tuning()?.outbox.splunk_ack_timeout_secs);
                    let expires_at = Timestamp::from_millisecond(
                        now.as_millisecond()
                            .saturating_add(elapsed_ms(started))
                            .saturating_add(timeout),
                    )
                    .unwrap_or(Timestamp::MAX);
                    Ok(OutboxSend::AwaitingAck(PendingAck::AwaitingAck {
                        ack_id,
                        expires_at,
                        channel,
                        bytes_sent,
                    }))
                }
            }
        }
        .await,
    )
}

pub(super) fn elapsed_ms(started: Instant) -> i64 {
    i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX)
}

impl From<ExportError> for DispatchError {
    fn from(err: ExportError) -> Self {
        match err {
            ExportError::Transient(_) => Self::Transient(err.to_string()),
            other => Self::Permanent(other.to_string()),
        }
    }
}

impl From<IntegrationError> for DispatchError {
    fn from(err: IntegrationError) -> Self {
        match err {
            IntegrationError::Transient(_) => Self::Transient(err.to_string()),
            other => Self::Permanent(other.to_string()),
        }
    }
}

impl From<String> for DispatchError {
    fn from(message: String) -> Self {
        Self::Permanent(message)
    }
}

impl From<grdr_model::CodedError> for DispatchError {
    fn from(err: grdr_model::CodedError) -> Self {
        Self::Permanent(err.message)
    }
}

impl From<serde_json::Error> for DispatchError {
    fn from(err: serde_json::Error) -> Self {
        Self::Permanent(err.to_string())
    }
}

fn require_secret<'a>(
    org_secrets: &'a BTreeMap<String, String>,
    secret_ref: &SecretRef,
) -> Result<&'a String, DispatchError> {
    org_secrets.get(&secret_ref.key).ok_or_else(|| {
        DispatchError::SecretUnresolved(format!(
            "secret `{}` is not provisioned for this destination",
            secret_ref.key
        ))
    })
}

fn resolve_notification_keys(
    signing: Option<&NotificationSigningKeys>,
    org_secrets: &BTreeMap<String, String>,
    now: Timestamp,
) -> Result<Vec<NotificationSigningKey>, DispatchError> {
    let Some(signing) = signing else {
        return Ok(Vec::new());
    };
    std::iter::once(&signing.primary)
        .chain(
            signing
                .previous
                .iter()
                .filter(|prior| now <= prior.expires_at)
                .map(|prior| &prior.key),
        )
        .map(|key| NotificationSigningKey::resolve(key, org_secrets))
        .collect()
}

fn filter_smtp_secrets(
    auth: &SmtpAuthMode,
    org_secrets: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, DispatchError> {
    match auth {
        SmtpAuthMode::None => Ok(BTreeMap::new()),
        SmtpAuthMode::Plain { secret_ref, .. } | SmtpAuthMode::Login { secret_ref, .. } => {
            let val = require_secret(org_secrets, secret_ref)?;
            Ok(BTreeMap::from([(secret_ref.key.clone(), val.clone())]))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn dispatch_to_destination(
    signing_key: &SigningKeypair,
    mail_ledger: &Arc<AddressSuppressionLedger>,
    org_secrets: &BTreeMap<String, String>,
    webhook_id: &str,
    dispatch: &OutboxDispatchPayload,
    dest: &OutboxDestinationSpec,
    egress: &EgressPolicy,
    now: Timestamp,
) -> Result<DeliveryOutcome, DispatchError> {
    let cfg = HttpExportConfig {
        endpoint_url: dest.endpoint_url.clone(),
        egress: egress.clone(),
        extra_headers: BTreeMap::new(),
    };

    match (dispatch, &dest.sink_kind) {
        (OutboxDispatchPayload::GrcEnvelope(env), OutboxSinkKind::WebhookEd25519) => {
            let body = serde_json::to_string(env).map_err(DispatchError::from)?;
            deliver_webhook_ed25519(&cfg, &env.dedup_key, &body, signing_key, now.as_second())
                .await
                .map_err(DispatchError::from)
        }
        (
            OutboxDispatchPayload::ExportEnvelopes { envelopes: envs },
            OutboxSinkKind::WebhookEd25519,
        ) => {
            let body = serde_json::to_string(envs).map_err(DispatchError::from)?;
            deliver_webhook_ed25519(&cfg, webhook_id, &body, signing_key, now.as_second())
                .await
                .map_err(DispatchError::from)
        }
        (
            OutboxDispatchPayload::ExportEnvelopes { envelopes: envs },
            OutboxSinkKind::SplunkHec {
                secret_ref, index, ..
            },
        ) => {
            let hec_token = require_secret(org_secrets, secret_ref)?;
            deliver_splunk_hec(&cfg, hec_token, index, envs)
                .await
                .map_err(DispatchError::from)
        }
        (
            OutboxDispatchPayload::ExportEnvelopes { envelopes: envs },
            OutboxSinkKind::OtlpHttpJson,
        ) => deliver_otlp_http(&cfg, OtlpWireFormat::Json, envs)
            .await
            .map_err(DispatchError::from),
        (
            OutboxDispatchPayload::ExportEnvelopes { envelopes: envs },
            OutboxSinkKind::OtlpHttpProtobuf,
        ) => deliver_otlp_http(&cfg, OtlpWireFormat::Protobuf, envs)
            .await
            .map_err(DispatchError::from),
        (OutboxDispatchPayload::OtlpRelay(batch), OutboxSinkKind::OtlpRelay { signals })
            if signals.contains(&batch.signal) =>
        {
            let body = batch.body().map_err(|_| {
                DispatchError::Permanent("The queued OTLP batch is not valid base64.".into())
            })?;
            let relay_cfg = HttpExportConfig {
                endpoint_url: relay_url(&dest.endpoint_url, batch.signal),
                ..cfg
            };
            deliver_http_post(&relay_cfg, batch.encoding.content_type(), body)
                .await
                .map_err(DispatchError::from)
        }
        (
            OutboxDispatchPayload::ChronicleBatch { body_json },
            OutboxSinkKind::ChronicleUdm { secret_ref },
        ) => {
            let bearer_token = require_secret(org_secrets, secret_ref)?;
            deliver_chronicle_udm(&cfg, bearer_token, body_json)
                .await
                .map_err(DispatchError::from)
        }
        (
            OutboxDispatchPayload::ElasticBulk { ndjson_body },
            OutboxSinkKind::ElasticBulk { .. },
        ) => deliver_elastic_bulk(&cfg, ndjson_body)
            .await
            .map_err(DispatchError::from),
        (
            OutboxDispatchPayload::SyslogLines { rfc5424_lines },
            OutboxSinkKind::SyslogRfc5425 { port, use_tls },
        ) => {
            let sent = deliver_syslog_rfc5425(
                &dest.endpoint_url,
                *port,
                &cfg.egress,
                *use_tls,
                rfc5424_lines,
            )
            .await
            .map_err(DispatchError::from)?;
            Ok(DeliveryOutcome::Delivered {
                http_status: 200,
                bytes_sent: sent,
            })
        }
        (
            OutboxDispatchPayload::Notification {
                alert,
                buttons,
                quiet,
                brand_name,
            },
            OutboxSinkKind::Notification {
                channel,
                routing_key_secret,
                signing,
            },
        ) => {
            let routing_key = routing_key_secret
                .as_ref()
                .map(|secret_ref| require_secret(org_secrets, secret_ref))
                .transpose()?;
            let keys = resolve_notification_keys(signing.as_ref(), org_secrets, Timestamp::now())?;
            let webhook_signing_keys = keys
                .iter()
                .map(NotificationSigningKey::as_webhook_key)
                .collect::<Vec<_>>();
            let route = NotificationRoute {
                channel: *channel,
                endpoint_url: &dest.endpoint_url,
                routing_key: routing_key.map(String::as_str),
                webhook_signing_keys: &webhook_signing_keys,
                quiet_hours_recheck_secs: tuning()?.outbox.quiet_hours_recheck_secs,
            };
            dispatch_notification(route, alert, buttons, quiet, brand_name, egress)
                .await
                .map_err(DispatchError::from)
        }
        (
            OutboxDispatchPayload::EmailMessage { message },
            OutboxSinkKind::SmtpSmartHost { config },
        ) => {
            let scoped_secrets = filter_smtp_secrets(&config.auth, org_secrets)?;
            let mailer = SmtpSmartHostMailer {
                config: config.clone(),
                secrets: scoped_secrets,
                ledger: Arc::clone(mail_ledger),
                custom_tls_config: None,
                egress: egress.clone(),
            };
            mailer
                .send_mail(message)
                .await
                .map_err(DispatchError::from)?;
            Ok(DeliveryOutcome::Delivered {
                http_status: 250,
                bytes_sent: 1,
            })
        }
        (
            OutboxDispatchPayload::ObjectBatch { object_key, ndjson },
            OutboxSinkKind::ObjectStorage {
                access_key_id,
                secret_access_key,
                region,
            },
        ) => {
            let creds = AwsSigV4Credentials {
                access_key_id: require_secret(org_secrets, access_key_id)?.clone(),
                secret_access_key: require_secret(org_secrets, secret_access_key)?.clone(),
                session_token: None,
                region: region.clone(),
                service: S3_SERVICE.to_owned(),
            };
            let url = format!("{}/{object_key}", dest.endpoint_url.trim_end_matches('/'));
            let body = compress_ndjson_zstd_frame(ndjson.as_bytes())?;
            deliver_s3_sigv4_put(
                &url,
                &cfg.egress,
                &creds,
                &now.strftime(AMZ_DATE_FORMAT).to_string(),
                OBJECT_CONTENT_TYPE,
                body,
            )
            .await
            .map_err(DispatchError::from)
        }
        _ => Err(DispatchError::Permanent(
            "mismatched outbox payload and sink kind".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use grdr_integrations::notifications::PreviousNotificationSigningKey;

    use super::*;

    #[test]
    fn rotation_uses_only_active_signing_references() {
        let timestamp = Timestamp::UNIX_EPOCH;
        let signing = NotificationSigningKeys {
            primary: NotificationSigningKeyRef {
                scheme: WebhookSigningScheme::V1HmacSha256,
                secret_ref: SecretRef {
                    key: "current".to_owned(),
                    store: "keystore".to_owned(),
                },
            },
            previous: Some(PreviousNotificationSigningKey {
                key: NotificationSigningKeyRef {
                    scheme: WebhookSigningScheme::V1aEd25519,
                    secret_ref: SecretRef {
                        key: "previous".to_owned(),
                        store: "keystore".to_owned(),
                    },
                },
                expires_at: timestamp,
            }),
        };
        let mut secrets = BTreeMap::from([(
            "current".to_owned(),
            format!("whsec_{}", STANDARD.encode(b"current test key")),
        )]);
        assert!(matches!(
            resolve_notification_keys(Some(&signing), &secrets, timestamp),
            Err(DispatchError::SecretUnresolved(_))
        ));
        secrets.insert(
            "previous".to_owned(),
            SigningKeypair::from_seed([7; 32]).seed_b64(),
        );
        let resolved =
            resolve_notification_keys(Some(&signing), &secrets, timestamp).expect("overlap");
        assert!(matches!(
            resolved.as_slice(),
            [
                NotificationSigningKey::HmacSha256(_),
                NotificationSigningKey::Ed25519(_),
            ]
        ));

        secrets.remove("previous");
        let later = Timestamp::from_second(1).expect("past overlap");
        let resolved = resolve_notification_keys(Some(&signing), &secrets, later)
            .expect("no previous key needed");
        assert!(matches!(
            resolved.as_slice(),
            [NotificationSigningKey::HmacSha256(_)]
        ));

        secrets.insert("current".to_owned(), "invalid material".to_owned());
        assert!(matches!(
            resolve_notification_keys(Some(&signing), &secrets, later),
            Err(DispatchError::Permanent(_))
        ));
    }
}
