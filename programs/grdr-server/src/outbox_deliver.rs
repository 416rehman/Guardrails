// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use grdr_crypto::SigningKeypair;
use grdr_export::egress::EgressPolicy;
use grdr_export::replay::deliver_syslog_rfc5425;
use grdr_export::signatures::AwsSigV4Credentials;
use grdr_export::sinks::{
    DeliveryOutcome as ExportDeliveryOutcome, HttpExportConfig, OtlpWireFormat,
    deliver_chronicle_udm, deliver_elastic_bulk, deliver_otlp_http, deliver_s3_sigv4_put,
    deliver_splunk_hec, deliver_webhook_ed25519,
};
use grdr_export::{ExportError, compress_ndjson_zstd_frame};
use grdr_integrations::IntegrationError;
use grdr_integrations::mailer::{AddressSuppressionLedger, SmtpAuthMode, SmtpSmartHostMailer};
use grdr_integrations::manifest::SecretRef;
use grdr_integrations::notifications::{PagingDecision, dispatch_notification};
use jiff::Timestamp;

use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload, OutboxSinkKind};
use super::tuning::tuning;

const S3_SERVICE: &str = "s3";
const AMZ_DATE_FORMAT: &str = "%Y%m%dT%H%M%SZ";
const OBJECT_CONTENT_TYPE: &str = "application/zstd";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchError {
    Transient(String),
    Permanent(String),
    SecretUnresolved(String),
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
    dedup_key: &str,
    dispatch: &OutboxDispatchPayload,
    dest: &OutboxDestinationSpec,
    now: Timestamp,
) -> Result<ExportDeliveryOutcome, DispatchError> {
    let cfg = HttpExportConfig {
        endpoint_url: dest.endpoint_url.clone(),
        egress: EgressPolicy {
            allow_private_ranges: dest.allow_private_ranges,
            host_constraints: dest.host_constraints.clone(),
            ..EgressPolicy::default()
        },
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
            deliver_webhook_ed25519(&cfg, dedup_key, &body, signing_key, now.as_second())
                .await
                .map_err(DispatchError::from)
        }
        (
            OutboxDispatchPayload::ExportEnvelopes { envelopes: envs },
            OutboxSinkKind::SplunkHec { secret_ref, index },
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
            Ok(ExportDeliveryOutcome::Delivered {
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
            },
        ) => {
            let routing_key = routing_key_secret
                .as_ref()
                .map(|secret_ref| require_secret(org_secrets, secret_ref))
                .transpose()?;
            let policy = grdr_integrations::transport::HttpTransportPolicy {
                allow_private_ranges: dest.allow_private_ranges,
                host_constraints: dest.host_constraints.clone(),
                ..Default::default()
            };
            let decision = dispatch_notification(
                *channel,
                &dest.endpoint_url,
                routing_key.map(String::as_str),
                alert,
                buttons,
                quiet,
                brand_name,
                &policy,
            )
            .await
            .map_err(DispatchError::from)?;
            match decision {
                PagingDecision::SendNow => Ok(ExportDeliveryOutcome::Delivered {
                    http_status: 200,
                    bytes_sent: 1,
                }),
                PagingDecision::DeferredQuietHours => Ok(ExportDeliveryOutcome::Deferred {
                    retry_after_secs: tuning()?.outbox.quiet_hours_recheck_secs,
                    reason: "notification deferred by quiet hours policy".to_owned(),
                }),
                PagingDecision::SuppressedNonPagingClass => Ok(ExportDeliveryOutcome::DeadLetter {
                    http_status: 422,
                    reason: "non-paging finding class suppressed by policy".to_owned(),
                }),
            }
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
            };
            mailer
                .send_mail(message)
                .await
                .map_err(DispatchError::from)?;
            Ok(ExportDeliveryOutcome::Delivered {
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
