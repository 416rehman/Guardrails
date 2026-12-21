// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::sync::Arc;

use grdr_crypto::SigningKeypair;
use grdr_egress::{DeliveryOutcome, EgressPolicy};
use grdr_export::replay::deliver_syslog_rfc5425;
use grdr_export::signatures::AwsSigV4Credentials;
use grdr_export::sinks::{
    HttpExportConfig, SplunkSubmission, deliver_s3_sigv4_put, poll_splunk_hec_ack,
    submit_splunk_hec_ack,
};
use grdr_export::{ExportError, compress_ndjson_zstd_frame};
use grdr_integrations::IntegrationError;
use grdr_integrations::mailer::{SmtpAuthMode, SmtpSmartHostMailer};
use grdr_integrations::notifications::{NotificationRoute, dispatch_notification};
use grdr_integrations::suppression::SuppressionList;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use super::dispatch::{OutboxDestinationSpec, OutboxDispatchPayload};
use super::sink_auth::{SinkAuth, require_secret};
use super::sink_http::{HttpDelivery, deliver_http, mismatch};
use super::sink_manifest::{Acknowledgement, SinkManifest, Transport};
use super::sink_signing::{ResolvedSigningKey, resolve_signing_keys};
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

pub async fn splunk_indexer_ack(
    dispatch: &OutboxDispatchPayload,
    dest: &OutboxDestinationSpec,
    org_secrets: &BTreeMap<String, String>,
    egress: &EgressPolicy,
    ack: Option<&PendingAck>,
    now: Timestamp,
) -> Option<Result<OutboxSend, DispatchError>> {
    let OutboxDispatchPayload::ExportEnvelopes { envelopes } = dispatch else {
        return None;
    };
    let manifest = dest.sink_kind.manifest().ok()?;
    let settings = &dest.sink_kind.settings;
    let (
        Some(Acknowledgement::SplunkIndexer),
        Some(true),
        Some(index),
        SinkAuth::Bearer { secret_ref },
    ) = (
        manifest.acknowledgement,
        settings.use_ack,
        settings.index.as_deref(),
        &dest.sink_kind.auth,
    )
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
    suppressions: &Arc<dyn SuppressionList>,
    org_secrets: &BTreeMap<String, String>,
    webhook_id: &str,
    dispatch: &OutboxDispatchPayload,
    dest: &OutboxDestinationSpec,
    egress: &EgressPolicy,
    now: Timestamp,
) -> Result<DeliveryOutcome, DispatchError> {
    let manifest = dest.sink_kind.manifest()?;
    match manifest.transport {
        Transport::HttpPost => {
            let codec = manifest.codec.ok_or_else(|| no_codec(&manifest))?;
            let delivery = HttpDelivery {
                manifest: &manifest,
                codec,
                dest,
                signing_key,
                org_secrets,
                webhook_id,
                egress,
                now,
            };
            deliver_http(&delivery, dispatch).await
        }
        Transport::S3Put => {
            deliver_object(&manifest, dest, org_secrets, dispatch, egress, now).await
        }
        Transport::Syslog => deliver_syslog(&manifest, dest, dispatch, egress).await,
        Transport::Notification => {
            deliver_notification(&manifest, dest, org_secrets, dispatch, egress).await
        }
        Transport::SmtpSmartHost => {
            deliver_mail(&manifest, dest, suppressions, org_secrets, dispatch, egress).await
        }
        Transport::GrpcPlugin => Err(DispatchError::Permanent(
            "grpc_plugin destinations must be delivered through the plugin supervisor".to_owned(),
        )),
    }
}

fn no_codec(manifest: &SinkManifest) -> DispatchError {
    DispatchError::Permanent(format!("sink kind `{}` declares no codec", manifest.kind))
}

fn missing_setting(manifest: &SinkManifest, name: &str) -> DispatchError {
    DispatchError::Permanent(format!(
        "a `{}` destination needs the `{name}` setting",
        manifest.kind
    ))
}

async fn deliver_object(
    manifest: &SinkManifest,
    dest: &OutboxDestinationSpec,
    org_secrets: &BTreeMap<String, String>,
    dispatch: &OutboxDispatchPayload,
    egress: &EgressPolicy,
    now: Timestamp,
) -> Result<DeliveryOutcome, DispatchError> {
    let (
        OutboxDispatchPayload::ObjectBatch { object_key, ndjson },
        SinkAuth::AwsSigv4 {
            access_key_id,
            secret_access_key,
            region,
        },
    ) = (dispatch, &dest.sink_kind.auth)
    else {
        return Err(mismatch(manifest));
    };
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
        egress,
        &creds,
        &now.strftime(AMZ_DATE_FORMAT).to_string(),
        OBJECT_CONTENT_TYPE,
        body,
    )
    .await
    .map_err(DispatchError::from)
}

async fn deliver_syslog(
    manifest: &SinkManifest,
    dest: &OutboxDestinationSpec,
    dispatch: &OutboxDispatchPayload,
    egress: &EgressPolicy,
) -> Result<DeliveryOutcome, DispatchError> {
    let OutboxDispatchPayload::SyslogLines { rfc5424_lines } = dispatch else {
        return Err(mismatch(manifest));
    };
    let settings = &dest.sink_kind.settings;
    let port = settings
        .port
        .ok_or_else(|| missing_setting(manifest, "port"))?;
    let use_tls = settings
        .use_tls
        .ok_or_else(|| missing_setting(manifest, "use_tls"))?;
    let sent =
        deliver_syslog_rfc5425(&dest.endpoint_url, port, egress, use_tls, rfc5424_lines).await?;
    Ok(DeliveryOutcome::Delivered {
        http_status: 200,
        bytes_sent: sent,
    })
}

async fn deliver_notification(
    manifest: &SinkManifest,
    dest: &OutboxDestinationSpec,
    org_secrets: &BTreeMap<String, String>,
    dispatch: &OutboxDispatchPayload,
    egress: &EgressPolicy,
) -> Result<DeliveryOutcome, DispatchError> {
    let OutboxDispatchPayload::Notification {
        alert,
        buttons,
        quiet,
        brand_name,
    } = dispatch
    else {
        return Err(mismatch(manifest));
    };
    let settings = &dest.sink_kind.settings;
    let channel = settings
        .channel
        .ok_or_else(|| missing_setting(manifest, "channel"))?;
    let routing_key = settings
        .routing_key_secret
        .as_ref()
        .map(|secret_ref| require_secret(org_secrets, secret_ref))
        .transpose()?;
    let keys = resolve_signing_keys(settings.signing.as_ref(), org_secrets, Timestamp::now())?;
    let webhook_signing_keys = keys
        .iter()
        .map(ResolvedSigningKey::as_webhook_key)
        .collect::<Vec<_>>();
    let route = NotificationRoute {
        channel,
        endpoint_url: &dest.endpoint_url,
        routing_key: routing_key.map(String::as_str),
        webhook_signing_keys: &webhook_signing_keys,
        quiet_hours_recheck_secs: tuning()?.outbox.quiet_hours_recheck_secs,
    };
    dispatch_notification(route, alert, buttons, quiet, brand_name, egress)
        .await
        .map_err(DispatchError::from)
}

async fn deliver_mail(
    manifest: &SinkManifest,
    dest: &OutboxDestinationSpec,
    suppressions: &Arc<dyn SuppressionList>,
    org_secrets: &BTreeMap<String, String>,
    dispatch: &OutboxDispatchPayload,
    egress: &EgressPolicy,
) -> Result<DeliveryOutcome, DispatchError> {
    let OutboxDispatchPayload::EmailMessage { message } = dispatch else {
        return Err(mismatch(manifest));
    };
    let config = dest
        .sink_kind
        .settings
        .config
        .as_ref()
        .ok_or_else(|| missing_setting(manifest, "config"))?;
    let mailer = SmtpSmartHostMailer {
        config: config.clone(),
        secrets: filter_smtp_secrets(&config.auth, org_secrets)?,
        suppressions: Arc::clone(suppressions),
        custom_tls_config: None,
        egress: egress.clone(),
    };
    mailer.send_mail(message).await?;
    Ok(DeliveryOutcome::Delivered {
        http_status: 250,
        bytes_sent: 1,
    })
}
