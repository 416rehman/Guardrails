// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use grdr_crypto::SigningKeypair;
use grdr_export::codecs::StreamExportEnvelope;
use grdr_export::egress::EgressPolicy;
use grdr_export::redaction::{RedactionPolicy, redact_untrusted_text};
use grdr_export::replay::deliver_syslog_rfc5425;
use grdr_export::sinks::{
    DeliveryOutcome as ExportDeliveryOutcome, HttpExportConfig, OtlpWireFormat,
    deliver_chronicle_udm, deliver_elastic_bulk, deliver_otlp_http, deliver_splunk_hec,
    deliver_webhook_ed25519,
};
use grdr_integrations::grc::GrcPushEnvelope;
use grdr_integrations::mailer::{
    AddressSuppressionLedger, MailMessage, SmtpAuthMode, SmtpSmartHostConfig, SmtpSmartHostMailer,
};
use grdr_integrations::manifest::SecretRef;
use grdr_integrations::notifications::{
    ChatButtonPolicy, NotificationAlert, NotificationChannelKind, PagingDecision, QuietHoursPolicy,
    dispatch_notification,
};
use grdr_integrations::outbox::{CircuitBreakerConfig, CircuitState, OutboxQueue, RetryPolicy};
use grdr_jobs::SqliteJobJournal;
use grdr_model::CodedError;
use grdr_ports::{JobPort, JobRecord, JobState, OrgId, SingleCtx};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::store::OutboxStore;
use crate::store::{AppState, StorageBackend};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OutboxSinkKind {
    WebhookEd25519,
    SplunkHec {
        secret_ref: SecretRef,
        index: String,
    },
    OtlpHttpJson,
    OtlpHttpProtobuf,
    ChronicleUdm {
        secret_ref: SecretRef,
    },
    ElasticBulk,
    SyslogRfc5425 {
        port: u16,
        use_tls: bool,
    },
    Notification(NotificationChannelKind),
    SmtpSmartHost {
        config: SmtpSmartHostConfig,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxDestinationSpec {
    pub destination_id: String,
    pub endpoint_url: String,
    pub allow_private_ranges: bool,
    pub host_constraints: Vec<String>,
    pub sink_kind: OutboxSinkKind,
    pub paused: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "dispatch_kind",
    content = "dispatch_data",
    rename_all = "snake_case"
)]
pub enum OutboxDispatchPayload {
    GrcEnvelope(GrcPushEnvelope),
    ExportEnvelopes {
        envelopes: Vec<StreamExportEnvelope>,
    },
    ChronicleBatch {
        body_json: String,
    },
    ElasticBulk {
        ndjson_body: String,
    },
    SyslogLines {
        rfc5424_lines: Vec<String>,
    },
    Notification {
        alert: NotificationAlert,
        routing_key: Option<String>,
        buttons: ChatButtonPolicy,
        quiet: QuietHoursPolicy,
        brand_name: String,
    },
    EmailMessage {
        message: MailMessage,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredJobEnvelope {
    pub destination_id: String,
    pub dedup_key: String,
    pub dispatch: OutboxDispatchPayload,
    pub attempt_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredOutboxJob {
    pub item_id: String,
    pub destination_id: String,
    pub dedup_key: String,
    pub organisation_id: String,
    pub dispatch: OutboxDispatchPayload,
    pub attempts: u32,
    pub next_attempt_at_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLetterEntry {
    pub item_id: String,
    pub destination_id: String,
    pub dedup_key: String,
    pub reason: String,
    pub dead_lettered_at_secs: i64,
    pub stored_job: StoredOutboxJob,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxDrainSummary {
    pub processed: usize,
    pub delivered: usize,
    pub retried: usize,
    pub dead_lettered: usize,
    pub awaiting_endpoint: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationRuntimeSnapshot {
    pub destination_id: String,
    pub configured: bool,
    pub paused: bool,
    pub circuit_state: CircuitState,
    pub queued_count: usize,
    pub delivered_count: u64,
    pub dead_letter_count: usize,
    pub last_error: Option<String>,
}

fn filter_smtp_secrets(
    auth: &SmtpAuthMode,
    org_secrets: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, String> {
    match auth {
        SmtpAuthMode::None => Ok(BTreeMap::new()),
        SmtpAuthMode::Plain { secret_ref, .. } | SmtpAuthMode::Login { secret_ref, .. } => {
            let val = org_secrets
                .get(&secret_ref.key)
                .ok_or_else(|| format!("missing org SMTP secret_ref `{}`", secret_ref.key))?;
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
) -> Result<ExportDeliveryOutcome, String> {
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
            let body = serde_json::to_string(env).map_err(|e| e.to_string())?;
            deliver_webhook_ed25519(&cfg, &env.dedup_key, &body, signing_key, now.as_second())
                .await
                .map_err(|e| e.to_string())
        }
        (
            OutboxDispatchPayload::ExportEnvelopes { envelopes: envs },
            OutboxSinkKind::WebhookEd25519,
        ) => {
            let body = serde_json::to_string(envs).map_err(|e| e.to_string())?;
            deliver_webhook_ed25519(&cfg, dedup_key, &body, signing_key, now.as_second())
                .await
                .map_err(|e| e.to_string())
        }
        (
            OutboxDispatchPayload::ExportEnvelopes { envelopes: envs },
            OutboxSinkKind::SplunkHec { secret_ref, index },
        ) => {
            let hec_token = org_secrets
                .get(&secret_ref.key)
                .ok_or_else(|| format!("missing org Splunk HEC secret_ref `{}`", secret_ref.key))?;
            deliver_splunk_hec(&cfg, hec_token, index, envs)
                .await
                .map_err(|e| e.to_string())
        }
        (
            OutboxDispatchPayload::ExportEnvelopes { envelopes: envs },
            OutboxSinkKind::OtlpHttpJson,
        ) => deliver_otlp_http(&cfg, OtlpWireFormat::Json, envs)
            .await
            .map_err(|e| e.to_string()),
        (
            OutboxDispatchPayload::ExportEnvelopes { envelopes: envs },
            OutboxSinkKind::OtlpHttpProtobuf,
        ) => deliver_otlp_http(&cfg, OtlpWireFormat::Protobuf, envs)
            .await
            .map_err(|e| e.to_string()),
        (
            OutboxDispatchPayload::ChronicleBatch { body_json },
            OutboxSinkKind::ChronicleUdm { secret_ref },
        ) => {
            let bearer_token = org_secrets
                .get(&secret_ref.key)
                .ok_or_else(|| format!("missing org Chronicle secret_ref `{}`", secret_ref.key))?;
            deliver_chronicle_udm(&cfg, bearer_token, body_json)
                .await
                .map_err(|e| e.to_string())
        }
        (OutboxDispatchPayload::ElasticBulk { ndjson_body }, OutboxSinkKind::ElasticBulk) => {
            deliver_elastic_bulk(&cfg, ndjson_body)
                .await
                .map_err(|e| e.to_string())
        }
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
            .map_err(|e| e.to_string())?;
            Ok(ExportDeliveryOutcome::Delivered {
                http_status: 200,
                bytes_sent: sent,
            })
        }
        (
            OutboxDispatchPayload::Notification {
                alert,
                routing_key,
                buttons,
                quiet,
                brand_name,
            },
            OutboxSinkKind::Notification(channel),
        ) => {
            let policy = grdr_integrations::transport::HttpTransportPolicy {
                allow_private_ranges: dest.allow_private_ranges,
                host_constraints: dest.host_constraints.clone(),
                ..Default::default()
            };
            let decision = dispatch_notification(
                *channel,
                &dest.endpoint_url,
                routing_key.as_deref(),
                alert,
                buttons,
                quiet,
                brand_name,
                &policy,
            )
            .await
            .map_err(|e| e.to_string())?;
            match decision {
                PagingDecision::SendNow => Ok(ExportDeliveryOutcome::Delivered {
                    http_status: 200,
                    bytes_sent: 1,
                }),
                PagingDecision::DeferredQuietHours => Ok(ExportDeliveryOutcome::RetryableFailure {
                    http_status: 429,
                    retry_after_secs: Some(300),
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
            mailer.send_mail(message).await.map_err(|e| e.to_string())?;
            Ok(ExportDeliveryOutcome::Delivered {
                http_status: 250,
                bytes_sent: 1,
            })
        }
        _ => Err("mismatched outbox payload and sink kind".to_owned()),
    }
}

#[must_use]
pub fn empty_snapshot(dest_id: &str) -> DestinationRuntimeSnapshot {
    DestinationRuntimeSnapshot {
        destination_id: dest_id.to_owned(),
        configured: false,
        paused: false,
        circuit_state: CircuitState::Closed {
            consecutive_failures: 0,
        },
        queued_count: 0,
        delivered_count: 0,
        dead_letter_count: 0,
        last_error: None,
    }
}

pub fn storage_key_for_state(state: &AppState) -> String {
    match &state.backend {
        StorageBackend::Memory => format!("mem:{:p}", Arc::as_ptr(&state.inner)),
        StorageBackend::Disk(dir) => format!("disk:{}", dir.display()),
        StorageBackend::Ha { state_dir, .. } => format!("ha:{}", state_dir.display()),
        StorageBackend::Distributed { state_dir, .. } => format!("dist:{}", state_dir.display()),
    }
}

pub fn open_journal_and_store(
    backend: &StorageBackend,
) -> Result<(SqliteJobJournal, OutboxStore), CodedError> {
    let journal = match backend {
        StorageBackend::Memory => SqliteJobJournal::open_in_memory()?,
        StorageBackend::Disk(dir) => SqliteJobJournal::open(&dir.join("outbox-jobs.sqlite3"))?,
        StorageBackend::Ha { state_dir, .. } | StorageBackend::Distributed { state_dir, .. } => {
            SqliteJobJournal::open(&state_dir.join("outbox-jobs.sqlite3"))?
        }
    };
    let store = OutboxStore::open_for_backend(backend)?;
    Ok((journal, store))
}

pub fn resolve_org_id(raw: &str) -> Result<OrgId, CodedError> {
    OrgId::new(raw)
}

pub fn env_seeded_destinations() -> Result<Vec<(OrgId, OutboxDestinationSpec)>, CodedError> {
    let mut specs = Vec::new();
    let seed_org_raw =
        std::env::var("GRDR_OUTBOX_ORG_ID").unwrap_or_else(|_| "org_default".to_owned());
    for (env_var, dest_id) in [
        ("GRDR_OUTBOX_CISO_ASSISTANT_URL", "ciso-assistant"),
        ("GRDR_OUTBOX_PROBO_URL", "probo"),
    ] {
        if let Ok(url) = std::env::var(env_var)
            && !url.trim().is_empty()
        {
            let org_id = resolve_org_id(&seed_org_raw)?;
            specs.push((
                org_id,
                OutboxDestinationSpec {
                    destination_id: dest_id.to_owned(),
                    endpoint_url: url,
                    allow_private_ranges: false,
                    host_constraints: Vec::new(),
                    sink_kind: OutboxSinkKind::WebhookEd25519,
                    paused: false,
                },
            ));
        }
    }
    Ok(specs)
}

fn norm_org_slug(raw: &str) -> String {
    raw.trim().replace('-', "_").to_ascii_lowercase()
}

pub async fn sync_connector_records(
    state: &AppState,
    snapshots: &BTreeMap<(OrgId, String), DestinationRuntimeSnapshot>,
    scope_org: Option<&OrgId>,
    now: Timestamp,
) {
    let mut store_guard = state.inner.write().await;
    if let Some(ref mut comp) = store_guard.surfaces.compliance {
        let surface_org = comp
            .legal_holds
            .first()
            .map(|h| h.organisation.as_str())
            .or_else(|| {
                comp.subject_requests
                    .first()
                    .map(|r| r.organisation.as_str())
            })
            .unwrap_or("org_default");
        let target_org_norm = match scope_org {
            Some(org) => norm_org_slug(org.as_str()),
            None => norm_org_slug(surface_org),
        };
        for ((snap_org, dest_id), snap) in snapshots {
            if norm_org_slug(snap_org.as_str()) != target_org_norm {
                continue;
            }
            if let Some(conn) = comp.connectors.iter_mut().find(|c| c.id == *dest_id) {
                conn.queued_items = u32::try_from(snap.queued_count).unwrap_or(u32::MAX);
                conn.delivered_items = u32::try_from(snap.delivered_count).unwrap_or(u32::MAX);
                conn.circuit_state = match snap.circuit_state {
                    CircuitState::Closed { .. } => "closed".to_owned(),
                    CircuitState::Open { .. } => "open".to_owned(),
                    CircuitState::HalfOpen { .. } => "half_open".to_owned(),
                };
                if snap.delivered_count > 0 {
                    conn.last_delivery_at = Some(now.to_string());
                }
                if let Some(ref err) = snap.last_error {
                    conn.summary = redact_untrusted_text(err, RedactionPolicy::StrictP8);
                }
            }
        }
    }
}

pub fn collect_touched_snapshots(
    worker: &crate::store::surfaces_exports::outbox::OutboxWorker,
    keys: &BTreeSet<(OrgId, String)>,
) -> BTreeMap<(OrgId, String), DestinationRuntimeSnapshot> {
    let mut out = BTreeMap::new();
    for (org_id, dest_id) in keys {
        out.insert(
            (org_id.clone(), dest_id.clone()),
            worker.snapshot_destination(org_id, dest_id),
        );
    }
    out
}

pub fn ensure_dest_queue<'a>(
    queues: &'a mut BTreeMap<String, OutboxQueue>,
    dest_id: &str,
) -> &'a mut OutboxQueue {
    queues.entry(dest_id.to_owned()).or_insert_with(|| {
        OutboxQueue::new(
            dest_id,
            RetryPolicy {
                name: "export-delivery".to_owned(),
                base_delay_ms: 1_000,
                max_delay_ms: 300_000,
                max_attempts: 8,
            },
            CircuitBreakerConfig {
                failure_threshold: 3,
                open_cooldown_secs: 60,
                half_open_success_threshold: 1,
            },
        )
    })
}

pub fn journal_complete_delivery(
    journal: &SqliteJobJournal,
    ctx: &SingleCtx,
    claimed: Option<&JobRecord>,
    attempt: u32,
    http_status: u16,
    bytes_sent: usize,
    now: Timestamp,
) -> Result<(), CodedError> {
    if let Some(c) = claimed
        && let JobState::Running { fence, .. } = c.state
    {
        let step = json!({ "http_status": http_status, "bytes_sent": bytes_sent }).to_string();
        journal.record_step(
            ctx,
            &c.id,
            attempt,
            "deliver",
            fence,
            &step,
            now.as_millisecond(),
        )?;
        journal.complete(ctx, &c.id, fence, now.as_millisecond())?;
    }
    Ok(())
}

pub fn journal_fail_delivery(
    journal: &SqliteJobJournal,
    ctx: &SingleCtx,
    claimed: Option<&JobRecord>,
    code: &str,
    reason: &str,
    now: Timestamp,
) -> Result<(), CodedError> {
    if let Some(c) = claimed
        && let JobState::Running { fence, .. } = c.state
    {
        journal.fail(ctx, &c.id, fence, code, reason, now.as_millisecond())?;
    }
    Ok(())
}
