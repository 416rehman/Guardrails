// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::sha256_hex;
use grdr_export::codecs::StreamExportEnvelope;
use grdr_integrations::grc::GrcPushEnvelope;
use grdr_integrations::mailer::{MailMessage, SmtpSmartHostConfig};
use grdr_integrations::manifest::SecretRef;
use grdr_integrations::notifications::{
    ChatButtonPolicy, NotificationAlert, NotificationChannelKind, NotificationSigningKeys,
    QuietHoursPolicy,
};
use grdr_integrations::outbox::{CircuitState, OutboxLimits, OutboxQueue};
use grdr_model::CodedError;
use grdr_model::error::CODE_POLICY_DENIED;
use grdr_ports::{JobPort, JobRecord, JobState, OrgId, SingleCtx};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::tuning::tuning;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OutboxSinkKind {
    WebhookEd25519,
    SplunkHec {
        secret_ref: SecretRef,
        index: String,
        #[serde(default, alias = "useACK")]
        use_ack: bool,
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
    Notification {
        channel: NotificationChannelKind,
        signing: Option<NotificationSigningKeys>,
    },
    SmtpSmartHost {
        config: SmtpSmartHostConfig,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxDestinationSpec {
    pub destination_id: String,
    pub endpoint_url: String,
    pub host_constraints: Vec<String>,
    pub sink_kind: OutboxSinkKind,
    pub paused: bool,
}

impl OutboxDestinationSpec {
    /// Digest of where and how items are sent. Items queued for one route must never follow a
    /// change of route, because they were created for the old recipient. The digest keeps the
    /// endpoint, which is a secret, out of stored dead letters.
    #[must_use]
    pub fn route_fingerprint(&self) -> String {
        let sink = match &self.sink_kind {
            OutboxSinkKind::Notification { channel, .. } => {
                json!({ "kind": "notification", "channel": channel })
            }
            other => json!(other),
        };
        let route = json!([self.endpoint_url, sink, self.host_constraints]);
        sha256_hex(route.to_string().as_bytes())
    }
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
    /// Journal claims that ended in a delivery try or a deferral. Claims beyond this count
    /// ended in a local failure.
    #[serde(default)]
    pub settled_claims: u32,
    #[serde(default)]
    pub route_fingerprint: String,
    pub dispatch: OutboxDispatchPayload,
    pub attempt_count: u32,
    #[serde(default)]
    pub ack: Option<super::deliver::PendingAck>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredOutboxJob {
    pub item_id: String,
    pub destination_id: String,
    pub dedup_key: String,
    #[serde(default)]
    pub route_fingerprint: String,
    pub organisation_id: String,
    pub dispatch: OutboxDispatchPayload,
    pub attempts: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLetterEntry {
    pub item_id: String,
    pub destination_id: String,
    pub dedup_key: String,
    pub reason: String,
    pub dead_lettered_at_secs: i64,
    pub stored_job: StoredOutboxJob,
    #[serde(default)]
    pub route_fingerprint: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxDrainSummary {
    pub processed: usize,
    pub delivered: usize,
    pub retried: usize,
    pub dead_lettered: usize,
    pub deferred: usize,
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
    pub last_delivery_at: Option<Timestamp>,
    pub dead_letter_count: usize,
    pub last_error: Option<String>,
}

impl OutboxDispatchPayload {
    pub fn check_organisation(&self, org: &OrgId) -> Result<(), CodedError> {
        let matches = match self {
            Self::GrcEnvelope(env) => env.organization_id == org.as_str(),
            Self::ExportEnvelopes { envelopes } => {
                envelopes.iter().all(|env| env.organisation == org.as_str())
            }
            _ => true,
        };
        if !matches {
            return Err(CodedError::new(
                CODE_POLICY_DENIED,
                "The delivery contains a record from another organisation.",
                "Queue records within their own organisation.",
            ));
        }
        Ok(())
    }

    pub fn revisions(&self) -> Vec<grdr_rel_postgres::OutboxRecordRevision> {
        match self {
            Self::ExportEnvelopes { envelopes } => {
                let mut latest = BTreeMap::new();
                for env in envelopes {
                    let revision = latest
                        .entry((&env.stream, &env.record_id))
                        .or_insert(env.revision);
                    *revision = (*revision).max(env.revision);
                }
                latest
                    .into_iter()
                    .map(|((stream, record_id), revision)| {
                        grdr_rel_postgres::OutboxRecordRevision {
                            stream: stream.clone(),
                            record_id: record_id.clone(),
                            revision,
                        }
                    })
                    .collect()
            }
            _ => Vec::new(),
        }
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
        last_delivery_at: None,
        dead_letter_count: 0,
        last_error: None,
    }
}

pub fn ensure_dest_queue<'a>(
    queues: &'a mut BTreeMap<String, OutboxQueue>,
    dest_id: &str,
) -> Result<&'a mut OutboxQueue, CodedError> {
    ensure_dest_queue_with_limits(queues, dest_id, tuning()?.queue_limits())
}

pub fn ensure_dest_queue_with_limits<'a>(
    queues: &'a mut BTreeMap<String, OutboxQueue>,
    dest_id: &str,
    limits: OutboxLimits,
) -> Result<&'a mut OutboxQueue, CodedError> {
    let breaker = tuning()?.breaker();
    Ok(queues
        .entry(dest_id.to_owned())
        .or_insert_with(|| OutboxQueue::new(dest_id, breaker, limits)))
}

pub fn journal_complete_delivery(
    journal: &dyn JobPort,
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
    journal: &dyn JobPort,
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
