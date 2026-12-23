// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_egress::DeliveryOutcome;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::IntegrationError;

#[path = "outbox_probe.rs"]
mod probe;

pub use probe::Admission;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxLimits {
    pub max_items: usize,
    pub max_cursors: usize,
    pub dedup_ttl_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportStream {
    Finding,
    Incident,
    Decision,
    Response,
    Approval,
    Inventory,
    Health,
    Audit,
    Events,
}

impl ExportStream {
    /// The stream name carried in the export envelope and its dedup key.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Finding => "finding",
            Self::Incident => "incident",
            Self::Decision => "decision",
            Self::Response => "response",
            Self::Approval => "approval",
            Self::Inventory => "inventory",
            Self::Health => "health",
            Self::Audit => "audit",
            Self::Events => "events",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CircuitState {
    Closed {
        consecutive_failures: u32,
    },
    Open {
        opened_at: Timestamp,
        retry_after_at: Timestamp,
        consecutive_failures: u32,
    },
    HalfOpen {
        probes_in_flight: u32,
        probes_succeeded: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    pub failure_threshold: u32,
    pub open_cooldown_secs: i64,
    pub half_open_success_threshold: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportEnvelope {
    pub grdr_export: String,
    pub stream: ExportStream,
    pub record_id: String,
    pub revision: u64,
    pub dedup_key: String,
    pub emitted_at: Timestamp,
    pub organisation: String,
    pub replay: bool,
    pub record: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum OutboxItemState {
    Queued,
    Superseded,
    Delivered {
        delivered_at: Timestamp,
    },
    DeadLettered {
        reason: String,
        dead_lettered_at: Timestamp,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxItem {
    pub item_id: String,
    pub destination_id: String,
    pub envelope: ExportEnvelope,
    pub sequence: u64,
    pub state: OutboxItemState,
}

/// How far one destination has been delivered on one stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckedPosition {
    pub destination_id: String,
    pub stream: ExportStream,
    pub last_acked_revision: u64,
    pub last_acked_sequence: u64,
    pub last_dedup_key: String,
    pub updated_at: Timestamp,
}

#[derive(Debug, Clone)]
pub struct OutboxQueue {
    destination_id: String,
    circuit_config: CircuitBreakerConfig,
    limits: OutboxLimits,
    circuit: CircuitState,
    items: BTreeMap<String, OutboxItem>,
    receipts: BTreeMap<String, DedupReceipt>,
    stream_sequences: BTreeMap<ExportStream, u64>,
    blocked_cursors: BTreeMap<(ExportStream, u64), AckedPosition>,
    cursors: BTreeMap<ExportStream, AckedPosition>,
    record_cursors: BTreeMap<(ExportStream, String), AckedPosition>,
}

#[derive(Debug, Clone)]
struct DedupReceipt {
    expires_at: Timestamp,
    state: OutboxItemState,
}

impl OutboxQueue {
    #[must_use]
    pub fn new(
        destination_id: impl Into<String>,
        circuit_config: CircuitBreakerConfig,
        limits: OutboxLimits,
    ) -> Self {
        Self {
            destination_id: destination_id.into(),
            circuit_config,
            limits,
            circuit: CircuitState::Closed {
                consecutive_failures: 0,
            },
            items: BTreeMap::new(),
            receipts: BTreeMap::new(),
            stream_sequences: BTreeMap::new(),
            blocked_cursors: BTreeMap::new(),
            cursors: BTreeMap::new(),
            record_cursors: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn circuit_state(&self) -> &CircuitState {
        &self.circuit
    }

    #[must_use]
    pub fn cursor(&self, stream: ExportStream) -> Option<&AckedPosition> {
        self.cursors.get(&stream)
    }

    #[must_use]
    pub fn record_cursor(&self, stream: ExportStream, record_id: &str) -> Option<&AckedPosition> {
        self.record_cursors.get(&(stream, record_id.to_owned()))
    }

    #[must_use]
    pub fn item(&self, item_id: &str) -> Option<&OutboxItem> {
        self.items.get(item_id)
    }

    /// True when `item_id` is already queued or there is room for one more item.
    #[must_use]
    pub fn can_accept(&self, item_id: &str, now: Timestamp) -> bool {
        self.items.contains_key(item_id)
            || self
                .receipts
                .get(item_id)
                .is_some_and(|receipt| receipt.expires_at > now)
            || self.items.len() < self.limits.max_items
    }

    #[must_use]
    pub fn terminal_state(&self, item_id: &str) -> Option<&OutboxItemState> {
        self.receipts.get(item_id).map(|receipt| &receipt.state)
    }

    pub fn enqueue(&mut self, envelope: ExportEnvelope) -> Result<String, IntegrationError> {
        if envelope.dedup_key.trim().is_empty() || envelope.record_id.trim().is_empty() {
            return Err(IntegrationError::OutboxState(
                "dedup_key and record_id must be non-empty".into(),
            ));
        }
        let item_id = envelope.dedup_key.clone();
        self.receipts
            .retain(|_, receipt| receipt.expires_at > envelope.emitted_at);
        if self.items.contains_key(&item_id) || self.receipts.contains_key(&item_id) {
            return Ok(item_id);
        }
        if self.items.len() >= self.limits.max_items {
            return Err(IntegrationError::OutboxState(format!(
                "outbox item capacity {} reached",
                self.limits.max_items
            )));
        }
        if self
            .record_cursor(envelope.stream, &envelope.record_id)
            .is_some_and(|cursor| cursor.last_acked_revision >= envelope.revision)
        {
            return Ok(item_id);
        }
        let next = self.stream_sequences.entry(envelope.stream).or_default();
        *next = next
            .checked_add(1)
            .ok_or_else(|| IntegrationError::OutboxState("outbox sequence exhausted".into()))?;
        let item = OutboxItem {
            sequence: *next,
            item_id: item_id.clone(),
            destination_id: self.destination_id.clone(),
            envelope,
            state: OutboxItemState::Queued,
        };
        self.items.insert(item_id.clone(), item);
        Ok(item_id)
    }

    /// Applies a delivery outcome to a queued item.
    pub fn record_delivery(
        &mut self,
        item_id: &str,
        outcome: DeliveryOutcome,
        now: Timestamp,
    ) -> Result<(), IntegrationError> {
        match outcome {
            DeliveryOutcome::Delivered { .. } => self.record_delivered(item_id, now),
            DeliveryOutcome::RetryableFailure { .. } => self.record_retryable_failure(item_id, now),
            DeliveryOutcome::Deferred { .. } => {
                self.queued(item_id)?;
                self.circuit.release_probe();
                Ok(())
            }
            DeliveryOutcome::PartialSuccessRejected { reason, .. } => {
                self.record_dead_letter(item_id, reason, now)
            }
            DeliveryOutcome::DeadLetter {
                http_status,
                reason,
            } => self.record_dead_letter(item_id, format!("HTTP {http_status}: {reason}"), now),
        }
    }

    pub fn record_delivered(
        &mut self,
        item_id: &str,
        now: Timestamp,
    ) -> Result<(), IntegrationError> {
        let current = self.queued(item_id)?;
        self.circuit.record_success(self.circuit_config);
        self.advance_cursor(&current, now);
        self.finish(
            item_id,
            OutboxItemState::Delivered { delivered_at: now },
            now,
        );
        Ok(())
    }

    pub fn record_superseded(
        &mut self,
        item_id: &str,
        now: Timestamp,
    ) -> Result<(), IntegrationError> {
        let current = self.queued(item_id)?;
        self.advance_stream_cursor(&current, None);
        self.finish(item_id, OutboxItemState::Superseded, now);
        Ok(())
    }

    pub fn record_retryable_failure(
        &mut self,
        item_id: &str,
        now: Timestamp,
    ) -> Result<(), IntegrationError> {
        self.queued(item_id)?;
        self.circuit.record_failure(now, self.circuit_config);
        Ok(())
    }

    pub fn record_dead_letter(
        &mut self,
        item_id: &str,
        reason: String,
        now: Timestamp,
    ) -> Result<(), IntegrationError> {
        let current = self.queued(item_id)?;
        self.circuit.release_probe();
        self.advance_stream_cursor(&current, None);
        self.finish(
            item_id,
            OutboxItemState::DeadLettered {
                reason,
                dead_lettered_at: now,
            },
            now,
        );
        Ok(())
    }

    fn queued(&self, item_id: &str) -> Result<OutboxItem, IntegrationError> {
        let current = self
            .items
            .get(item_id)
            .cloned()
            .ok_or_else(|| IntegrationError::OutboxState(format!("unknown item {item_id}")))?;
        if !matches!(current.state, OutboxItemState::Queued) {
            return Err(IntegrationError::OutboxState(format!(
                "item {item_id} is not Queued"
            )));
        }
        Ok(current)
    }

    fn finish(&mut self, item_id: &str, state: OutboxItemState, now: Timestamp) {
        self.items.remove(item_id);
        self.receipts.retain(|_, receipt| receipt.expires_at > now);
        let deadline = now
            .as_millisecond()
            .saturating_add(self.limits.dedup_ttl_ms);
        self.receipts.insert(
            item_id.to_owned(),
            DedupReceipt {
                expires_at: Timestamp::from_millisecond(deadline).unwrap_or(Timestamp::MAX),
                state,
            },
        );
    }

    fn advance_cursor(&mut self, item: &OutboxItem, now: Timestamp) {
        let env = &item.envelope;
        let cursor = AckedPosition {
            destination_id: self.destination_id.clone(),
            stream: env.stream,
            last_acked_revision: env.revision,
            last_acked_sequence: item.sequence,
            last_dedup_key: env.dedup_key.clone(),
            updated_at: now,
        };
        let rec_key = (env.stream, env.record_id.clone());
        if (self.record_cursors.contains_key(&rec_key)
            || self.record_cursors.len() < self.limits.max_cursors)
            && self
                .record_cursors
                .get(&rec_key)
                .is_none_or(|c| c.last_acked_revision < env.revision)
        {
            self.record_cursors.insert(rec_key, cursor.clone());
        }
        self.advance_stream_cursor(item, Some(cursor));
    }

    fn advance_stream_cursor(&mut self, item: &OutboxItem, delivered: Option<AckedPosition>) {
        let stream = item.envelope.stream;
        let highest = self
            .blocked_cursors
            .remove(&(stream, item.sequence))
            .into_iter()
            .chain(delivered)
            .max_by_key(|cursor| cursor.last_acked_sequence);
        let Some(highest) = highest else {
            return;
        };
        // A stretch of acknowledgements behind a pending item needs only its highest cursor.
        let prior = self
            .items
            .values()
            .filter(|pending| pending.envelope.stream == stream && pending.sequence < item.sequence)
            .map(|pending| pending.sequence)
            .max();
        if let Some(prior) = prior {
            let cursor = self
                .blocked_cursors
                .entry((stream, prior))
                .or_insert_with(|| highest.clone());
            if highest.last_acked_sequence > cursor.last_acked_sequence {
                *cursor = highest;
            }
        } else {
            self.cursors.insert(stream, highest);
        }
    }
}
