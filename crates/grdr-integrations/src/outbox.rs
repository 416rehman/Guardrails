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
    pub state: OutboxItemState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportCursor {
    pub destination_id: String,
    pub stream: ExportStream,
    pub last_acked_revision: u64,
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
    cursors: BTreeMap<ExportStream, ExportCursor>,
    record_cursors: BTreeMap<(ExportStream, String), ExportCursor>,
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
            cursors: BTreeMap::new(),
            record_cursors: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn circuit_state(&self) -> &CircuitState {
        &self.circuit
    }

    #[must_use]
    pub fn cursor(&self, stream: ExportStream) -> Option<&ExportCursor> {
        self.cursors.get(&stream)
    }

    #[must_use]
    pub fn record_cursor(&self, stream: ExportStream, record_id: &str) -> Option<&ExportCursor> {
        self.record_cursors.get(&(stream, record_id.to_owned()))
    }

    #[must_use]
    pub fn item(&self, item_id: &str) -> Option<&OutboxItem> {
        self.items.get(item_id)
    }

    /// True when `item_id` is already queued or there is room for one more item.
    #[must_use]
    pub fn can_accept(&self, item_id: &str) -> bool {
        self.items.contains_key(item_id) || self.items.len() < self.limits.max_items
    }

    pub fn enqueue(&mut self, envelope: ExportEnvelope) -> Result<String, IntegrationError> {
        if envelope.dedup_key.trim().is_empty() || envelope.record_id.trim().is_empty() {
            return Err(IntegrationError::OutboxState(
                "dedup_key and record_id must be non-empty".into(),
            ));
        }
        let item_id = envelope.dedup_key.clone();
        if self.items.contains_key(&item_id) {
            return Ok(item_id);
        }
        if self.items.len() >= self.limits.max_items {
            return Err(IntegrationError::OutboxState(format!(
                "outbox item capacity {} reached",
                self.limits.max_items
            )));
        }
        let item = OutboxItem {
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
                self.release_half_open_probe();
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
        self.advance_circuit_on_success();
        self.advance_cursor(&current.envelope, now);
        self.items.insert(
            item_id.to_owned(),
            OutboxItem {
                state: OutboxItemState::Delivered { delivered_at: now },
                ..current
            },
        );
        Ok(())
    }

    pub fn record_retryable_failure(
        &mut self,
        item_id: &str,
        now: Timestamp,
    ) -> Result<(), IntegrationError> {
        self.queued(item_id)?;
        self.trip_circuit_on_failure(now);
        Ok(())
    }

    pub fn record_dead_letter(
        &mut self,
        item_id: &str,
        reason: String,
        now: Timestamp,
    ) -> Result<(), IntegrationError> {
        let current = self.queued(item_id)?;
        self.release_half_open_probe();
        self.items.insert(
            item_id.to_owned(),
            OutboxItem {
                state: OutboxItemState::DeadLettered {
                    reason,
                    dead_lettered_at: now,
                },
                ..current
            },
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

    fn advance_cursor(&mut self, env: &ExportEnvelope, now: Timestamp) {
        let cursor = ExportCursor {
            destination_id: self.destination_id.clone(),
            stream: env.stream,
            last_acked_revision: env.revision,
            last_dedup_key: env.dedup_key.clone(),
            updated_at: now,
        };
        if self
            .cursors
            .get(&env.stream)
            .is_none_or(|c| env.revision >= c.last_acked_revision)
        {
            self.cursors.insert(env.stream, cursor.clone());
        }
        let rec_key = (env.stream, env.record_id.clone());
        let should_update_record = self
            .record_cursors
            .get(&rec_key)
            .is_none_or(|c| env.revision >= c.last_acked_revision);
        if should_update_record
            && (self.record_cursors.contains_key(&rec_key)
                || self.record_cursors.len() < self.limits.max_cursors)
        {
            self.record_cursors.insert(rec_key, cursor);
        }
    }
}
