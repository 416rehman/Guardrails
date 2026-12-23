// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Per-device hourly new-artefact Block circuit breaker (`docs/design/14`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{CODE_INTEL_BREAKER_OPEN, IntelError, intel_limits};

pub const ONE_HOUR_MS: i64 = 3_600_000;
const MAX_BREAKER_DEVICES: usize = 1_024;
const MAX_BREAKER_ENTRIES_PER_DEVICE: usize = 64;
const MAX_DEVICE_ID_BYTES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakerState {
    Closed,
    Tripped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakerFinding {
    pub code: String,
    pub device_id: String,
    pub activation_epoch: u64,
    pub trigger_value: String,
    pub tripped_at_ms: i64,
    pub count_in_window: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakerEvent {
    pub state: BreakerState,
    pub finding: Option<BreakerFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BreakerHit {
    activation_epoch: u64,
    canonical_value: String,
    seen_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct DeviceBreakerState {
    hits: Vec<BreakerHit>,
    last_seen_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakerSnapshot {
    per_device: BTreeMap<String, DeviceBreakerState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IntelCircuitBreaker {
    per_device: BTreeMap<String, DeviceBreakerState>,
}

impl IntelCircuitBreaker {
    /// Tracks distinct `(activation_epoch, canonical_value)` `Block` activations per device
    /// within one hour, returning `Err(IntelError::BreakerOpen)` once more than `intel.breaker_hourly_blocks_max`
    /// distinct artefacts fire.
    pub fn record_new_block(
        &mut self,
        device_id: &str,
        activation_epoch: u64,
        canonical_value: &str,
        now_ms: i64,
    ) -> Result<BreakerState, IntelError> {
        let ev =
            self.record_new_block_event(device_id, activation_epoch, canonical_value, now_ms)?;
        if ev.finding.is_some() {
            return Err(IntelError::BreakerOpen(
                "hourly Block activation cap exceeded for device".into(),
            ));
        }
        Ok(ev.state)
    }

    /// Tracks distinct `(activation_epoch, canonical_value)` activations per device and emits
    /// a structured [`BreakerFinding`] when the per-activation hourly cap trips.
    pub fn record_new_block_event(
        &mut self,
        device_id: &str,
        activation_epoch: u64,
        canonical_value: &str,
        now_ms: i64,
    ) -> Result<BreakerEvent, IntelError> {
        if now_ms < 0 {
            return Err(IntelError::BreakerOpen(
                "negative timestamp rejected by circuit breaker".into(),
            ));
        }
        let hourly_cap = hourly_block_cap()?;
        if device_id.trim().is_empty()
            || device_id.len() > MAX_DEVICE_ID_BYTES
            || device_id.chars().any(char::is_control)
        {
            return Err(IntelError::BreakerOpen("invalid device_id".into()));
        }
        if !self.per_device.contains_key(device_id) && self.per_device.len() >= MAX_BREAKER_DEVICES
        {
            self.evict_oldest_device();
        }
        let state = self.per_device.entry(device_id.to_owned()).or_default();
        state.last_seen_ms = state.last_seen_ms.max(now_ms);
        let cutoff = state.last_seen_ms.saturating_sub(ONE_HOUR_MS);
        state.hits.retain(|hit| hit.seen_at_ms >= cutoff);

        if let Some(existing) = state.hits.iter_mut().find(|hit| {
            hit.activation_epoch == activation_epoch && hit.canonical_value == canonical_value
        }) {
            existing.seen_at_ms = existing.seen_at_ms.max(state.last_seen_ms);
            let epoch_hits = state
                .hits
                .iter()
                .filter(|hit| hit.activation_epoch == activation_epoch)
                .count();
            return Ok(BreakerEvent {
                state: if epoch_hits > hourly_cap {
                    BreakerState::Tripped
                } else {
                    BreakerState::Closed
                },
                finding: None,
            });
        }

        let epoch_hits_before = state
            .hits
            .iter()
            .filter(|hit| hit.activation_epoch == activation_epoch)
            .count();
        let will_trip = epoch_hits_before >= hourly_cap;
        if state.hits.len() < MAX_BREAKER_ENTRIES_PER_DEVICE {
            state.hits.push(BreakerHit {
                activation_epoch,
                canonical_value: canonical_value.to_owned(),
                seen_at_ms: state.last_seen_ms,
            });
        }
        let finding = will_trip.then(|| BreakerFinding {
            code: CODE_INTEL_BREAKER_OPEN.to_owned(),
            device_id: device_id.to_owned(),
            activation_epoch,
            trigger_value: canonical_value.to_owned(),
            tripped_at_ms: state.last_seen_ms,
            count_in_window: epoch_hits_before.saturating_add(1),
        });
        Ok(BreakerEvent {
            state: if will_trip {
                BreakerState::Tripped
            } else {
                BreakerState::Closed
            },
            finding,
        })
    }

    pub fn state(&self, device_id: &str, now_ms: i64) -> Result<BreakerState, IntelError> {
        let hourly_cap = hourly_block_cap()?;
        let count = self.per_device.get(device_id).map_or(0, |s| {
            let monotonic_now = s.last_seen_ms.max(now_ms);
            let cutoff = monotonic_now.saturating_sub(ONE_HOUR_MS);
            s.hits.iter().filter(|hit| hit.seen_at_ms >= cutoff).count()
        });
        Ok(if count > hourly_cap {
            BreakerState::Tripped
        } else {
            BreakerState::Closed
        })
    }

    #[must_use]
    pub fn tracked_devices(&self) -> usize {
        self.per_device.len()
    }

    #[must_use]
    pub fn to_snapshot(&self) -> BreakerSnapshot {
        BreakerSnapshot {
            per_device: self.per_device.clone(),
        }
    }

    #[must_use]
    pub fn from_snapshot(snapshot: BreakerSnapshot) -> Self {
        let mut per_device = snapshot.per_device;
        while per_device.len() > MAX_BREAKER_DEVICES {
            let oldest = per_device
                .iter()
                .min_by_key(|(_, st)| st.last_seen_ms)
                .map(|(k, _)| k.clone());
            let Some(key) = oldest else {
                break;
            };
            per_device.remove(&key);
        }
        Self { per_device }
    }

    fn evict_oldest_device(&mut self) {
        let oldest = self
            .per_device
            .iter()
            .min_by_key(|(_, st)| st.last_seen_ms)
            .map(|(k, _)| k.clone());
        if let Some(key) = oldest {
            self.per_device.remove(&key);
        }
    }
}

fn hourly_block_cap() -> Result<usize, IntelError> {
    intel_limits()
        .map(|limits| limits.breaker_hourly_blocks_max)
        .map_err(|msg| IntelError::BreakerOpen(msg.into()))
}
