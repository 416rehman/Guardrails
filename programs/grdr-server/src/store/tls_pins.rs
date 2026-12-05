// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Which server certificate keys each device accepts, kept in the shared store so every replica
//! counts the same confirmations, and the gate that lets the device listener serve a new key.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use grdr_model::error::CODE_CONFLICT;
use grdr_model::{AuditEntry, CodedError};

use crate::auth::AuthContext;

use super::AppState;
use super::kv::{Expect, KvError};

const DEVICE_PINS: &str = "server_tls_device_pins";
const ROTATION: &str = "server_tls_rotation";
const APPROVED_NEXT_PIN: &str = "approved_next_pin";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct DevicePins {
    pins: Vec<String>,
}

/// How far the devices that pin the server certificate are in accepting the waiting key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RotationProgress {
    pub(crate) serving_pin: Option<String>,
    pub(crate) next_pin: Option<String>,
    pub(crate) pinning_devices: u64,
    pub(crate) confirmed_devices: u64,
    pub(crate) required_devices: u64,
    pub(crate) switch_approved: bool,
}

impl RotationProgress {
    fn gate_open(&self) -> bool {
        self.next_pin.is_some()
            && (self.switch_approved || self.confirmed_devices >= self.required_devices)
    }
}

impl AppState {
    /// Stores the pins a device reported in a check-in, writing only when they changed.
    pub(crate) fn record_device_tls_pins(
        &self,
        device_id: &str,
        pins: &[String],
    ) -> Result<(), CodedError> {
        let stored = self
            .kv
            .get::<DevicePins>(DEVICE_PINS, device_id)
            .map_err(coded)?;
        if stored
            .as_ref()
            .map_or(pins.is_empty(), |v| v.value.pins == pins)
        {
            return Ok(());
        }
        let value = DevicePins {
            pins: pins.to_vec(),
        };
        self.kv
            .put(DEVICE_PINS, device_id, Expect::Any, &value)
            .map(drop)
            .map_err(coded)
    }

    pub(crate) async fn server_certificate_rotation(&self) -> Result<RotationProgress, CodedError> {
        let next_pin = self.tls_rotation.next_pin();
        let mut progress = RotationProgress {
            serving_pin: self.tls_rotation.serving_pin(),
            next_pin: next_pin.clone(),
            ..RotationProgress::default()
        };
        let mut reported: BTreeMap<String, DevicePins> = self
            .kv
            .list::<DevicePins>(DEVICE_PINS, "")
            .map_err(coded)?
            .into_iter()
            .map(|(id, record)| (id, record.value))
            .collect();
        let guard = self.inner.read().await;
        for device in &guard.devices {
            let Some(record) = reported.remove(&device.id) else {
                continue;
            };
            if record.pins.is_empty() {
                continue;
            }
            progress.pinning_devices = progress.pinning_devices.saturating_add(1);
            if next_pin
                .as_ref()
                .is_some_and(|pin| record.pins.contains(pin))
            {
                progress.confirmed_devices = progress.confirmed_devices.saturating_add(1);
            }
        }
        drop(guard);
        let percent = self.limits.server.tls.rotation_min_ack_percent;
        progress.required_devices = progress
            .pinning_devices
            .saturating_mul(percent)
            .div_ceil(100);
        progress.switch_approved = match &next_pin {
            Some(pin) => self
                .kv
                .get::<String>(ROTATION, APPROVED_NEXT_PIN)
                .map_err(coded)?
                .is_some_and(|approved| &approved.value == pin),
            None => false,
        };
        Ok(progress)
    }

    /// Opens the listener's gate once enough devices confirmed the waiting key or an Operator
    /// approved it.
    pub(crate) async fn refresh_server_certificate_gate(
        &self,
    ) -> Result<RotationProgress, CodedError> {
        let progress = self.server_certificate_rotation().await?;
        if progress.gate_open()
            && let Some(pin) = &progress.next_pin
        {
            self.tls_rotation.open(pin);
        }
        Ok(progress)
    }

    pub(crate) async fn approve_server_certificate_switch(
        &self,
        next_pin: &str,
        auth: &AuthContext,
    ) -> Result<RotationProgress, CodedError> {
        let waiting = self.tls_rotation.next_pin();
        if waiting.as_deref() != Some(next_pin.trim()) || next_pin.trim().is_empty() {
            return Err(CodedError::new(
                CODE_CONFLICT,
                "No server certificate with that key is waiting to be served.",
                "Read the rotation progress again and approve the key it reports.",
            ));
        }
        let pin = next_pin.trim().to_owned();
        self.kv
            .put(ROTATION, APPROVED_NEXT_PIN, Expect::Any, &pin)
            .map_err(coded)?;
        let mut guard = self.inner.write().await;
        guard.audit.insert(
            0,
            AuditEntry {
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: Timestamp::now(),
                kind: "operator.server_certificate.switch_approved".to_owned(),
                actor: auth.principal_id.clone(),
                summary: "Approved serving the new server certificate before every pinning device confirmed it".to_owned(),
                target: pin,
            },
        );
        self.persist_store(&guard)?;
        drop(guard);
        self.refresh_server_certificate_gate().await
    }
}

/// Re-checks the gate while a new key waits, every TLS reload interval.
pub(crate) async fn run_server_certificate_gate(state: AppState) {
    let interval_ms = state.limits.server.tls.reload_interval_ms;
    let mut interval = tokio::time::interval(std::time::Duration::from_millis(interval_ms));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        if state.tls_rotation.next_pin().is_none() {
            continue;
        }
        if let Err(err) = state.refresh_server_certificate_gate().await {
            tracing::warn!(code = %err.code, message = %err.message, "Server certificate rotation check failed");
        }
    }
}

fn coded(err: KvError) -> CodedError {
    match err {
        KvError::Storage(coded) => coded,
        KvError::Mismatch { .. } => CodedError::new(
            CODE_CONFLICT,
            "Server certificate rotation state changed during the update.",
            "Retry.",
        ),
    }
}
