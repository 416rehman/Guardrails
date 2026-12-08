// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Which server certificate keys each device accepts, and the switch to a staged key. Both live in
//! the shared store, so every replica counts the same confirmations against the same enrolled
//! devices and serves the same key, before and after a restart. Device reports are device data in
//! `tenant_kv`; the switch is a server-wide operator decision in `operator_kv` (`D-70`).

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use grdr_crypto::sha256_hex;
use grdr_model::enrolment::canonical_spki_pin;
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_POLICY_STEP_UP, CODE_STORE_IO};
use grdr_model::{CodedError, ServerTlsReport};
use grdr_ports::operator_namespaces::SERVER_TLS_ROTATION;
use grdr_proto::common::RevisionMeta;

use crate::aip::filter::{FilterRecord, FilterValue};
use crate::aip::pagination::{KeysetItem, SortKeyValue};
use crate::auth::AuthContext;
use crate::connect_error::ApiError;
use crate::routes::rest::etag::check_if_match_raw;
use crate::tls_rotation::{OpenSwitch, ServedKeys};

use super::AppState;
use super::device_credentials::CredentialStatus;
use super::kv::{Expect, KvError, Versioned};

const DEVICE_PINS: &str = "server_tls_device_pins";
const SWITCH: &str = "switch";

/// A device's latest report of the server certificate keys it accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DevicePins {
    pinning: bool,
    accepted: Vec<String>,
    reported_at: Timestamp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum SwitchReason {
    Confirmed,
    Approved,
}

/// The decision to serve the staged key `to` instead of `from`. It holds only while the files
/// still stage `to` behind `from`; putting `from` back alone withdraws it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SwitchRecord {
    from: String,
    to: String,
    reason: SwitchReason,
    actor: Option<String>,
    at: Timestamp,
}

/// A device the server still waits for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct UnconfirmedDevice {
    pub(crate) device_id: String,
    pub(crate) reported_at: Option<Timestamp>,
}

/// How far the active devices that pin the server certificate are in accepting the staged key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct RotationProgress {
    pub(crate) serving_pin: Option<String>,
    pub(crate) next_pin: Option<String>,
    pub(crate) pinning_devices: u64,
    pub(crate) confirmed_devices: u64,
    pub(crate) unreported_devices: u64,
    pub(crate) required_devices: u64,
    pub(crate) switch_approved: bool,
    /// Oldest report first; devices that never reported come first.
    pub(crate) unconfirmed: Vec<UnconfirmedDevice>,
}

impl SwitchRecord {
    fn opens(&self) -> OpenSwitch {
        OpenSwitch {
            from: self.from.clone(),
            to: self.to.clone(),
        }
    }

    fn is_for(&self, serving: &str, next: &str) -> bool {
        self.from == serving && self.to == next
    }
}

impl RotationProgress {
    fn confirmed_enough(&self) -> bool {
        self.next_pin.is_some() && self.confirmed_devices >= self.required_devices
    }
}

impl AppState {
    /// Stores the keys a device reported in a check-in. A report that did not change is rewritten
    /// only after `rotation_report_refresh_ms`, so its time shows when the device was last heard.
    /// Devices that predate the report send none and stay unreported.
    pub(crate) fn record_device_tls_pins(
        &self,
        device_id: &str,
        report: Option<&ServerTlsReport>,
    ) -> Result<(), CodedError> {
        let Some(report) = report else {
            return Ok(());
        };
        let now = Timestamp::now();
        let refresh_ms = self.limits.server.tls.rotation_report_refresh_ms;
        let stored = self
            .kv
            .get::<DevicePins>(DEVICE_PINS, device_id)
            .map_err(coded)?;
        if let Some(stored) = stored
            && stored.value.pinning == report.pinning
            && stored.value.accepted == report.accepted_pins
            && age_ms(stored.value.reported_at, now) < refresh_ms
        {
            return Ok(());
        }
        let value = DevicePins {
            pinning: report.pinning,
            accepted: report.accepted_pins.clone(),
            reported_at: now,
        };
        self.kv
            .put(DEVICE_PINS, device_id, Expect::Any, &value)
            .map_err(coded)?;
        self.tls_rotation.forget_progress();
        Ok(())
    }

    /// Drops a device's report when its credential is revoked.
    pub(crate) fn forget_device_tls_pins(&self, device_id: &str) -> Result<(), CodedError> {
        self.kv.delete(DEVICE_PINS, device_id).map_err(coded)?;
        self.tls_rotation.forget_progress();
        Ok(())
    }

    /// Reads the switch the shared store decided, before the listener first chooses a key.
    pub(crate) fn load_server_certificate_switch(&self) -> Result<(), CodedError> {
        let record = self.switch_record()?;
        self.tls_rotation
            .set_open(record.as_ref().map(SwitchRecord::opens));
        Ok(())
    }

    /// The progress with its revision, which changes with the switch decision and with every
    /// device count, so a cached read never outlives an approval on any replica.
    pub(crate) fn server_certificate_rotation_revision(
        &self,
        tenant: &str,
    ) -> Result<(RotationProgress, RevisionMeta), CodedError> {
        let version = self.stored_switch()?.map_or(0, |record| record.version);
        let progress = self.server_certificate_rotation()?;
        let revision = rotation_revision(tenant, version, &progress)?;
        Ok((progress, revision))
    }

    /// The rotation progress, recounted at most once per `rotation_check_interval_ms`.
    pub(crate) fn server_certificate_rotation(&self) -> Result<RotationProgress, CodedError> {
        let max_age_ms = self.limits.server.tls.rotation_check_interval_ms;
        if let Some(progress) = self.tls_rotation.cached_progress(max_age_ms) {
            return Ok(progress);
        }
        let progress = self.count_rotation(self.switch_record()?.as_ref())?;
        self.tls_rotation.cache_progress(&progress);
        Ok(progress)
    }

    fn count_rotation(
        &self,
        record: Option<&SwitchRecord>,
    ) -> Result<RotationProgress, CodedError> {
        let keys = self.tls_rotation.keys();
        let mut progress = RotationProgress {
            serving_pin: keys.as_ref().map(|keys| keys.serving().pin.clone()),
            ..RotationProgress::default()
        };
        let Some(ServedKeys::Staged { serving, next }) = keys else {
            return Ok(progress);
        };
        progress.next_pin = Some(next.pin.clone());
        progress.switch_approved = record.is_some_and(|record| {
            record.is_for(&serving.pin, &next.pin) && record.reason == SwitchReason::Approved
        });
        let reports = self.device_pin_reports()?;
        for (id, device) in self.credentials()?.devices {
            if !matches!(device.status, CredentialStatus::Active) {
                continue;
            }
            match reports.get(&id) {
                None => {
                    progress.unreported_devices = progress.unreported_devices.saturating_add(1);
                    progress.unconfirmed.push(UnconfirmedDevice {
                        device_id: id,
                        reported_at: None,
                    });
                }
                Some(report) if !report.pinning => {}
                Some(report) => {
                    progress.pinning_devices = progress.pinning_devices.saturating_add(1);
                    if report.accepted.contains(&next.pin) {
                        progress.confirmed_devices = progress.confirmed_devices.saturating_add(1);
                    } else {
                        progress.unconfirmed.push(UnconfirmedDevice {
                            device_id: id,
                            reported_at: Some(report.reported_at),
                        });
                    }
                }
            }
        }
        progress
            .unconfirmed
            .sort_by(|a, b| (a.reported_at, &a.device_id).cmp(&(b.reported_at, &b.device_id)));
        let percent = self.limits.server.tls.rotation_min_ack_percent;
        progress.required_devices = progress
            .pinning_devices
            .saturating_add(progress.unreported_devices)
            .saturating_mul(percent)
            .div_ceil(100);
        Ok(progress)
    }

    /// Every device's report; a record that no longer decodes counts as unreported.
    fn device_pin_reports(&self) -> Result<BTreeMap<String, DevicePins>, CodedError> {
        let (reports, skipped) = self
            .kv
            .list_decodable::<DevicePins>(DEVICE_PINS, "")
            .map_err(coded)?;
        if skipped > 0 {
            tracing::warn!(
                skipped,
                "Ignoring unreadable server certificate pin reports"
            );
        }
        Ok(reports
            .into_iter()
            .map(|(id, record)| (id, record.value))
            .collect())
    }

    /// Brings this replica in line with the shared switch: withdraws a switch whose staged key
    /// was removed, and opens the gate once enough devices confirmed the staged key.
    pub(crate) fn refresh_server_certificate_gate(&self) -> Result<(), CodedError> {
        let mut record = self.switch_record()?;
        if let Some(withdrawn) = self.tls_rotation.take_withdrawn()
            && record
                .as_ref()
                .is_some_and(|record| record.opens() == withdrawn)
        {
            self.operator_kv
                .delete(SERVER_TLS_ROTATION, SWITCH)
                .map_err(coded)?;
            record = None;
        }
        match (self.tls_rotation.keys(), &record) {
            (Some(ServedKeys::Single(serving)), Some(record)) if record.from == serving.pin => {
                self.operator_kv
                    .delete(SERVER_TLS_ROTATION, SWITCH)
                    .map_err(coded)?;
                self.tls_rotation.set_open(None);
                return Ok(());
            }
            (Some(ServedKeys::Staged { serving, next }), _)
                if !record
                    .as_ref()
                    .is_some_and(|record| record.is_for(&serving.pin, &next.pin)) =>
            {
                let progress = self.count_rotation(record.as_ref())?;
                self.tls_rotation.cache_progress(&progress);
                if progress.confirmed_enough() {
                    let opened = SwitchRecord {
                        from: serving.pin,
                        to: next.pin,
                        reason: SwitchReason::Confirmed,
                        actor: None,
                        at: Timestamp::now(),
                    };
                    self.operator_kv
                        .put(SERVER_TLS_ROTATION, SWITCH, Expect::Any, &opened)
                        .map_err(coded)?;
                    self.tls_rotation.set_open(Some(opened.opens()));
                    return Ok(());
                }
            }
            _ => {}
        }
        self.tls_rotation
            .set_open(record.as_ref().map(SwitchRecord::opens));
        Ok(())
    }

    /// Switches to the staged key without waiting for the remaining devices. The operator audit
    /// entry is chained before the switch, so the switch never takes effect unaudited. `If-Match`
    /// is checked against the rotation revision, and the switch is written under compare-and-swap.
    pub(crate) async fn approve_server_certificate_switch(
        &self,
        next_pin: &str,
        auth: &AuthContext,
        if_match: Option<&str>,
    ) -> Result<RotationProgress, ApiError> {
        if !auth.confirmation.is_step_up() {
            return Err(ApiError::from(CodedError::new(
                CODE_POLICY_STEP_UP,
                "Switching before every pinning device confirmed requires step-up verification.",
                "Send a step-up proof signed with your registered approval key.",
            )));
        }
        let pin = canonical_spki_pin(next_pin).ok_or_else(|| {
            CodedError::new(
                CODE_INVALID_INPUT,
                "The key hash must be 64 hexadecimal characters.",
                "Copy nextPin from GetServerCertificateRotation.",
            )
        })?;
        let Some((serving, next)) = self.tls_rotation.staged().filter(|(_, next)| *next == pin)
        else {
            return Err(ApiError::from(CodedError::new(
                CODE_CONFLICT,
                "No staged server certificate with that key waits to be served.",
                "Read the rotation progress again and approve the key it reports.",
            )));
        };
        let (_, current) = self.server_certificate_rotation_revision(&auth.tenant_id)?;
        check_if_match_raw(if_match, &current.etag)?;
        let expect = match current.high_water_mark {
            0 => Expect::Absent,
            version => Expect::Version(version),
        };
        let confirm_suffix = auth
            .confirmation
            .audit_note()
            .map_or_else(String::new, |n| format!(" [confirm: {n}]"));
        let intent = self
            .record_operator_audit(
                &auth.principal_id,
                "operator.server_certificate.switch_approved",
                &format!(
                    "Approved serving the staged server certificate before every pinning device confirmed it{confirm_suffix}"
                ),
                &next,
            )
            .await?;
        let record = SwitchRecord {
            from: serving,
            to: next,
            reason: SwitchReason::Approved,
            actor: Some(auth.principal_id.clone()),
            at: Timestamp::now(),
        };
        if let Err(err) = self
            .operator_kv
            .put(SERVER_TLS_ROTATION, SWITCH, expect, &record)
        {
            self.record_operator_abort(&intent).await;
            return Err(coded(err).into());
        }
        self.tls_rotation.set_open(Some(record.opens()));
        let progress = self.count_rotation(Some(&record))?;
        self.tls_rotation.cache_progress(&progress);
        Ok(progress)
    }

    fn switch_record(&self) -> Result<Option<SwitchRecord>, CodedError> {
        Ok(self.stored_switch()?.map(|record| record.value))
    }

    fn stored_switch(&self) -> Result<Option<Versioned<SwitchRecord>>, CodedError> {
        self.operator_kv
            .get::<SwitchRecord>(SERVER_TLS_ROTATION, SWITCH)
            .map_err(coded)
    }
}

impl FilterRecord for UnconfirmedDevice {
    fn field_value(&self, field: &str) -> Option<FilterValue> {
        match field {
            "device_id" => Some(FilterValue::Text(self.device_id.clone())),
            "reported_at" => self.reported_at.map(FilterValue::Timestamp),
            _ => None,
        }
    }
}

impl KeysetItem for UnconfirmedDevice {
    fn item_id(&self) -> &str {
        &self.device_id
    }

    fn sort_key(&self, field: &str) -> SortKeyValue {
        match field {
            "reported_at" => SortKeyValue::TimestampNanos(
                self.reported_at.map_or(i128::MIN, Timestamp::as_nanosecond),
            ),
            _ => SortKeyValue::Text(self.device_id.clone()),
        }
    }
}

/// Re-checks the gate on every replica while a key is staged or a switch may need withdrawing.
pub(crate) async fn run_server_certificate_gate(state: AppState) {
    let interval_ms = state.limits.server.tls.rotation_check_interval_ms;
    let mut interval = tokio::time::interval(std::time::Duration::from_millis(interval_ms));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        let gate = state.clone();
        let result = tokio::task::spawn_blocking(move || gate.refresh_server_certificate_gate())
            .await
            .map_err(|err| CodedError::new(CODE_STORE_IO, err.to_string(), "Retry."))
            .and_then(|result| result);
        if let Err(err) = result {
            tracing::warn!(code = %err.code, message = %err.message, "Server certificate rotation check failed");
        }
    }
}

fn rotation_revision(
    tenant: &str,
    version: u64,
    progress: &RotationProgress,
) -> Result<RevisionMeta, CodedError> {
    let mut raw = format!("{tenant}:server_certificate_rotation:{version}:").into_bytes();
    serde_json::to_writer(&mut raw, progress)
        .map_err(|err| CodedError::new(CODE_STORE_IO, err.to_string(), "Retry."))?;
    let short: String = sha256_hex(&raw).chars().take(16).collect();
    Ok(RevisionMeta {
        etag: format!("\"{short}-v{version}\""),
        high_water_mark: version,
    })
}

fn age_ms(then: Timestamp, now: Timestamp) -> u64 {
    u64::try_from(now.duration_since(then).as_millis().max(0)).unwrap_or(u64::MAX)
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
