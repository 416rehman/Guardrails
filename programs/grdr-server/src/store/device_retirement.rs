// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Retiring devices and ageing out silent ones. A retirement is one fact on the device's
//! credential: its check-in is refused until it enrols again, and the device list shows it as
//! retired. A device that stays silent turns stale by the clock and, where the organisation set
//! a retire threshold, is retired by the same path.

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::enrolment::DeviceAdmission;
use grdr_model::error::{CODE_INVALID_INPUT, CODE_NOT_FOUND};
use grdr_model::{AuditEntry, CodedError, DeviceLifecycle, DeviceStanding};
use grdr_schema::defaults::FleetDefaults;
use grdr_schema::limits::ServerEnrolmentLimits;
use jiff::{SignedDuration, Timestamp};
use uuid::Uuid;

use super::device_admission::{unaudited_change, wrong_state};
use super::device_credentials::{
    CredentialStatus, DeviceCredential, DeviceCredentials, RetiredPriorStatus, ensure_tenant_realm,
};
use super::{AppState, StoreData};
use crate::auth::AuthContext;

const SECS_PER_DAY: i64 = 86_400;
const SWEEP_ACTOR: &str = "system:silent-device-sweep";

/// How long an approved device may stay silent before it turns stale, and how much longer
/// before it is retired, from the organisation's fleet defaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SilencePolicy {
    stale_after: SignedDuration,
    retire_after_stale: Option<SignedDuration>,
}

impl SilencePolicy {
    pub(crate) fn from_defaults(
        fleet: &FleetDefaults,
        bounds: &ServerEnrolmentLimits,
    ) -> Result<Self, CodedError> {
        let too_long = |key: &str, max: u32| {
            CodedError::new(
                CODE_INVALID_INPUT,
                format!("fleet.{key} is above the {max} day limit."),
                "Lower the value in the defaults file.",
            )
        };
        if fleet.stale_after_days > bounds.stale_after_days_max {
            return Err(too_long("stale_after_days", bounds.stale_after_days_max));
        }
        if fleet.retire_after_stale_days > bounds.retire_after_stale_days_max {
            return Err(too_long(
                "retire_after_stale_days",
                bounds.retire_after_stale_days_max,
            ));
        }
        let days =
            |count: u32| SignedDuration::from_secs(i64::from(count).saturating_mul(SECS_PER_DAY));
        Ok(Self {
            stale_after: days(fleet.stale_after_days),
            retire_after_stale: (fleet.retire_after_stale_days > 0)
                .then(|| days(fleet.retire_after_stale_days)),
        })
    }

    pub(super) fn lifecycle(
        &self,
        credential: &DeviceCredential,
        last_seen: Timestamp,
        now: Timestamp,
    ) -> DeviceLifecycle {
        DeviceLifecycle::of(credential.standing(), last_seen, now, self.stale_after)
    }

    fn retire_due(&self, last_seen: Timestamp, now: Timestamp) -> bool {
        self.retire_after_stale.is_some_and(|after| {
            now.duration_since(last_seen) > self.stale_after.saturating_add(after)
        })
    }
}

impl DeviceCredential {
    pub(super) fn standing(&self) -> DeviceStanding {
        match (&self.status, self.admission) {
            (CredentialStatus::Retired { .. }, _) => DeviceStanding::Retired,
            (CredentialStatus::Revoked, _) => DeviceStanding::Revoked,
            (CredentialStatus::ReenrolmentAllowed(_), _) => DeviceStanding::ReenrolmentAllowed,
            (_, DeviceAdmission::Pending) => DeviceStanding::AwaitingApproval,
            _ => DeviceStanding::Approved,
        }
    }
}

struct StatusTransition {
    before: CredentialStatus,
    after: CredentialStatus,
}

/// Trims, skips blanks, and deduplicates device IDs while preserving first-seen order.
pub(crate) fn dedup_retire_device_ids(raw: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for id in raw {
        let trimmed = id.trim();
        if !trimmed.is_empty() && seen.insert(trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Trims, rejects blank entries, deduplicates, and enforces `batch_max` for retirement requests.
pub(crate) fn normalize_retire_device_ids(
    raw: &[String],
    batch_max: usize,
) -> Result<Vec<String>, CodedError> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for id in raw {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Device ID cannot be empty.",
                "Remove blank entries and try again.",
            ));
        }
        if seen.insert(trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    if out.is_empty() || out.len() > batch_max {
        return Err(CodedError::new(
            CODE_INVALID_INPUT,
            format!("Retire between 1 and {batch_max} devices at a time."),
            "Select fewer devices and try again.",
        ));
    }
    Ok(out)
}

impl StoreData {
    pub(crate) fn silence_policy(
        &self,
        bounds: &ServerEnrolmentLimits,
    ) -> Result<SilencePolicy, CodedError> {
        SilencePolicy::from_defaults(&self.defaults.config.fleet, bounds)
    }
}

/// The member or process that retires devices, and the confirmation it carries.
pub(crate) enum Retirer<'a> {
    Member(&'a AuthContext),
    SilenceSweep,
}

impl Retirer<'_> {
    fn actor(&self) -> &str {
        match self {
            Self::Member(auth) => &auth.principal_id,
            Self::SilenceSweep => SWEEP_ACTOR,
        }
    }

    fn summary(&self, device_id: &str) -> String {
        match self {
            Self::Member(auth) => auth.with_confirm_note(format!("Retired endpoint {device_id}")),
            Self::SilenceSweep => {
                format!(
                    "Retired endpoint {device_id} after it stayed silent past the retire threshold"
                )
            }
        }
    }
}

impl AppState {
    /// Retires every device in `device_ids` that belongs to `org_id`, or none when one is
    /// unknown. A device that is already retired is left as it is and not returned.
    pub(crate) async fn retire_devices(
        &self,
        org_id: &str,
        device_ids: &[String],
        retirer: &Retirer<'_>,
    ) -> Result<Vec<String>, CodedError> {
        ensure_tenant_realm(org_id)?;
        let batch_max = self.limits.server.enrolment.retire_batch_max;
        let device_ids = normalize_retire_device_ids(device_ids, batch_max)?;
        let now = Timestamp::now();
        let mut guard = self.inner.write().await;
        let prior = self.update_credentials(|credentials| {
            mark_retired(credentials, org_id, &device_ids, retirer.actor(), now)
        })?;
        let retired: Vec<String> = prior.keys().cloned().collect();
        let entries: Vec<AuditEntry> = retired
            .iter()
            .map(|id| AuditEntry {
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: now,
                kind: "device.retired".into(),
                actor: retirer.actor().to_owned(),
                summary: retirer.summary(id),
                target: id.clone(),
                org_id: Some(org_id.to_owned()),
                policy_change: None,
            })
            .collect();
        if let Err(err) = self.append_endpoint_audit(&mut guard, &entries) {
            return Err(match self.restore_statuses(prior) {
                Ok(()) => err,
                Err(undo) => unaudited_change(&err, &undo),
            });
        }
        if let Retirer::Member(auth) = retirer {
            auth.mark_confirm_audit_recorded();
        }
        drop(guard);
        for id in &retired {
            if let Err(err) = self.forget_device_tls_pins(id) {
                tracing::warn!(code = %err.code, message = %err.message, "Could not drop a retired device's server certificate report");
            }
        }
        Ok(retired)
    }

    fn restore_statuses(
        &self,
        prior: BTreeMap<String, StatusTransition>,
    ) -> Result<(), CodedError> {
        self.update_credentials(|credentials| {
            for (id, change) in &prior {
                if let Some(device) = credentials.devices.get_mut(id)
                    && device.status == change.after
                {
                    device.status = change.before.clone();
                }
            }
            Ok(())
        })
    }

    /// Retires approved devices that stayed silent for the stale period plus the retire period.
    /// Returns how many it retired.
    pub(crate) async fn retire_silent_devices(&self, now: Timestamp) -> Result<usize, CodedError> {
        let (policy, last_seen) = {
            let guard = self.inner.read().await;
            let last_seen: BTreeMap<String, Timestamp> = guard
                .devices
                .iter()
                .map(|device| (device.id.clone(), device.last_seen))
                .collect();
            (
                guard.silence_policy(&self.limits.server.enrolment)?,
                last_seen,
            )
        };
        let mut due: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (id, credential) in self.credentials()?.devices {
            let silent = last_seen
                .get(&id)
                .is_some_and(|seen| policy.retire_due(*seen, now));
            if silent && credential.standing() == DeviceStanding::Approved {
                due.entry(credential.org_id).or_default().push(id);
            }
        }
        let batch_max = self.limits.server.enrolment.retire_batch_max;
        let mut retired = 0usize;
        for (org_id, ids) in due {
            for batch in ids.chunks(batch_max) {
                let done = self
                    .retire_devices(&org_id, batch, &Retirer::SilenceSweep)
                    .await?;
                retired = retired.saturating_add(done.len());
            }
        }
        Ok(retired)
    }
}

/// Marks the named active devices retired and returns each transition. Already-retired devices
/// are skipped; revoked, re-enrolling, or unknown devices fail the whole call.
fn mark_retired(
    credentials: &mut DeviceCredentials,
    org_id: &str,
    device_ids: &[String],
    actor: &str,
    now: Timestamp,
) -> Result<BTreeMap<String, StatusTransition>, CodedError> {
    let mut prior = BTreeMap::new();
    for id in device_ids {
        let device = credentials
            .devices
            .get_mut(id)
            .filter(|device| device.org_id == org_id)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    "Device was not found.",
                    "Refresh the device list.",
                )
            })?;
        match device.status {
            CredentialStatus::Retired { .. } => continue,
            CredentialStatus::Revoked | CredentialStatus::ReenrolmentAllowed(_) => {
                return Err(wrong_state(
                    "A revoked device or one awaiting key replacement cannot be retired.",
                ));
            }
            CredentialStatus::Active => {}
        }
        let after = CredentialStatus::Retired {
            at: now,
            by: actor.to_owned(),
            prior_status: RetiredPriorStatus::Active,
        };
        let before = std::mem::replace(&mut device.status, after.clone());
        prior.insert(id.clone(), StatusTransition { before, after });
    }
    Ok(prior)
}

/// Retires devices that stayed silent past the organisation's thresholds, on every replica,
/// at the interval `server.enrolment.silent_sweep_interval_secs` sets.
pub(crate) async fn run_silent_device_sweep(state: AppState) {
    let interval_s = state
        .limits
        .server
        .enrolment
        .silent_sweep_interval_secs
        .max(1);
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_s));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        match state.retire_silent_devices(Timestamp::now()).await {
            Ok(0) => {}
            Ok(count) => tracing::info!(count, "Retired devices that stayed silent"),
            Err(err) => {
                tracing::warn!(code = %err.code, message = %err.message, "Silent device sweep failed");
            }
        }
    }
}

#[cfg(test)]
#[path = "device_retirement_tests.rs"]
mod tests;
