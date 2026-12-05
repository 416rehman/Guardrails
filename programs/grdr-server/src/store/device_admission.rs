// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where the server stands on each enrolled machine: the organisation it joined, whether an
//! administrator admitted it, and its release. The signed check-in reply carries these terms, and
//! the console approves waiting machines and releases machines from here.

use grdr_model::enrolment::{CaptureLevel, DeviceAdmission, MAX_ENROLMENT_LIST_ITEMS};
use grdr_model::{
    AuditEntry, CodedError, DeviceEnrolment, SignatureStatus, error::CODE_NOT_FOUND, verify_pack,
};
use grdr_wire::enrolment_file::{EnrolmentOffer, SignedEnrolmentOffer};
use jiff::Timestamp;
use uuid::Uuid;

use super::device_credentials::{forbidden, not_enrolled};
use super::{AppState, StoreData};

pub(crate) const CODE_ADMISSION_STATE: &str = "GRDR-ENROL-0010";
const CAPTURE_METADATA_ONLY: &str = "metadata-only";

/// A machine that joined with a key that needs approval and waits for an administrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WaitingDevice {
    pub(crate) device_id: String,
    pub(crate) hostname: String,
    pub(crate) os: String,
    pub(crate) deployment_key_id: String,
    pub(crate) deployment_key_label: String,
}

/// The enrolled rule ids an organisation locks, from its verified packs.
fn locked_rules(data: &StoreData, trusted: &[grdr_model::TrustedKeyInfo]) -> Vec<String> {
    let mut ids: Vec<String> = data
        .packs
        .iter()
        .filter(|pack| verify_pack(pack, trusted) == SignatureStatus::Verified)
        .flat_map(|pack| pack.rules.iter())
        .filter(|rule| rule.locked && rule.enabled)
        .map(|rule| rule.id.clone())
        .collect();
    ids.sort();
    ids.dedup();
    ids.truncate(MAX_ENROLMENT_LIST_ITEMS);
    ids
}

/// What the organisation records about a machine, as the enrolment record names it.
fn capture_level(data: &StoreData) -> CaptureLevel {
    match data.surfaces.compliance.as_ref() {
        Some(compliance) if compliance.capture_level != CAPTURE_METADATA_ONLY => {
            CaptureLevel::Structural
        }
        _ => CaptureLevel::Metadata,
    }
}

fn wrong_state(message: &str) -> CodedError {
    CodedError::new(
        CODE_ADMISSION_STATE,
        message,
        "Refresh the device list and try again.",
    )
}

impl AppState {
    /// The terms the server signs for an active enrolment key: the organisation the machine
    /// joins, what it records, who reads it, the rules the organisation locks and whether an
    /// administrator approves it first. A joining machine checks the signature against a fleet
    /// key it pinned before it asked.
    pub(crate) async fn enrolment_offer(
        &self,
        token: &str,
    ) -> Result<SignedEnrolmentOffer, CodedError> {
        let entry = self.active_deployment_key(token, Timestamp::now())?;
        let trusted = self.trusted_keys();
        let (capture_level, locked_rules) = {
            let guard = self.inner.read().await;
            (capture_level(&guard), locked_rules(&guard, &trusted))
        };
        EnrolmentOffer {
            deployment_id: self.fleet_replies.deployment_id().to_owned(),
            org_id: entry.org_id,
            fleet_keys: trusted,
            capture_level,
            readers: entry.key.readers,
            locked_rules,
            requires_approval: entry.key.requires_approval,
        }
        .sign(&self.signing_key)
        .map_err(|_| forbidden("The enrolment offer could not be signed."))
    }

    /// The organisation a device request acts in: the enrolled device's, or for a machine that
    /// is joining, the organisation of the deployment key it presents.
    pub(crate) fn endpoint_tenant(
        &self,
        device_id: &str,
        enrol_token: Option<&str>,
    ) -> Result<String, CodedError> {
        if let Some(token) = enrol_token {
            return Ok(self.active_deployment_key(token, Timestamp::now())?.org_id);
        }
        self.credentials()?
            .devices
            .get(device_id)
            .map(|device| device.org_id.clone())
            .ok_or_else(not_enrolled)
    }

    /// The terms the device's next signed check-in reply carries. A Pending device that says it
    /// is leaving is released at once; an admitted one stays until an administrator releases it.
    pub(super) fn device_enrolment(
        &self,
        data: &StoreData,
        device_id: &str,
        leaving: bool,
    ) -> Result<DeviceEnrolment, CodedError> {
        let (org_id, admission, readers) = self.update_credentials(|credentials| {
            let device = credentials
                .devices
                .get_mut(device_id)
                .ok_or_else(not_enrolled)?;
            if leaving && device.admission == DeviceAdmission::Pending {
                device.admission = DeviceAdmission::Released;
            }
            let readers = credentials
                .deployment_keys
                .get(&device.deployment_key_id)
                .map(|entry| entry.key.readers.clone())
                .unwrap_or_default();
            Ok((device.org_id.clone(), device.admission, readers))
        })?;
        let locked_rules = locked_rules(data, &self.trusted_keys());
        Ok(DeviceEnrolment {
            org_id,
            admission,
            readers,
            locked_rules,
        })
    }

    /// Devices in `org_id` that wait for an administrator's approval.
    pub(crate) async fn waiting_devices(
        &self,
        org_id: &str,
    ) -> Result<Vec<WaitingDevice>, CodedError> {
        let credentials = self.credentials()?;
        let guard = self.inner.read().await;
        let mut waiting: Vec<WaitingDevice> = credentials
            .devices
            .iter()
            .filter(|(_, device)| {
                device.org_id == org_id && device.admission == DeviceAdmission::Pending
            })
            .map(|(id, device)| {
                let inventory = guard.devices.iter().find(|d| &d.id == id);
                WaitingDevice {
                    device_id: id.clone(),
                    hostname: inventory.map(|d| d.hostname.clone()).unwrap_or_default(),
                    os: inventory.map(|d| d.os.clone()).unwrap_or_default(),
                    deployment_key_id: device.deployment_key_id.clone(),
                    deployment_key_label: credentials
                        .deployment_keys
                        .get(&device.deployment_key_id)
                        .map(|entry| entry.key.label.clone())
                        .unwrap_or_default(),
                }
            })
            .collect();
        waiting.sort_by(|a, b| {
            a.hostname
                .cmp(&b.hostname)
                .then(a.device_id.cmp(&b.device_id))
        });
        Ok(waiting)
    }

    /// Admits a waiting device in `org_id`; its next check-in receives the organisation's packs.
    pub(crate) async fn approve_device_admission(
        &self,
        org_id: &str,
        device_id: &str,
        actor: &str,
    ) -> Result<WaitingDevice, CodedError> {
        let waiting = self
            .waiting_devices(org_id)
            .await?
            .into_iter()
            .find(|device| device.device_id == device_id)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    "No device with that ID waits for approval.",
                    "Refresh the list of devices waiting for approval.",
                )
            })?;
        self.set_admission(
            org_id,
            device_id,
            actor,
            &[DeviceAdmission::Pending],
            DeviceAdmission::Admitted,
        )
        .await?;
        Ok(waiting)
    }

    /// Releases a device in `org_id`; its next signed check-in returns it to standalone.
    pub(crate) async fn release_device(
        &self,
        org_id: &str,
        device_id: &str,
        actor: &str,
    ) -> Result<(), CodedError> {
        self.set_admission(
            org_id,
            device_id,
            actor,
            &[DeviceAdmission::Pending, DeviceAdmission::Admitted],
            DeviceAdmission::Released,
        )
        .await
    }

    async fn set_admission(
        &self,
        org_id: &str,
        device_id: &str,
        actor: &str,
        from: &[DeviceAdmission],
        to: DeviceAdmission,
    ) -> Result<(), CodedError> {
        let mut guard = self.inner.write().await;
        let previous = self.update_credentials(|credentials| {
            let device = credentials
                .devices
                .get_mut(device_id)
                .filter(|device| device.org_id == org_id)
                .ok_or_else(|| {
                    CodedError::new(
                        CODE_NOT_FOUND,
                        "Device was not found.",
                        "Refresh the device list.",
                    )
                })?;
            if !from.contains(&device.admission) {
                return Err(wrong_state(
                    "The device is not in a state this action changes.",
                ));
            }
            let previous = device.admission;
            device.admission = to;
            Ok(previous)
        })?;
        let (kind, verb) = match to {
            DeviceAdmission::Admitted => ("device.admitted", "Admitted"),
            DeviceAdmission::Released => ("device.released", "Released"),
            DeviceAdmission::Pending => ("device.pending", "Returned to waiting"),
        };
        let entry = AuditEntry {
            id: format!("aud-{}", Uuid::now_v7().simple()),
            kind: kind.into(),
            actor: actor.to_owned(),
            summary: format!("{verb} endpoint {device_id}"),
            target: device_id.to_owned(),
            timestamp: Timestamp::now(),
        };
        if let Err(err) = self.append_endpoint_audit(&mut guard, &[entry]) {
            let _ = self.update_credentials(|credentials| {
                if let Some(device) = credentials.devices.get_mut(device_id) {
                    device.admission = previous;
                }
                Ok(())
            });
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "device_admission_tests.rs"]
mod tests;
