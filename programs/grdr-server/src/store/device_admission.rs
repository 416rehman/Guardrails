// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where the server stands on each enrolled machine: the organisation it joined, whether an
//! administrator admitted it, and its release. The signed check-in reply carries these terms, and
//! the console approves waiting machines and releases machines from here.

use grdr_model::enrolment::{CaptureLevel, DeviceAdmission};
use grdr_model::{
    AuditEntry, CodedError, Device, DeviceEnrolment, SignatureStatus, error::CODE_NOT_FOUND,
    verify_pack,
};
use grdr_wire::device_request::{CHECKIN_PATH, ENROL_DEVICE_PATH, ROTATE_DEVICE_KEY_PATH};
use grdr_wire::enrolment_file::{EnrolmentOffer, SignedEnrolmentOffer};
use jiff::Timestamp;
use uuid::Uuid;

use super::device_credentials::{CredentialStatus, forbidden, not_enrolled};
use super::{AppState, StoreData};
use crate::bff::OPERATOR_TENANT;

pub(crate) const CODE_ADMISSION_STATE: &str = "GRDR-ENROL-0010";
const CAPTURE_METADATA_ONLY: &str = "metadata-only";

/// The terms of a check-in reply, and the admission a device that asked to leave was released
/// from: the caller audits that release, or puts the admission back when the check-in fails.
pub(super) struct CheckinTerms {
    pub(super) enrolment: DeviceEnrolment,
    pub(super) left_from: Option<DeviceAdmission>,
}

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
fn locked_rules(
    data: &StoreData,
    org_id: &str,
    trusted: &[grdr_model::TrustedKeyInfo],
    max_items: usize,
) -> Vec<String> {
    let mut ids: Vec<String> = data
        .packs_for(org_id)
        .iter()
        .filter(|pack| verify_pack(pack, trusted) == SignatureStatus::Verified)
        .flat_map(|pack| pack.rules.iter())
        .filter(|rule| rule.locked && rule.enabled)
        .map(|rule| rule.id.clone())
        .collect();
    ids.sort();
    ids.dedup();
    ids.truncate(max_items);
    ids
}

/// What the organisation records about a machine, as the enrolment record names it.
fn capture_level(data: &StoreData, org_id: &str) -> CaptureLevel {
    match data.effective_compliance_for(org_id).as_ref() {
        Some(compliance) if compliance.capture_level != CAPTURE_METADATA_ONLY => {
            CaptureLevel::Structural
        }
        _ => CaptureLevel::Metadata,
    }
}

/// The audit record of an admission change failed and so did undoing the change: it stands
/// without a record, which the caller must hear rather than a plain storage error.
pub(super) fn unaudited_change(audit: &CodedError, undo: &CodedError) -> CodedError {
    tracing::error!(
        audit = %audit.code,
        undo = %undo.code,
        "an admission change could not be audited or undone"
    );
    CodedError::new(
        audit.code.clone(),
        format!(
            "{} The admission change could not be undone ({}), so it stands without an audit record.",
            audit.message, undo.message
        ),
        "Check the server storage, then review the device in the console's device list.",
    )
}

fn device_readers(
    credentials: &super::device_credentials::DeviceCredentials,
    deployment_key_id: &str,
) -> Vec<String> {
    credentials
        .deployment_keys
        .get(deployment_key_id)
        .map(|entry| entry.key.readers.clone())
        .unwrap_or_default()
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
            (
                capture_level(&guard, &entry.org_id),
                locked_rules(
                    &guard,
                    &entry.org_id,
                    &trusted,
                    self.limits.endpoint.enrolment.server_list_max_items,
                ),
            )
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
    /// is joining, the organisation of the deployment key it presents. Never the Operator Plane:
    /// a device has no route into it.
    pub(crate) fn endpoint_tenant(
        &self,
        device_id: &str,
        enrol_token: Option<&str>,
    ) -> Result<String, CodedError> {
        let org_id = match enrol_token {
            Some(token) => self.active_deployment_key(token, Timestamp::now())?.org_id,
            None => self
                .credentials()?
                .devices
                .get(device_id)
                .map(|device| device.org_id.clone())
                .ok_or_else(not_enrolled)?,
        };
        if org_id == OPERATOR_TENANT {
            return Err(forbidden("Devices cannot act in the Operator Plane."));
        }
        Ok(org_id)
    }

    /// Refuses a device call its admission does not allow. A waiting machine checks in and
    /// rotates its key but writes nothing into the organisation; a released one only checks in,
    /// which is how it learns it was released. Any other device call needs an admitted device.
    pub(crate) fn require_admission_for(
        &self,
        device_id: &str,
        path: &str,
    ) -> Result<(), CodedError> {
        let allowed: &[DeviceAdmission] = match path {
            CHECKIN_PATH | ENROL_DEVICE_PATH => return Ok(()),
            ROTATE_DEVICE_KEY_PATH => &[DeviceAdmission::Pending, DeviceAdmission::Admitted],
            _ => &[DeviceAdmission::Admitted],
        };
        let admission = self
            .credentials()?
            .devices
            .get(device_id)
            .map(|device| device.admission)
            .ok_or_else(not_enrolled)?;
        if allowed.contains(&admission) {
            return Ok(());
        }
        let message = match admission {
            DeviceAdmission::Pending => "This device waits for an administrator's approval.",
            DeviceAdmission::Released | DeviceAdmission::Admitted => {
                "This device was released from the organisation."
            }
        };
        Err(CodedError::new(
            CODE_ADMISSION_STATE,
            message,
            "An administrator approves the device, or it joins again, from the console's device list.",
        ))
    }

    /// The terms the device's next signed check-in reply carries. A device that says it is
    /// leaving is released at once, so its reply returns it to standalone.
    pub(super) fn device_enrolment(
        &self,
        data: &StoreData,
        device_id: &str,
        leaving: bool,
    ) -> Result<CheckinTerms, CodedError> {
        let (org_id, admission, readers, left_from) = {
            let snapshot = self.credentials()?;
            let device = snapshot.devices.get(device_id).ok_or_else(not_enrolled)?;
            if leaving && device.admission != DeviceAdmission::Released {
                self.update_credentials(|credentials| {
                    let device = credentials
                        .devices
                        .get_mut(device_id)
                        .ok_or_else(not_enrolled)?;
                    let left_from =
                        (device.admission != DeviceAdmission::Released).then_some(device.admission);
                    if left_from.is_some() {
                        device.admission = DeviceAdmission::Released;
                    }
                    let org_id = device.org_id.clone();
                    let admission = device.admission;
                    let key_id = device.deployment_key_id.clone();
                    let readers = device_readers(credentials, &key_id);
                    Ok((org_id, admission, readers, left_from))
                })?
            } else {
                let readers = device_readers(&snapshot, &device.deployment_key_id);
                (device.org_id.clone(), device.admission, readers, None)
            }
        };
        let locked_rules = locked_rules(
            data,
            &org_id,
            &self.trusted_keys(),
            self.limits.endpoint.enrolment.server_list_max_items,
        );
        Ok(CheckinTerms {
            enrolment: DeviceEnrolment {
                org_id,
                admission,
                readers,
                locked_rules,
            },
            left_from,
        })
    }

    /// Puts a device's admission back after a change whose audit record could not be written.
    pub(super) fn restore_admission(
        &self,
        device_id: &str,
        admission: DeviceAdmission,
    ) -> Result<(), CodedError> {
        self.update_credentials(|credentials| {
            if let Some(device) = credentials.devices.get_mut(device_id) {
                device.admission = admission;
            }
            Ok(())
        })
    }

    /// The inventory a console of `org_id` sees: the devices enrolled in it. A device with no
    /// enrolment is listed to no organisation.
    pub(crate) async fn devices_in(&self, org_id: &str) -> Result<Vec<Device>, CodedError> {
        let credentials = self.credentials()?;
        let guard = self.inner.read().await;
        Ok(guard
            .devices
            .iter()
            .filter(|device| {
                credentials
                    .devices
                    .get(&device.id)
                    .is_some_and(|enrolled| enrolled.org_id == org_id)
            })
            .cloned()
            .collect())
    }

    pub(crate) async fn agent_rows_in(
        &self,
        org_id: &str,
    ) -> Result<Vec<crate::aip::collections::AgentInventoryRow>, CodedError> {
        let devices = self.devices_in(org_id).await?;
        let mut rows = Vec::new();
        for dev in &devices {
            for agent in &dev.agents {
                rows.push(crate::aip::collections::AgentInventoryRow {
                    composite_id: format!("{}:{}", dev.id, agent.id),
                    device_id: dev.id.clone(),
                    device_name: dev.hostname.clone(),
                    agent: agent.clone(),
                });
            }
        }
        Ok(rows)
    }

    pub(crate) async fn mcp_rows_in(
        &self,
        org_id: &str,
    ) -> Result<Vec<crate::aip::collections::McpInventoryRow>, CodedError> {
        let devices = self.devices_in(org_id).await?;
        let mut rows = Vec::new();
        for dev in &devices {
            for server in &dev.mcp_servers {
                rows.push(crate::aip::collections::McpInventoryRow {
                    composite_id: format!("{}:{}:{}", dev.id, server.source_agent, server.name),
                    device_id: dev.id.clone(),
                    device_name: dev.hostname.clone(),
                    server: server.clone(),
                });
            }
        }
        Ok(rows)
    }

    pub(crate) async fn artifacts_in(
        &self,
        org_id: &str,
    ) -> Result<Vec<grdr_model::ArtifactEntry>, CodedError> {
        let devices = self.devices_in(org_id).await?;
        Ok(super::users::collect_sorted_artifacts(&devices))
    }

    #[cfg(any(test, feature = "demo-seed"))]
    pub(crate) fn seed_demo_credentials(&self, devices: &[Device]) -> Result<(), CodedError> {
        use grdr_crypto::SigningKeypair;
        use grdr_model::{TrustedKeyInfo, error::CODE_STORE_IO};

        use super::device_credentials::{CredentialStatus, DeviceCredential};

        self.update_credentials(|credentials| {
            for device in devices {
                if credentials.devices.contains_key(&device.id) {
                    continue;
                }
                let pair = SigningKeypair::generate().map_err(|err| {
                    CodedError::new(
                        CODE_STORE_IO,
                        format!("Failed creating demo device credential: {err}"),
                        "Check OS entropy availability.",
                    )
                })?;
                credentials.devices.insert(
                    device.id.clone(),
                    DeviceCredential {
                        key: TrustedKeyInfo::device_key(
                            format!("kid_demo_{}", device.id),
                            pair.public_key_b64(),
                        ),
                        previous_keys: Vec::new(),
                        deployment_key_id: "dk_demo".into(),
                        status: CredentialStatus::Active,
                        org_id: crate::auth::DEFAULT_TENANT.into(),
                        admission: DeviceAdmission::Admitted,
                    },
                );
            }
            Ok(())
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
                device.org_id == org_id
                    && device.admission == DeviceAdmission::Pending
                    && matches!(device.status, CredentialStatus::Active)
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
            if to == DeviceAdmission::Admitted && !matches!(device.status, CredentialStatus::Active)
            {
                return Err(wrong_state(
                    "A revoked or reset device cannot be approved for admission.",
                ));
            }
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
            org_id: Some(org_id.to_owned()),
            timestamp: Timestamp::now(),
            policy_change: None,
        };
        if let Err(err) = self.append_endpoint_audit(&mut guard, &[entry]) {
            return Err(match self.restore_admission(device_id, previous) {
                Ok(()) => err,
                Err(undo) => unaudited_change(&err, &undo),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "device_admission_tests.rs"]
mod tests;
