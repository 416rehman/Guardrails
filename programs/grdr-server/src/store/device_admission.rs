// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where the server stands on each enrolled machine: the organisation it joined, whether an
//! administrator admitted it, and its release. The signed check-in reply carries these terms, and
//! the console approves waiting machines and releases machines from here.

use grdr_model::enrolment::{CaptureLevel, DeviceAdmission};
use grdr_model::{
    AuditEntry, CodedError, DeviceEnrolment, SignatureStatus, error::CODE_NOT_FOUND, verify_pack,
};
use grdr_wire::device_request::{CHECKIN_PATH, ENROL_DEVICE_PATH, ROTATE_DEVICE_KEY_PATH};
use grdr_wire::enrolment_file::{EnrolmentOffer, SignedEnrolmentOffer};
use jiff::Timestamp;
use uuid::Uuid;

use super::device_credentials::{CredentialStatus, RetiredPriorStatus, forbidden, not_enrolled};
use super::{AppState, StoreData};
use crate::bff::OPERATOR_TENANT;

pub(crate) const CODE_ADMISSION_STATE: &str = "GRDR-ENROL-0010";
const CAPTURE_METADATA_ONLY: &str = "metadata-only";

/// The terms of a check-in reply, and where a device that asked to leave stood before it was
/// retired: the caller audits that, or puts it back when the check-in fails.
pub(super) struct CheckinTerms {
    pub(super) enrolment: DeviceEnrolment,
    pub(super) left_from: Option<LeftFrom>,
}

pub(super) struct LeftFrom {
    admission: DeviceAdmission,
    status: CredentialStatus,
    written_admission: DeviceAdmission,
    written_status: CredentialStatus,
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
pub(crate) fn capture_level(data: &StoreData, org_id: &str) -> CaptureLevel {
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
    issuer: &super::device_credentials::CredentialIssuer,
) -> Vec<String> {
    issuer
        .deployment_key_id()
        .and_then(|id| credentials.deployment_keys.get(id))
        .map(|entry| entry.key.readers.clone())
        .unwrap_or_default()
}

pub(super) fn wrong_state(message: &str) -> CodedError {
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
        let fleet_signer = self.fleet_signer()?;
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
        .sign(fleet_signer)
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
    /// leaving is retired at once, so its reply returns it to standalone and its credentials
    /// stop working.
    pub(super) fn device_enrolment(
        &self,
        data: &StoreData,
        device_id: &str,
        leaving: bool,
    ) -> Result<CheckinTerms, CodedError> {
        let (org_id, admission, readers, left_from) = {
            let snapshot = self.credentials()?;
            let device = snapshot.devices.get(device_id).ok_or_else(not_enrolled)?;
            if leaving
                && device.admission != DeviceAdmission::Released
                && matches!(device.status, CredentialStatus::Active)
            {
                self.update_credentials(|credentials| {
                    let device = credentials
                        .devices
                        .get_mut(device_id)
                        .ok_or_else(not_enrolled)?;
                    let left_from = (device.admission != DeviceAdmission::Released
                        && matches!(device.status, CredentialStatus::Active))
                    .then(|| {
                        let written_status = CredentialStatus::Retired {
                            at: Timestamp::now(),
                            by: device_id.to_owned(),
                            prior_status: RetiredPriorStatus::Active,
                        };
                        LeftFrom {
                            admission: device.admission,
                            status: device.status.clone(),
                            written_admission: DeviceAdmission::Released,
                            written_status,
                        }
                    });
                    if let Some(record) = &left_from {
                        device.admission = record.written_admission;
                        device.status = record.written_status.clone();
                    }
                    let org_id = device.org_id.clone();
                    let admission = device.admission;
                    let issuer = device.issuer.clone();
                    let readers = device_readers(credentials, &issuer);
                    Ok((org_id, admission, readers, left_from))
                })?
            } else {
                let readers = device_readers(&snapshot, &device.issuer);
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

    /// Puts back what a device had before it left, after a check-in that failed, only if no
    /// newer state superseded what this call wrote.
    pub(super) fn restore_left(
        &self,
        device_id: &str,
        left_from: LeftFrom,
    ) -> Result<(), CodedError> {
        self.update_credentials(|credentials| {
            if let Some(device) = credentials.devices.get_mut(device_id)
                && device.admission == left_from.written_admission
                && device.status == left_from.written_status
            {
                device.admission = left_from.admission;
                device.status = left_from.status.clone();
            }
            Ok(())
        })
    }

    /// Puts a device's admission back after a change whose audit record could not be written,
    /// only if its admission still matches what this call wrote.
    pub(super) fn restore_admission(
        &self,
        device_id: &str,
        written: DeviceAdmission,
        admission: DeviceAdmission,
    ) -> Result<(), CodedError> {
        self.update_credentials(|credentials| {
            if let Some(device) = credentials.devices.get_mut(device_id)
                && device.admission == written
            {
                device.admission = admission;
            }
            Ok(())
        })
    }

    #[cfg(any(test, feature = "demo-seed"))]
    pub(crate) fn seed_demo_credentials(
        &self,
        devices: &[grdr_model::Device],
    ) -> Result<(), CodedError> {
        use grdr_crypto::SigningKeypair;
        use grdr_model::{TrustedKeyInfo, error::CODE_STORE_IO};

        use super::device_credentials::{CredentialIssuer, CredentialStatus, DeviceCredential};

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
                        issuer: CredentialIssuer::DeploymentKey("dk_demo".into()),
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
            .filter_map(|(id, device)| {
                let deployment_key_id = device.issuer.deployment_key_id()?;
                let inventory = guard.devices.iter().find(|d| &d.id == id);
                Some(WaitingDevice {
                    device_id: id.clone(),
                    hostname: inventory.map(|d| d.hostname.clone()).unwrap_or_default(),
                    os: inventory.map(|d| d.os.clone()).unwrap_or_default(),
                    deployment_key_id: deployment_key_id.to_owned(),
                    deployment_key_label: credentials
                        .deployment_keys
                        .get(deployment_key_id)
                        .map(|entry| entry.key.label.clone())
                        .unwrap_or_default(),
                })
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
    #[cfg(test)]
    pub(crate) async fn approve_device_admission(
        &self,
        org_id: &str,
        device_id: &str,
        actor: &str,
    ) -> Result<WaitingDevice, CodedError> {
        self.approve_device_admission_with_auth(org_id, None, device_id, actor)
            .await
    }

    pub(crate) async fn approve_device_admission_as(
        &self,
        auth: &crate::auth::AuthContext,
        device_id: &str,
    ) -> Result<WaitingDevice, CodedError> {
        self.approve_device_admission_with_auth(
            &auth.tenant_id,
            Some(auth),
            device_id,
            &auth.principal_id,
        )
        .await
    }

    async fn approve_device_admission_with_auth(
        &self,
        org_id: &str,
        auth: Option<&crate::auth::AuthContext>,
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
            auth,
            device_id,
            actor,
            &[DeviceAdmission::Pending],
            DeviceAdmission::Admitted,
        )
        .await?;
        Ok(waiting)
    }

    /// Releases a device in `org_id`; its next signed check-in returns it to standalone.
    #[cfg(test)]
    pub(crate) async fn release_device(
        &self,
        org_id: &str,
        device_id: &str,
        actor: &str,
    ) -> Result<(), CodedError> {
        self.release_device_with_auth(org_id, None, device_id, actor)
            .await
    }

    pub(crate) async fn release_device_as(
        &self,
        auth: &crate::auth::AuthContext,
        device_id: &str,
    ) -> Result<(), CodedError> {
        self.release_device_with_auth(&auth.tenant_id, Some(auth), device_id, &auth.principal_id)
            .await
    }

    async fn release_device_with_auth(
        &self,
        org_id: &str,
        auth: Option<&crate::auth::AuthContext>,
        device_id: &str,
        actor: &str,
    ) -> Result<(), CodedError> {
        self.set_admission(
            org_id,
            auth,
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
        auth: Option<&crate::auth::AuthContext>,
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
        let base_summary = format!("{verb} endpoint {device_id}");
        let summary = match auth {
            Some(ctx) => ctx.with_confirm_note(base_summary),
            None => base_summary,
        };
        let entry = AuditEntry {
            id: format!("aud-{}", Uuid::now_v7().simple()),
            kind: kind.into(),
            actor: actor.to_owned(),
            summary,
            target: device_id.to_owned(),
            org_id: Some(org_id.to_owned()),
            timestamp: Timestamp::now(),
            policy_change: None,
        };
        if let Err(err) = self.append_endpoint_audit(&mut guard, &[entry]) {
            return Err(match self.restore_admission(device_id, to, previous) {
                Ok(()) => err,
                Err(undo) => unaudited_change(&err, &undo),
            });
        }
        if let Some(ctx) = auth {
            ctx.mark_confirm_audit_recorded();
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "device_admission_tests.rs"]
pub(crate) mod tests;
