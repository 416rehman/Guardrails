// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_model::enrolment::DeviceAdmission;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::{
    AuditEntry, CheckinRefusal, CodedError, Device, DeviceCheckinRequest, DeviceCheckinResponse,
    Grant, KillSwitchState, SignatureStatus, verify_grant, verify_pack,
};
use jiff::Timestamp;
use uuid::Uuid;

use crate::device_auth::EndpointRequest;

use super::AppState;
use super::device_admission::unaudited_change;
use super::device_credentials::{EnrolRollback, forbidden, invalid_proof};

const ERROR_CODE_PREFIX: &str = "GRDR-";
const ERROR_CODE_MAX_LEN: usize = 32;

pub(super) fn grant_applies_to(grant: &Grant, device_id: &str) -> bool {
    grant.device_id == device_id
}

fn is_error_code(code: &str) -> bool {
    code.starts_with(ERROR_CODE_PREFIX)
        && code.len() <= ERROR_CODE_MAX_LEN
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}

impl AppState {
    /// Undoes what a failed check-in changed in the credentials, and returns the error to
    /// report. Reverting a fresh enrolment restores the record as it was, release included; a
    /// device that asked to leave gets back the admission it left from.
    fn undo_checkin(
        &self,
        device_id: &str,
        rollback: Option<&EnrolRollback>,
        left_from: Option<DeviceAdmission>,
        err: CodedError,
    ) -> CodedError {
        if let Some(rollback) = rollback {
            let _ = self.revert_endpoint_enrolment(device_id, rollback);
        } else if let Some(admission) = left_from
            && let Err(undo) = self.restore_admission(device_id, admission)
        {
            return unaudited_change(&err, &undo);
        }
        err
    }

    pub async fn checkin_device(
        &self,
        endpoint: &EndpointRequest,
        req: DeviceCheckinRequest,
        now: Timestamp,
    ) -> Result<DeviceCheckinResponse, CodedError> {
        if req.hostname.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Device hostname cannot be empty.",
                "Provide a non-empty hostname in DeviceCheckinRequest.",
            ));
        }

        if let Some(refusal) = &req.last_refusal
            && !is_error_code(&refusal.code)
        {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "Check-in refusal code is not a GRDR error code.",
                "Report the GRDR-<AREA>-<NNNN> code of the refusal.",
            ));
        }

        let last_refusal = req.last_refusal.map(|refusal| CheckinRefusal {
            refused_at: refusal.refused_at.min(now),
            ..refusal
        });
        let device_id = endpoint.proof.device_id.clone();
        if req.device_id.as_deref().is_some_and(|id| id != device_id) {
            return Err(forbidden(
                "Check-in device ID does not match the credential.",
            ));
        }
        let mut guard = self.inner.write().await;
        let previous = match &self.storage {
            Some(storage) => storage.inventory_device(&device_id)?,
            None => guard
                .devices
                .iter()
                .find(|device| device.id == device_id)
                .cloned(),
        };
        let (key, rollback) = if let Some(token) = &endpoint.enrol_token {
            let (key, rollback) = self.enrol_endpoint(
                &endpoint.proof,
                req.device_public_key.as_ref().ok_or_else(invalid_proof)?,
                token,
                previous.is_some(),
            )?;
            (key, Some(rollback))
        } else {
            let (enrolled_key, _) = self.verify_enrolled_endpoint_no_nonce(&endpoint.proof)?;
            if req.device_public_key.as_ref().is_some_and(|reported| {
                reported.key_id != enrolled_key.key_id
                    || reported.public_key_b64 != enrolled_key.public_key_b64
            }) {
                return Err(forbidden(
                    "Reported key does not match the enrolled device key.",
                ));
            }
            (enrolled_key, None)
        };

        let device = Device {
            id: device_id.clone(),
            hostname: req.hostname,
            os: req.os,
            arch: req.arch,
            install_profile: req.install_profile,
            daemon_version: req.daemon_version,
            online: true,
            hook_effective: req.hook_effective,
            agents: req.agents,
            mcp_servers: req.mcp_servers,
            artifacts: req.artifacts,
            user_id: req.user_id,
            user_display: req.user_display,
            last_seen: now,
            public_key: Some(key),
            last_refusal,
        };

        let terms = match self.device_enrolment(&guard, &device_id, req.leaving) {
            Ok(terms) => terms,
            Err(err) => return Err(self.undo_checkin(&device_id, rollback.as_ref(), None, err)),
        };
        let left_from = terms.left_from;
        let enrolment = terms.enrolment;
        let admitted = enrolment.admission == DeviceAdmission::Admitted;
        let trusted_keys = self.trusted_keys();
        let server_tls = req.server_tls;
        if let Some(storage) = &self.storage
            && let Err(err) = storage.persist_inventory_device(&device)
        {
            return Err(self.undo_checkin(&device_id, rollback.as_ref(), left_from, err));
        }
        let (packs, grants, kill_switch) = {
            let code_before = previous
                .as_ref()
                .and_then(|d| d.last_refusal.as_ref().map(|r| r.code.as_str()));
            let mut audit = Vec::new();
            let code_now = device.last_refusal.as_ref().map(|r| r.code.as_str());
            if let Some(code) = code_now.filter(|_| code_now != code_before) {
                audit.push(AuditEntry {
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "device.checkin_refused".into(),
                    actor: device.id.clone(),
                    summary: format!("Endpoint {} refused a check-in reply ({code})", device.id),
                    target: device.id.clone(),
                    policy_change: None,
                });
            }
            if endpoint.enrol_token.is_some() || previous.is_none() {
                audit.insert(
                    0,
                    AuditEntry {
                        id: format!("aud_{}", Uuid::now_v7().simple()),
                        timestamp: now,
                        kind: if previous.is_some() {
                            "device.reenrolled"
                        } else {
                            "device.enrolled"
                        }
                        .into(),
                        actor: device.id.clone(),
                        summary: format!(
                            "Enrolled endpoint {} ({} agents)",
                            device.id,
                            device.agents.len()
                        ),
                        target: device.id.clone(),
                        policy_change: None,
                    },
                );
            }
            if left_from.is_some() {
                audit.push(AuditEntry {
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "device.left".into(),
                    actor: device.id.clone(),
                    summary: format!("Endpoint {} left the organisation", device.id),
                    target: device.id.clone(),
                    policy_change: None,
                });
            }
            if let Err(err) = self.append_endpoint_audit(&mut guard, &audit) {
                if let Some(storage) = &self.storage {
                    let _ = match &previous {
                        Some(prev) => storage.persist_inventory_device(prev),
                        None => storage.delete_inventory_device(&device_id),
                    };
                }
                return Err(self.undo_checkin(&device_id, rollback.as_ref(), left_from, err));
            }
            if let Some(existing) = guard.devices.iter_mut().find(|d| d.id == device_id) {
                *existing = device.clone();
            } else {
                guard.devices.push(device.clone());
            }
            (
                guard
                    .packs
                    .iter()
                    .filter(|_| admitted)
                    .filter(|pack| verify_pack(pack, &trusted_keys) == SignatureStatus::Verified)
                    .cloned()
                    .collect(),
                guard
                    .grants
                    .iter()
                    .filter(|g| {
                        admitted
                            && g.is_active(now)
                            && grant_applies_to(g, &device_id)
                            && verify_grant(g, &trusted_keys) == SignatureStatus::Verified
                    })
                    .cloned()
                    .collect(),
                if admitted {
                    guard.kill_switch.clone()
                } else {
                    KillSwitchState::Inactive
                },
            )
        };

        drop(guard);
        if let Err(err) = self.record_device_tls_pins(&device.id, server_tls.as_ref()) {
            tracing::warn!(code = %err.code, message = %err.message, "Could not store the server certificate keys a device accepts");
        }
        self.emit_live(
            &enrolment.org_id,
            "inventory:read",
            "inventory.device",
            format!(
                "Endpoint {} checked in ({} agents)",
                device.id,
                device.agents.len()
            ),
            None,
        );

        Ok(DeviceCheckinResponse {
            device,
            packs,
            grants,
            kill_switch,
            server_time: now,
            trusted_keys,
            tls_pins: self.tls_rotation.published_pins(),
            enrolment: Some(enrolment),
        })
    }
}
