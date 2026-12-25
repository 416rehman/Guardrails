// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_model::enrolment::DeviceAdmission;
use grdr_model::error::CODE_INVALID_INPUT;
use grdr_model::live_topic::LiveTopic;
use grdr_model::{
    ArtifactEntry, AuditEntry, CheckinRefusal, CodedError, Device, DeviceCheckinRequest,
    DeviceCheckinResponse, DeviceLifecycle, Grant, IdentityMode, InstallProfile, Inventory,
    InventorySummary, KillSwitchState, SignatureStatus, verify_grant, verify_pack,
};
use jiff::Timestamp;
use uuid::Uuid;

use crate::aip::collections::{
    ARTIFACT_FILTERS, AgentInventoryRow, DEVICE_FILTERS, DeviceRow, McpInventoryRow,
};
use crate::aip::filter::FilterFieldSpec;
use crate::connect_error::ApiError;
use crate::device_auth::EndpointRequest;
use crate::rpc::check_filter_privacy;

use super::device_admission::{LeftFrom, unaudited_change};
use super::device_credentials::{
    CredentialIssuer, CredentialStatus, DeviceCredentials, EnrolRollback, forbidden, invalid_proof,
    is_active_credential,
};
use super::device_retirement::SilencePolicy;
use super::inventory_merge::stored_inventory;
use super::users::{collect_sorted_artifacts, mask_devices};
use super::{AppState, StoreData};

const ERROR_CODE_PREFIX: &str = "GRDR-";
const ERROR_CODE_MAX_LEN: usize = 32;

/// Server-trusted assurance inputs for an enrolled active device in one organisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MeasuredDeviceAssurance {
    pub(crate) admitted: bool,
    pub(crate) profile: InstallProfile,
    pub(crate) hook_effective: bool,
}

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
        left_from: Option<LeftFrom>,
        err: CodedError,
    ) -> CodedError {
        if let Some(rollback) = rollback {
            let _ = self.revert_endpoint_enrolment(device_id, rollback);
        } else if let Some(left_from) = left_from
            && let Err(undo) = self.restore_left(device_id, left_from)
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
        self.fleet_signer()?;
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
        let (key, authoritative_profile, rollback) = if let Some(token) = &endpoint.enrol_token {
            let (key, profile, rollback) = self.enrol_endpoint(
                &endpoint.proof,
                req.device_public_key.as_ref().ok_or_else(invalid_proof)?,
                token,
                previous.is_some(),
            )?;
            (key, profile, Some(rollback))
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
            let profile = self
                .enrolled_device_profile(&device_id)?
                .or_else(|| previous.as_ref().map(|d| d.install_profile))
                .unwrap_or(req.install_profile);
            (enrolled_key, profile, None)
        };
        let reported_profile = req.install_profile;
        let profile_mismatch = reported_profile != authoritative_profile;

        let delta = if endpoint.enrol_token.is_some() {
            None
        } else {
            req.inventory_delta.as_ref()
        };
        let Inventory {
            agents,
            mcp_servers,
            artifacts,
        } = stored_inventory(
            previous.as_ref(),
            Inventory {
                agents: req.agents,
                mcp_servers: req.mcp_servers,
                artifacts: req.artifacts,
            },
            delta,
            &self.limits,
        );
        let device = Device {
            id: device_id.clone(),
            hostname: req.hostname,
            os: req.os,
            arch: req.arch,
            install_profile: authoritative_profile,
            daemon_version: req.daemon_version,
            online: true,
            hook_effective: req.hook_effective,
            agents,
            mcp_servers,
            artifacts,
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
        let device_org = guard
            .respond
            .device_orgs
            .get(&device_id)
            .cloned()
            .unwrap_or_else(|| enrolment.org_id.clone());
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
                    org_id: Some(device_org.clone()),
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
                        org_id: Some(device_org.clone()),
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
                    org_id: Some(device_org.clone()),
                    policy_change: None,
                });
            }
            let mismatch_summary = format!(
                "Endpoint {} reported install_profile `{}` but server enforces `{}`; kept server value",
                device.id,
                reported_profile.as_str(),
                authoritative_profile.as_str()
            );
            let prior_profile_event = guard.audit.iter().find(|entry| {
                entry.target == device.id
                    && matches!(
                        entry.kind.as_str(),
                        "device.install_profile_mismatch" | "device.install_profile_restored"
                    )
            });
            if profile_mismatch {
                let already_reported = prior_profile_event.is_some_and(|entry| {
                    entry.kind == "device.install_profile_mismatch"
                        && entry.summary == mismatch_summary
                });
                if !already_reported {
                    audit.push(AuditEntry {
                        id: format!("aud_{}", Uuid::now_v7().simple()),
                        timestamp: now,
                        kind: "device.install_profile_mismatch".into(),
                        actor: device.id.clone(),
                        summary: mismatch_summary,
                        target: device.id.clone(),
                        org_id: Some(device_org.clone()),
                        policy_change: None,
                    });
                }
            } else if prior_profile_event
                .is_some_and(|entry| entry.kind == "device.install_profile_mismatch")
            {
                audit.push(AuditEntry {
                    id: format!("aud_{}", Uuid::now_v7().simple()),
                    timestamp: now,
                    kind: "device.install_profile_restored".into(),
                    actor: device.id.clone(),
                    summary: format!(
                        "Endpoint {} now reports install_profile `{}` matching server value",
                        device.id,
                        authoritative_profile.as_str()
                    ),
                    target: device.id.clone(),
                    org_id: Some(device_org.clone()),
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
                    .packs_for(&device_org)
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
                    guard.kill_switch_for(&device_org).clone()
                } else {
                    KillSwitchState::Inactive
                },
            )
        };

        drop(guard);
        let org_intel_packs = self
            .checkin_org_intel_packs(admitted, &device_org, &device.id, now)
            .await;
        if let Err(err) = self.record_device_tls_pins(&device.id, server_tls.as_ref()) {
            tracing::warn!(code = %err.code, message = %err.message, "Could not store the server certificate keys a device accepts");
        }
        self.emit_live(
            &device_org,
            crate::access::perm::INVENTORY_READ,
            LiveTopic::InventoryDevice,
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
            org_intel_packs,
            fleet_key_rotation: None,
        })
    }

    /// The active inventory a console of `org_id` counts: the devices enrolled in it that are
    /// pending or active, masked for the organisation's privacy mode. Stale and retired devices,
    /// and a device with no enrolment, are left out.
    pub(crate) async fn devices_in(&self, org_id: &str) -> Result<Vec<Device>, CodedError> {
        Ok(active_devices(self.device_rows_in(org_id).await?))
    }

    /// Every device enrolled in `org_id` with where it stands, for the device list.
    pub(crate) async fn devices_in_filtered(
        &self,
        org_id: &str,
        filter: &str,
    ) -> Result<(Vec<DeviceRow>, IdentityMode), ApiError> {
        self.filtered_enrolled_devices(org_id, filter, DEVICE_FILTERS)
            .await
    }

    /// Whether `device_id` holds an active, admitted credential in `org_id`.
    pub(crate) fn is_device_enrolled_in(
        &self,
        org_id: &str,
        device_id: &str,
    ) -> Result<bool, CodedError> {
        let credentials = self.credentials()?;
        Ok(credentials
            .devices
            .get(device_id)
            .is_some_and(|credential| {
                credential.org_id == org_id
                    && matches!(credential.status, CredentialStatus::Active)
                    && credential.admission == DeviceAdmission::Admitted
            }))
    }

    /// Devices of `org_id` that are stale or retired, which the overview does not count.
    pub(super) async fn silent_device_ids(
        &self,
        org_id: &str,
    ) -> Result<BTreeSet<String>, CodedError> {
        let rows = self.device_rows_in(org_id).await?;
        Ok(rows
            .into_iter()
            .filter(|row| !row.lifecycle.is_active())
            .map(|row| row.device.id)
            .collect())
    }

    async fn device_rows_in(&self, org_id: &str) -> Result<Vec<DeviceRow>, CodedError> {
        let credentials = self.credentials()?;
        let guard = self.inner.read().await;
        let policy = guard.silence_policy(&self.limits.server.enrolment)?;
        Ok(collect_enrolled_devices(&credentials, &guard, &policy, org_id).0)
    }

    pub(crate) async fn agent_rows_in(
        &self,
        org_id: &str,
    ) -> Result<Vec<AgentInventoryRow>, CodedError> {
        let devices = self.devices_in(org_id).await?;
        Ok(devices
            .into_iter()
            .flat_map(|dev| {
                let device_id = dev.id;
                let device_name = dev.hostname;
                dev.agents.into_iter().map(move |agent| AgentInventoryRow {
                    composite_id: format!("{}:{}", device_id, agent.id),
                    device_id: device_id.clone(),
                    device_name: device_name.clone(),
                    agent,
                })
            })
            .collect())
    }

    pub(crate) async fn mcp_rows_in(
        &self,
        org_id: &str,
    ) -> Result<Vec<McpInventoryRow>, CodedError> {
        let devices = self.devices_in(org_id).await?;
        Ok(devices
            .into_iter()
            .flat_map(|dev| {
                let device_id = dev.id;
                let device_name = dev.hostname;
                dev.mcp_servers
                    .into_iter()
                    .map(move |server| McpInventoryRow {
                        composite_id: format!(
                            "{}:{}:{}",
                            device_id, server.source_agent, server.name
                        ),
                        device_id: device_id.clone(),
                        device_name: device_name.clone(),
                        server,
                    })
            })
            .collect())
    }

    pub(crate) async fn inventory_summary_in(
        &self,
        org_id: &str,
    ) -> Result<InventorySummary, CodedError> {
        Ok(InventorySummary::of(&self.devices_in(org_id).await?))
    }

    pub(crate) async fn artifacts_in(
        &self,
        org_id: &str,
    ) -> Result<Vec<ArtifactEntry>, CodedError> {
        let devices = self.devices_in(org_id).await?;
        Ok(collect_sorted_artifacts(&devices))
    }

    pub(crate) async fn artifacts_in_filtered(
        &self,
        org_id: &str,
        filter: &str,
    ) -> Result<(Vec<ArtifactEntry>, IdentityMode), ApiError> {
        let (rows, identity_mode) = self
            .filtered_enrolled_devices(org_id, filter, ARTIFACT_FILTERS)
            .await?;
        Ok((
            collect_sorted_artifacts(&active_devices(rows)),
            identity_mode,
        ))
    }

    async fn filtered_enrolled_devices(
        &self,
        org_id: &str,
        filter: &str,
        allowed_filters: &[FilterFieldSpec],
    ) -> Result<(Vec<DeviceRow>, IdentityMode), ApiError> {
        let credentials = self.credentials()?;
        let guard = self.inner.read().await;
        let identity_mode = guard.effective_privacy_for(org_id).identity_mode;
        check_filter_privacy(identity_mode, filter, allowed_filters, &self.limits.filter)?;
        let policy = guard.silence_policy(&self.limits.server.enrolment)?;
        Ok(collect_enrolled_devices(
            &credentials,
            &guard,
            &policy,
            org_id,
        ))
    }

    pub async fn record_update_report(
        &self,
        endpoint: &EndpointRequest,
        mut report: grdr_model::UpdateReport,
        now: Timestamp,
    ) -> Result<grdr_proto::canonical::fleet::ReportUpdateResponse, CodedError> {
        self.fleet_signer()?;
        let device_id = endpoint.proof.device_id.clone();
        if report.device_id != device_id {
            return Err(forbidden(
                "UpdateReport device ID does not match the credential.",
            ));
        }
        if report.report_id.trim().is_empty() || report.channel.trim().is_empty() {
            return Err(CodedError::new(
                CODE_INVALID_INPUT,
                "UpdateReport requires non-empty report_id and channel.",
                "Supply a complete UpdateReport message.",
            ));
        }
        let _ = self.verify_enrolled_endpoint_no_nonce(&endpoint.proof)?;
        report.reported_at = report.reported_at.min(now);

        let device_org = self.org_for_device_or_credential(&device_id).await?;
        let mut guard = self.inner.write().await;
        let audit = AuditEntry {
            id: format!("aud_{}", Uuid::now_v7().simple()),
            timestamp: now,
            kind: "device.update_report".into(),
            actor: device_id.clone(),
            summary: format!(
                "Update {} {}: {} -> {} (slot {})",
                report.channel,
                report.outcome,
                report.from_version,
                report.target_version,
                report.active_slot
            ),
            target: device_id.clone(),
            org_id: Some(device_org.clone()),
            policy_change: None,
        };

        self.append_endpoint_audit(&mut guard, &[audit])?;
        if !guard
            .update_reports
            .iter()
            .any(|r| r.device_id == device_id && r.report_id == report.report_id)
        {
            guard.update_reports.push(report.clone());
            if guard.update_reports.len() > super::MAX_RETAINED_EVENTS {
                let overflow = guard
                    .update_reports
                    .len()
                    .saturating_sub(super::MAX_RETAINED_EVENTS);
                guard.update_reports.drain(..overflow);
            }
        }
        if let Some(storage) = &self.storage {
            storage.persist_update_reports(&guard.update_reports)?;
        }
        drop(guard);

        self.emit_live(
            &device_org,
            crate::access::perm::INVENTORY_READ,
            LiveTopic::InventoryUpdateReport,
            format!(
                "Endpoint {} update report ({}): {} -> {}",
                device_id, report.outcome, report.from_version, report.target_version
            ),
            None,
        );

        Ok(grdr_proto::canonical::fleet::ReportUpdateResponse {
            accepted: true,
            server_time: Some(grdr_proto::canonical::common_types::ProtoTimestamp {
                seconds: now.as_second(),
                nanos: now.subsec_nanosecond(),
            }),
        })
    }

    pub async fn pending_commands_for_device(
        &self,
        endpoint: &EndpointRequest,
        requested_device_id: &str,
    ) -> Result<grdr_proto::canonical::fleet::PendingCommandsResponse, CodedError> {
        let device_id = endpoint.proof.device_id.clone();
        if !requested_device_id.trim().is_empty() && requested_device_id != device_id {
            return Err(forbidden(
                "PendingCommands device ID does not match the credential.",
            ));
        }
        let _ = self.verify_enrolled_endpoint_no_nonce(&endpoint.proof)?;
        Ok(grdr_proto::canonical::fleet::PendingCommandsResponse {
            commands: Vec::new(),
        })
    }

    /// Server-trusted assurance state of every device `org_id` enrolled whose credential is
    /// still active; revoked, retired, released, or re-enrolling devices attest nothing, and a
    /// device's install profile comes exclusively from its issuing credential.
    pub(crate) fn measured_device_assurance(
        &self,
        store: &StoreData,
        org_id: &str,
    ) -> Result<BTreeMap<String, MeasuredDeviceAssurance>, CodedError> {
        let credentials = self.credentials()?;
        Ok(store
            .devices
            .iter()
            .filter_map(|device| {
                let credential = credentials.devices.get(&device.id)?;
                if credential.org_id != org_id || !is_active_credential(credential) {
                    return None;
                }
                let profile = match &credential.issuer {
                    CredentialIssuer::DeploymentKey(id) => credentials
                        .deployment_keys
                        .get(id)
                        .map_or(InstallProfile::User, |dk| dk.key.install_profile),
                    CredentialIssuer::EnrolmentRule(_) => InstallProfile::Protected,
                };
                Some((
                    device.id.clone(),
                    MeasuredDeviceAssurance {
                        admitted: credential.admission == DeviceAdmission::Admitted,
                        profile,
                        hook_effective: device.hook_effective,
                    },
                ))
            })
            .collect())
    }
}
fn active_devices(rows: Vec<DeviceRow>) -> Vec<Device> {
    rows.into_iter()
        .filter(|row| row.lifecycle.is_active())
        .map(|row| row.device)
        .collect()
}

fn collect_enrolled_devices(
    credentials: &DeviceCredentials,
    data: &StoreData,
    policy: &SilencePolicy,
    org_id: &str,
) -> (Vec<DeviceRow>, IdentityMode) {
    let identity_mode = data.effective_privacy_for(org_id).identity_mode;
    let now = Timestamp::now();
    let (mut devices, lifecycles): (Vec<Device>, Vec<DeviceLifecycle>) = data
        .devices
        .iter()
        .filter_map(|device| {
            let enrolled = credentials
                .devices
                .get(&device.id)
                .filter(|enrolled| enrolled.org_id == org_id)?;
            Some((
                device.clone(),
                policy.lifecycle(enrolled, device.last_seen, now),
            ))
        })
        .unzip();
    mask_devices(&mut devices, data, org_id);
    let rows = devices
        .into_iter()
        .zip(lifecycles)
        .map(|(mut device, lifecycle)| {
            device.online = device.online && lifecycle == DeviceLifecycle::Active;
            DeviceRow { device, lifecycle }
        })
        .collect();
    (rows, identity_mode)
}
