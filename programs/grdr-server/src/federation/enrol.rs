// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use axum::extract::{Extension, State};
use grdr_identity::attest::BootKeyCertificate;
use grdr_model::enrolment::DeviceAdmission;
use grdr_model::{AuditEntry, CodedError, DeploymentKey, Device, DeviceTelemetry, InstallProfile};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AuthContext;
use crate::device_auth::require_device_administrator;
use crate::store::device_credentials::initial_admission;

use super::runtime::{
    api_bad_request, api_conflict, api_denied, api_internal, api_not_found, auth_actor,
    console_caller,
};
use super::types::{
    EnrolledDeviceRecord, EnrolmentOrigin, FedError, FederationState, KeyProtectionGrade,
    ServerEnrolmentState, fleet_key_error,
};

#[derive(Debug, Deserialize)]
pub struct AdmitDeploymentKeyRequest {
    pub deployment_key_id: String,
    pub device_id: String,
    pub hostname: String,
    pub boot_id: String,
    pub public_key_b64: String,
    /// The person the device is enrolled for. Only an admission by a principal who may write
    /// identities binds it; the device's own check-ins never do.
    #[serde(default)]
    pub owner_user_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EnrolmentDecisionResponse {
    pub device: EnrolledDeviceRecord,
    pub cert: Option<BootKeyCertificate>,
    pub workload_spiffe_id: Option<String>,
    pub matched_rule_id: Option<String>,
}

pub(super) struct StoreUndo {
    pub(super) prev_owner: Option<crate::store::DeviceOwner>,
    pub(super) prev_org: Option<String>,
}

pub async fn admit_deployment_key(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<AdmitDeploymentKeyRequest>,
) -> Result<Json<EnrolmentDecisionResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    require_device_administrator(ctx).map_err(|err| api_denied(&err.message))?;
    st.app.fleet_signer().map_err(fleet_key_error)?;
    if req.device_id.trim().is_empty()
        || req.device_id.trim() != req.device_id
        || !grdr_wire::fleet_response::is_valid_rfc9421_token(&req.device_id)
        || req.hostname.trim().is_empty()
        || req.public_key_b64.trim().is_empty()
        || req.public_key_b64.trim() != req.public_key_b64
    {
        return Err(api_bad_request(
            "device_id, hostname, and public_key_b64 are required",
        ));
    }
    let dev_key_id = grdr_crypto::public_key_id_b64(&req.public_key_b64)
        .map_err(|e| api_bad_request(&format!("invalid device public key: {e}")))?;

    let now = Timestamp::now();
    let mut store_guard = st.app.inner.write().await;
    let mut rt = st.runtime.write().await;
    {
        let existing_inventory = match &st.app.storage {
            Some(storage) => storage
                .inventory_device(&req.device_id)
                .map_err(|e| api_internal(&e.message))?
                .is_some(),
            None => false,
        };
        let inactive = st
            .app
            .inactive_device_ids_for_org(&ctx.tenant_id)
            .map_err(|e| api_internal(&e.message))?;
        let tenant = rt.tenant_mut(&ctx.tenant_id);
        if tenant.enrolled_devices.contains_key(&req.device_id)
            || store_guard.devices.iter().any(|d| d.id == req.device_id)
            || existing_inventory
        {
            return Err(api_conflict("Device cannot be enrolled."));
        }
        let active_count = tenant
            .enrolled_devices
            .iter()
            .filter(|(id, device)| {
                device.state != ServerEnrolmentState::Rejected && !inactive.contains(id.as_str())
            })
            .count();
        if active_count >= rt.limits.max_devices {
            return Err(api_denied("tenant enrolled device cap reached"));
        }
    }

    let trusted_key =
        grdr_model::TrustedKeyInfo::device_key(dev_key_id.clone(), req.public_key_b64.clone());
    let (deployment_key, rollback) = st
        .app
        .admit_endpoint(
            &ctx.tenant_id,
            &req.deployment_key_id,
            &req.device_id,
            &trusted_key,
            boot_key_admission,
        )
        .map_err(|err| {
            if crate::fleet_key::is_missing_fleet_key(&err) {
                fleet_key_error(err)
            } else if err.code == grdr_model::error::CODE_NOT_FOUND {
                api_not_found(&err.message)
            } else if err.code == grdr_model::error::CODE_INVALID_INPUT {
                api_bad_request(&err.message)
            } else if err.code == crate::store::device_credentials::CODE_DEVICE_FORBIDDEN
                || err.code == crate::store::device_credentials::CODE_DEVICE_PROOF
            {
                api_denied(&err.message)
            } else {
                api_internal(&err.message)
            }
        })?;
    let profile = deployment_profile_from_str(&deployment_key.install_profile)
        .map_err(|err| api_bad_request(&err.message))?;
    let essentials_locked = profile == InstallProfile::Protected;
    let initial_state =
        match boot_key_admission(&deployment_key).map_err(|err| api_bad_request(&err.message))? {
            DeviceAdmission::Admitted => ServerEnrolmentState::Admitted,
            DeviceAdmission::Pending | DeviceAdmission::Released => ServerEnrolmentState::Pending,
        };
    let cert = (initial_state == ServerEnrolmentState::Admitted).then(|| BootKeyCertificate {
        device_id: req.device_id.clone(),
        boot_id: req.boot_id.clone(),
        key_id: dev_key_id.clone(),
        public_key_b64: req.public_key_b64.clone(),
        issued_at: now,
    });
    let undo = StoreUndo {
        prev_owner: store_guard.device_owners.get(&req.device_id).cloned(),
        prev_org: store_guard
            .respond
            .device_orgs
            .insert(req.device_id.clone(), ctx.tenant_id.clone()),
    };
    store_guard.devices.push(Device {
        id: req.device_id.clone(),
        hostname: req.hostname.clone(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        install_profile: profile,
        daemon_version: env!("CARGO_PKG_VERSION").to_string(),
        online: true,
        hook_effective: false,
        agents: Vec::new(),
        mcp_servers: Vec::new(),
        artifacts: Vec::new(),
        user_id: None,
        user_display: None,
        last_seen: now,
        public_key: Some(trusted_key),
        last_refusal: None,
        telemetry: DeviceTelemetry::default(),
    });
    store_guard.bind_device_owner(&req.device_id, req.owner_user_id.as_deref(), now);
    if let Err(err) = st.app.persist_store(&store_guard) {
        let rb_err = revert_admitted_store(&st, &mut store_guard, &req.device_id, undo, &rollback);
        return Err(combine_store_err(&err.message, rb_err));
    }

    let dev = EnrolledDeviceRecord {
        device_id: req.device_id.clone(),
        hostname: req.hostname,
        profile,
        essentials_floor_locked: essentials_locked,
        state: initial_state,
        origin: EnrolmentOrigin::DeploymentKey {
            deployment_key_id: req.deployment_key_id,
        },
        key_id: cert.as_ref().map(|c| c.key_id.clone()),
        key_protection: KeyProtectionGrade::File,
        hardware_key_b64: None,
        hardware_serial_hmac: None,
        hardware_udid_hmac: None,
        enrolled_at: now,
    };

    rt.tenant_mut(&ctx.tenant_id)
        .enrolled_devices
        .insert(dev.device_id.clone(), dev.clone());
    if let Err(err) = st.persist_runtime(&rt) {
        rt.tenant_mut(&ctx.tenant_id)
            .enrolled_devices
            .remove(&dev.device_id);
        if let Some(rb_err) =
            revert_admitted_store(&st, &mut store_guard, &dev.device_id, undo, &rollback)
        {
            return Err(api_internal(&format!(
                "{}; rollback failed: {rb_err}",
                err.0.message()
            )));
        }
        return Err(err);
    }
    let entry = AuditEntry {
        id: format!("aud-{}", Uuid::now_v7().simple()),
        kind: "connect.enrol.deployment_key".into(),
        actor: auth_actor(auth.as_deref()).to_owned(),
        summary: format!(
            "Enrolled device `{}` via deployment key (profile={:?}, state={:?})",
            dev.device_id, dev.profile, dev.state
        ),
        target: dev.device_id.clone(),
        timestamp: now,
        org_id: Some(ctx.tenant_id.clone()),
        policy_change: None,
    };
    if let Err(err) = st.app.append_endpoint_audit(&mut store_guard, &[entry]) {
        let mut rb_errors = Vec::new();
        rt.tenant_mut(&ctx.tenant_id)
            .enrolled_devices
            .remove(&dev.device_id);
        if let Err(rt_err) = st.persist_runtime(&rt) {
            tracing::error!(error = %rt_err.0.message(), "failed to roll back runtime enrolment");
            rb_errors.push(rt_err.0.message().to_owned());
        }
        if let Some(store_rb) =
            revert_admitted_store(&st, &mut store_guard, &dev.device_id, undo, &rollback)
        {
            rb_errors.push(store_rb);
        }
        return Err(if rb_errors.is_empty() {
            api_internal(&err.message)
        } else {
            api_internal(&format!(
                "{}; rollback failed: {}",
                err.message,
                rb_errors.join("; ")
            ))
        });
    }

    Ok(Json(EnrolmentDecisionResponse {
        device: dev,
        cert,
        workload_spiffe_id: None,
        matched_rule_id: None,
    }))
}

/// The key's approval policy decides, as for every join, except that a machine on a User-profile
/// key always waits: a boot key certificate vouches for the Essentials floor only a Protected
/// install holds.
pub(super) fn boot_key_admission(key: &DeploymentKey) -> Result<DeviceAdmission, CodedError> {
    Ok(match deployment_profile_from_str(&key.install_profile)? {
        InstallProfile::Protected => initial_admission(key),
        InstallProfile::User => DeviceAdmission::Pending,
    })
}

fn deployment_profile_from_str(raw: &str) -> Result<InstallProfile, CodedError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "user" | "watch" => Ok(InstallProfile::User),
        "protected" | "enforced" | "standard" => Ok(InstallProfile::Protected),
        other => Err(CodedError::new(
            grdr_model::error::CODE_INVALID_INPUT,
            format!("unsupported deployment key install_profile `{other}`"),
            "Use user or protected in deployment key install_profile.",
        )),
    }
}

fn combine_store_err(primary: &str, rollback: Option<String>) -> FedError {
    match rollback {
        None => api_internal(primary),
        Some(rb) => api_internal(&format!("{primary}; rollback failed: {rb}")),
    }
}

pub(super) fn revert_admitted_store(
    st: &FederationState,
    store_guard: &mut crate::store::StoreData,
    device_id: &str,
    undo: StoreUndo,
    rollback: &crate::store::device_credentials::EnrolRollback,
) -> Option<String> {
    let mut errors = Vec::new();
    store_guard.devices.retain(|d| d.id != device_id);
    match undo.prev_owner {
        Some(owner) => {
            store_guard
                .device_owners
                .insert(device_id.to_owned(), owner);
        }
        None => {
            store_guard.device_owners.remove(device_id);
        }
    }
    match undo.prev_org {
        Some(org) => {
            store_guard
                .respond
                .device_orgs
                .insert(device_id.to_owned(), org);
        }
        None => {
            store_guard.respond.device_orgs.remove(device_id);
        }
    }
    if let Some(storage) = &st.app.storage
        && let Err(err) = storage.delete_inventory_device(device_id)
    {
        tracing::error!(code = %err.code, device_id, "failed to roll back inventory device");
        errors.push(err.message);
    }
    if let Err(err) = st.app.persist_store(store_guard) {
        tracing::error!(code = %err.code, device_id, "failed to persist store rollback");
        errors.push(err.message);
    }
    if let Err(err) = st.app.revert_endpoint_enrolment(device_id, rollback) {
        tracing::error!(code = %err.code, device_id, "failed to roll back device credential");
        errors.push(err.message);
    }
    (!errors.is_empty()).then(|| errors.join("; "))
}
