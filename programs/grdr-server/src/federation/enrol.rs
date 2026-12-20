// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use axum::Json;
use axum::extract::{Extension, State};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use grdr_identity::attest::BootKeyCertificate;
use grdr_identity::jwt_keys::MAX_FEDERATION_TOKEN_TTL_SECS;
use grdr_model::enrolment::DeviceAdmission;
use grdr_model::{AuditEntry, CodedError, DeploymentKey, Device, InstallProfile};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::AuthContext;
use crate::device_auth::require_device_administrator;
use crate::store::device_credentials::{
    CODE_DEVICE_FORBIDDEN, CODE_DEVICE_PROOF, CredentialIssuer, deployment_profile_from_str,
    initial_admission,
};

use super::enrol_json::{
    MAX_HARDWARE_ATTESTATION_BYTES, has_forbidden_control_bytes, parse_hardware_attestation_payload,
};
use super::runtime::{
    api_bad_request, api_conflict, api_denied, api_internal, api_not_found, auth_actor,
    console_caller,
};
use super::types::{
    EnrolmentDecision, EnrolmentMethod, FedError, FederationState, ServerEnrolmentState,
    TenantFederationState,
};

const MAX_HARDWARE_FIELD_BYTES: usize = 256;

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
    pub device: EnrolmentDecision,
    pub cert: Option<BootKeyCertificate>,
    pub workload_spiffe_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AttestedEnrolRequest {
    pub device_id: String,
    pub hostname: String,
    pub boot_id: String,
    pub hardware_vendor: String,
    pub attestation_signature_b64: String,
    pub attestation_payload: String,
}

#[derive(Debug)]
pub struct HardwareAttestationPayload {
    pub device_id: String,
    pub boot_id: String,
    pub hardware_vendor: String,
    pub device_pubkey_b64: String,
    pub nonce: String,
    pub iat: i64,
    pub exp: i64,
}

pub async fn admit_deployment_key(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<AdmitDeploymentKeyRequest>,
) -> Result<Json<EnrolmentDecisionResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    require_device_administrator(ctx).map_err(|err| api_denied(&err.message))?;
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
    ensure_not_enrolled(&st, &store_guard, &ctx.tenant_id, &req.device_id)?;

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
            if err.code == grdr_model::error::CODE_NOT_FOUND {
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
    let prev_owner = store_guard.device_owners.get(&req.device_id).cloned();
    store_guard.devices.push(enrolled_device(
        &req.device_id,
        &req.hostname,
        profile,
        trusted_key,
        now,
    ));
    store_guard.bind_device_owner(&req.device_id, req.owner_user_id.as_deref(), now);
    if let Err(err) = st.app.persist_store(&store_guard) {
        revert_admitted_store(&st, &mut store_guard, &req.device_id, prev_owner, &rollback);
        return Err(api_internal(&err.message));
    }

    let dev = EnrolmentDecision {
        device_id: req.device_id.clone(),
        hostname: req.hostname,
        profile,
        essentials_floor_locked: essentials_locked,
        state: initial_state,
        method: EnrolmentMethod::DeploymentKey,
        key_id: cert.as_ref().map(|c| c.key_id.clone()),
        deployment_key_id: Some(req.deployment_key_id),
        enrolled_at: now,
    };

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
        revert_admitted_store(&st, &mut store_guard, &dev.device_id, prev_owner, &rollback);
        return Err(api_internal(&err.message));
    }

    Ok(Json(EnrolmentDecisionResponse {
        device: dev,
        cert,
        workload_spiffe_id: None,
    }))
}

pub async fn enrol_attested_hardware(
    State(st): State<FederationState>,
    auth: Option<Extension<AuthContext>>,
    Json(req): Json<AttestedEnrolRequest>,
) -> Result<Json<EnrolmentDecisionResponse>, FedError> {
    st.ensure_healthy()?;
    let ctx = console_caller(auth.as_deref())?;
    if !matches!(
        req.hardware_vendor.as_str(),
        "tpm2" | "apple_secure_enclave" | "mdm_scep_ca"
    ) {
        return Err(api_bad_request(
            "hardware_vendor must be tpm2, apple_secure_enclave, or mdm_scep_ca",
        ));
    }
    if req.device_id.trim().is_empty()
        || req.device_id.len() > MAX_HARDWARE_FIELD_BYTES
        || req.boot_id.trim().is_empty()
        || req.boot_id.len() > MAX_HARDWARE_FIELD_BYTES
        || req.attestation_signature_b64.len() > MAX_HARDWARE_ATTESTATION_BYTES
    {
        return Err(api_bad_request(
            "device_id, boot_id, and signature must be non-empty and within size limits",
        ));
    }
    if req.attestation_payload.trim().is_empty()
        || req.attestation_payload.len() > MAX_HARDWARE_ATTESTATION_BYTES
        || has_forbidden_control_bytes(&req.attestation_payload)
    {
        return Err(api_bad_request(
            "attestation_payload must be non-empty JSON within 16 KiB without control bytes",
        ));
    }
    let now = Timestamp::now();
    let now_sec = now.as_second();
    let payload: HardwareAttestationPayload = {
        let mut rt = st.runtime.write().await;
        let max_skew = rt.limits.max_skew_secs;
        let tenant = rt.tenant_mut(&ctx.tenant_id);
        verify_pinned_hardware_signature(
            tenant,
            &req.hardware_vendor,
            &req.attestation_payload,
            &req.attestation_signature_b64,
        )?;
        let raw_attestation = req.attestation_payload.as_str();
        if raw_attestation.len() > MAX_HARDWARE_ATTESTATION_BYTES {
            return Err(api_bad_request(
                "attestation_payload exceeds 16 KiB maximum size",
            ));
        }
        let parsed = parse_hardware_attestation_payload(raw_attestation)
            .map_err(|e| api_bad_request(&format!("invalid hardware attestation payload: {e}")))?;
        if parsed.device_id != req.device_id
            || parsed.boot_id != req.boot_id
            || parsed.hardware_vendor != req.hardware_vendor
            || parsed.nonce.trim().is_empty()
            || parsed.nonce.len() > MAX_HARDWARE_FIELD_BYTES
            || parsed.device_pubkey_b64.len() > MAX_HARDWARE_FIELD_BYTES
            || parsed.iat > now_sec.saturating_add(max_skew)
            || parsed.exp <= now_sec
            || parsed.exp.saturating_sub(parsed.iat) > MAX_FEDERATION_TOKEN_TTL_SECS
        {
            return Err(api_denied(
                "hardware attestation claims failed device/boot/freshness binding",
            ));
        }
        grdr_crypto::validate_public_key_b64(&parsed.device_pubkey_b64)
            .map_err(|e| api_bad_request(&format!("invalid attested device key: {e}")))?;
        parsed
    };

    // Key the per-client rate bucket on the authenticated console principal rather than the
    // caller-chosen device_id so rotating device_id cannot bypass the principal bound.
    st.ledger
        .consume_hardware_nonce(
            &ctx.tenant_id,
            &ctx.principal_id,
            &req.hardware_vendor,
            &payload.nonce,
            payload.exp,
            now_sec,
        )
        .await?;

    let cert = BootKeyCertificate {
        device_id: req.device_id.clone(),
        boot_id: req.boot_id,
        key_id: format!("hw_{}", Uuid::now_v7().simple()),
        public_key_b64: payload.device_pubkey_b64,
        issued_at: now,
    };
    let dev = EnrolmentDecision {
        device_id: req.device_id.clone(),
        hostname: req.hostname,
        profile: InstallProfile::Protected,
        essentials_floor_locked: true,
        state: ServerEnrolmentState::Admitted,
        method: EnrolmentMethod::AttestedHardware,
        key_id: Some(cert.key_id.clone()),
        deployment_key_id: None,
        enrolled_at: now,
    };
    let mut store_guard = st.app.inner.write().await;
    {
        let rt = st.runtime.read().await;
        // The ledger wait released the lock: the tenant or signing CA key may have been removed since.
        let tenant = rt.tenant(&ctx.tenant_id).ok_or_else(|| {
            api_denied("no pinned hardware CA keys configured for requested vendor")
        })?;
        verify_pinned_hardware_signature(
            tenant,
            &req.hardware_vendor,
            &req.attestation_payload,
            &req.attestation_signature_b64,
        )?;
    }
    let trusted_key =
        grdr_model::TrustedKeyInfo::device_key(cert.key_id.clone(), cert.public_key_b64.clone());
    admit_federated_device(
        &st,
        &mut store_guard,
        &ctx.tenant_id,
        &dev,
        trusted_key,
        now,
    )
    .await?;
    Ok(Json(EnrolmentDecisionResponse {
        device: dev,
        cert: Some(cert),
        workload_spiffe_id: None,
    }))
}

/// The inventory record a device gets when it enrols outside a check-in: what the server
/// knows is the host name, the install profile and the key it enrolled with.
pub(super) fn enrolled_device(
    device_id: &str,
    hostname: &str,
    profile: InstallProfile,
    key: grdr_model::TrustedKeyInfo,
    now: Timestamp,
) -> Device {
    Device {
        id: device_id.to_owned(),
        hostname: hostname.to_owned(),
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
        public_key: Some(key),
        last_refusal: None,
    }
}

/// Refuses a device ID that is already enrolled. Same-tenant duplicates return conflict;
/// collisions with another tenant or unowned record fail with forbidden to avoid an oracle.
pub(super) fn ensure_not_enrolled(
    st: &FederationState,
    data: &crate::store::StoreData,
    tenant_id: &str,
    device_id: &str,
) -> Result<(), FedError> {
    if let Some(org_id) = st
        .app
        .credential_org(device_id)
        .map_err(|e| api_internal(&e.message))?
    {
        if org_id == tenant_id {
            return Err(api_conflict(&format!(
                "device_id `{device_id}` is already enrolled"
            )));
        }
        return Err(api_denied("device_id is unavailable for enrollment"));
    }
    if let Some(owner) = data.respond.device_orgs.get(device_id) {
        if owner == tenant_id {
            return Err(api_conflict(&format!(
                "device_id `{device_id}` is already enrolled"
            )));
        }
        return Err(api_denied("device_id is unavailable for enrollment"));
    }
    let in_storage = match &st.app.storage {
        Some(storage) => storage
            .inventory_device(device_id)
            .map_err(|e| api_internal(&e.message))?
            .is_some(),
        None => false,
    };
    if in_storage || data.devices.iter().any(|d| d.id == device_id) {
        return Err(api_denied("device_id is unavailable for enrollment"));
    }
    Ok(())
}

/// Records a device enrolled by attestation or workload identity in both the shared credential
/// store and the inventory. The caller holds the store lock; a failed write leaves nothing behind.
pub(super) async fn admit_federated_device(
    st: &FederationState,
    data: &mut crate::store::StoreData,
    tenant_id: &str,
    dev: &EnrolmentDecision,
    key: grdr_model::TrustedKeyInfo,
    now: Timestamp,
) -> Result<(), FedError> {
    ensure_not_enrolled(st, data, tenant_id, &dev.device_id)?;
    let issuer = match dev.method {
        EnrolmentMethod::AttestedHardware => CredentialIssuer::AttestedHardware {
            install_profile: dev.profile,
        },
        EnrolmentMethod::WorkloadOidc => CredentialIssuer::WorkloadOidc {
            install_profile: dev.profile,
        },
        EnrolmentMethod::DeploymentKey => {
            return Err(api_internal(
                "deployment key admission must use admit_endpoint",
            ));
        }
    };
    let max_devices = st.runtime.read().await.limits.max_devices;
    st.app
        .admit_federated_credential(tenant_id, &dev.device_id, &key, issuer.clone(), max_devices)
        .map_err(|err| {
            if err.code == grdr_model::error::CODE_CONFLICT {
                api_conflict(&err.message)
            } else if err.code == CODE_DEVICE_FORBIDDEN || err.code == CODE_DEVICE_PROOF {
                api_denied(&err.message)
            } else {
                api_internal(&err.message)
            }
        })?;
    let had_org = data.respond.device_orgs.contains_key(&dev.device_id);
    if let Err(_err) = data
        .respond
        .register_tenant_binding(tenant_id, None, Some(&dev.device_id))
    {
        let _ =
            st.app
                .remove_federated_credential_if_matches(tenant_id, &dev.device_id, &key, &issuer);
        return Err(api_denied("device_id is unavailable for enrollment"));
    }
    data.devices.push(enrolled_device(
        &dev.device_id,
        &dev.hostname,
        dev.profile,
        key.clone(),
        now,
    ));
    if let Err(err) = st.app.persist_store(data) {
        data.devices.retain(|d| d.id != dev.device_id);
        if !had_org {
            data.respond.device_orgs.remove(&dev.device_id);
        }
        let _ =
            st.app
                .remove_federated_credential_if_matches(tenant_id, &dev.device_id, &key, &issuer);
        return Err(api_internal(&err.message));
    }
    Ok(())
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

fn verify_pinned_hardware_signature(
    tenant: &TenantFederationState,
    vendor: &str,
    payload: &str,
    signature_b64: &str,
) -> Result<(), FedError> {
    let ca_keys = tenant
        .trusted_hardware_ca_keys
        .get(vendor)
        .filter(|keys| !keys.is_empty())
        .ok_or_else(|| api_denied("no pinned hardware CA keys configured for requested vendor"))?;
    let signed_by_pinned_key = ca_keys.iter().any(|jwk| {
        jwk.public_key_bytes().is_ok_and(|pk| {
            grdr_crypto::verify_bytes(
                &B64.encode(pk),
                "grdr.enrol.hardware.v1",
                payload.as_bytes(),
                signature_b64,
            )
            .is_ok()
        })
    });
    if !signed_by_pinned_key {
        return Err(api_denied(
            "hardware attestation signature did not match any pinned CA key",
        ));
    }
    Ok(())
}

fn revert_admitted_store(
    st: &FederationState,
    store_guard: &mut crate::store::StoreData,
    device_id: &str,
    prev_owner: Option<crate::store::DeviceOwner>,
    rollback: &crate::store::device_credentials::EnrolRollback,
) {
    store_guard.devices.retain(|d| d.id != device_id);
    match prev_owner {
        Some(owner) => {
            store_guard
                .device_owners
                .insert(device_id.to_owned(), owner);
        }
        None => {
            store_guard.device_owners.remove(device_id);
        }
    }
    if let Some(storage) = &st.app.storage {
        let _ = storage.delete_inventory_device(device_id);
    }
    let _ = st.app.persist_store(store_guard);
    let _ = st.app.revert_endpoint_enrolment(device_id, rollback);
}
