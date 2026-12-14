// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::{sha256_hex, validate_public_key_b64, verify_bytes};
use grdr_model::{CodedError, DeploymentKey, TrustedKeyInfo, error::CODE_STORE_IO};
use grdr_wire::device_request::{
    DEVICE_NOT_ENROLLED, DeviceRequestProof, NEXT_DEVICE_KEY_DOMAIN, device_id_for_key,
    next_device_key_payload,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::AppState;
use super::deployment_credentials::{
    find_active_deployment_key, find_deployment_key_mut, require_issuing_key, use_deployment_key,
};
use super::kv::{Expect, KvError};

pub(crate) const CODE_DEVICE_PROOF: &str = "GRDR-ENROL-0004";
pub(crate) const CODE_DEVICE_FORBIDDEN: &str = "GRDR-ENROL-0005";
const CREDENTIALS: &str = "device_credentials";
const DEVICE_NONCES: &str = "device_nonces";

#[derive(Default, Serialize, Deserialize)]
pub(super) struct DeviceCredentials {
    pub(super) deployment_keys: BTreeMap<String, DeploymentCredential>,
    pub(super) devices: BTreeMap<String, DeviceCredential>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct DeploymentCredential {
    pub(super) key: DeploymentKey,
    pub(super) token_hash: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct DeviceCredential {
    pub(super) key: TrustedKeyInfo,
    pub(super) previous_keys: Vec<TrustedKeyInfo>,
    pub(super) deployment_key_id: String,
    pub(super) status: CredentialStatus,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) enum CredentialStatus {
    Active,
    Revoked,
    ReenrolmentAllowed(TrustedKeyInfo),
}

#[derive(Clone)]
pub(crate) struct EnrolRollback {
    prior_device: Option<DeviceCredential>,
    deployment_key_id: String,
}

pub(crate) fn forbidden(message: &str) -> CodedError {
    CodedError::new(
        CODE_DEVICE_FORBIDDEN,
        message,
        "Check the device and organisation enrollment.",
    )
}

pub(crate) fn invalid_proof() -> CodedError {
    CodedError::new(
        CODE_DEVICE_PROOF,
        "Device proof is absent or invalid.",
        "Sign the request with a current device credential.",
    )
}

pub(super) fn not_enrolled() -> CodedError {
    CodedError::new(
        DEVICE_NOT_ENROLLED,
        "Device is not enrolled.",
        "Enrol the device before sending reports.",
    )
}

pub(super) fn storage_error(error: KvError) -> CodedError {
    match error {
        KvError::Storage(error) => error,
        KvError::Mismatch { .. } => CodedError::new(
            CODE_STORE_IO,
            "Credential update conflicted.",
            "Retry the operation.",
        ),
    }
}

fn keys_match(a: &TrustedKeyInfo, b: &TrustedKeyInfo) -> bool {
    a.key_id == b.key_id && a.public_key_b64 == b.public_key_b64
}

pub(super) fn valid_key(key: &TrustedKeyInfo) -> Result<(), CodedError> {
    if key.public_key_b64.trim() != key.public_key_b64
        || !grdr_wire::fleet_response::is_valid_rfc9421_token(&key.key_id)
    {
        return Err(invalid_proof());
    }
    validate_public_key_b64(&key.public_key_b64).map_err(|_| invalid_proof())
}

impl DeviceCredential {
    fn authenticate(&self, proof: &DeviceRequestProof) -> Result<(), CodedError> {
        match self.status {
            CredentialStatus::Active => {}
            CredentialStatus::Revoked => {
                return Err(forbidden("Device credential has been revoked."));
            }
            CredentialStatus::ReenrolmentAllowed(_) => return Err(not_enrolled()),
        }
        proof
            .verify_device_key(&self.key.key_id, &self.key.public_key_b64)
            .map_err(|_| invalid_proof())
    }
}

impl AppState {
    pub(super) fn credentials(&self) -> Result<DeviceCredentials, CodedError> {
        Ok(self
            .kv
            .get(CREDENTIALS, self.org_id().as_str())
            .map_err(storage_error)?
            .map_or_else(DeviceCredentials::default, |r| r.value))
    }

    pub(super) fn update_credentials<T>(
        &self,
        update: impl FnMut(&mut DeviceCredentials) -> Result<T, CodedError>,
    ) -> Result<T, CodedError> {
        self.update_device_record(CREDENTIALS, self.org_id().as_str(), update)
    }

    fn update_device_record<S, T>(
        &self,
        namespace: &str,
        id: &str,
        mut update: impl FnMut(&mut S) -> Result<T, CodedError>,
    ) -> Result<T, CodedError>
    where
        S: Default + DeserializeOwned + Serialize,
    {
        loop {
            let record = self.kv.get::<S>(namespace, id).map_err(storage_error)?;
            let (expect, mut value) = record.map_or_else(
                || (Expect::Absent, S::default()),
                |r| (Expect::Version(r.version), r.value),
            );
            let result = update(&mut value)?;
            match self.kv.put(namespace, id, expect, &value) {
                Ok(_) => return Ok(result),
                Err(KvError::Mismatch { .. }) => continue,
                Err(error) => return Err(storage_error(error)),
            }
        }
    }

    pub(super) fn claim_endpoint_nonce(
        &self,
        proof: &DeviceRequestProof,
    ) -> Result<(), CodedError> {
        self.update_device_record(
            DEVICE_NONCES,
            &proof.device_id,
            |nonces: &mut BTreeMap<String, i64>| {
                let now = Timestamp::now().as_second();
                nonces.retain(|_, expires| *expires > now);
                if proof.expires_at <= now
                    || nonces.contains_key(&proof.nonce)
                    || nonces.len() >= self.limits.server.enrolment.device_request_nonces as usize
                {
                    return Err(invalid_proof());
                }
                nonces.insert(proof.nonce.clone(), proof.expires_at);
                Ok(())
            },
        )
    }

    fn sync_enrolled_device(
        &self,
        device_id: &str,
        key: Option<&TrustedKeyInfo>,
    ) -> Result<(), CodedError> {
        let dep_id = self.fleet_replies.deployment_id();
        match key {
            Some(key) => {
                self.operator_plane
                    .register_enrolled_device(dep_id, self.org_id(), device_id, key)
            }
            None => {
                self.operator_plane
                    .unregister_enrolled_device(dep_id, self.org_id(), device_id)
            }
        }
    }

    pub(crate) fn admit_endpoint(
        &self,
        deployment_key_id: &str,
        device_id: &str,
        key: &TrustedKeyInfo,
        validate_deployment_key: impl Fn(&DeploymentKey) -> Result<(), CodedError>,
    ) -> Result<(DeploymentKey, EnrolRollback), CodedError> {
        valid_key(key)?;
        if !grdr_wire::fleet_response::is_valid_rfc9421_token(device_id) {
            return Err(invalid_proof());
        }
        let max_devices = self.limits.server.enrolment.max_devices_default as usize;
        let normalized = TrustedKeyInfo::device_key(key.key_id.clone(), key.public_key_b64.clone());
        let outcome = self.update_credentials(|credentials| {
            if credentials.devices.contains_key(device_id) {
                return Err(forbidden("Device ID is unavailable for enrollment."));
            }
            if credentials.devices.len() >= max_devices {
                return Err(forbidden("Organisation device limit reached."));
            }
            if used_key(credentials, device_id, key) {
                return Err(forbidden("The proposed device key is already registered."));
            }
            let entry = credentials
                .deployment_keys
                .get_mut(deployment_key_id)
                .ok_or_else(|| {
                    CodedError::new(
                        grdr_model::error::CODE_NOT_FOUND,
                        "Deployment key was not found.",
                        "Refresh the deployment key list.",
                    )
                })?;
            validate_deployment_key(&entry.key)?;
            let deployment_key = use_deployment_key(entry, Timestamp::now())?;
            credentials.devices.insert(
                device_id.to_owned(),
                DeviceCredential {
                    key: normalized.clone(),
                    previous_keys: Vec::new(),
                    deployment_key_id: deployment_key.id.clone(),
                    status: CredentialStatus::Active,
                },
            );
            let rollback = EnrolRollback {
                prior_device: None,
                deployment_key_id: deployment_key.id.clone(),
            };
            Ok((deployment_key, rollback))
        })?;
        if let Err(err) = self.sync_enrolled_device(device_id, Some(&normalized)) {
            if let Err(revert_err) = self.revert_endpoint_enrolment(device_id, &outcome.1) {
                tracing::warn!(code = %revert_err.code, "Could not revert admitted endpoint");
            }
            return Err(err);
        }
        Ok(outcome)
    }

    pub(crate) fn enrol_endpoint(
        &self,
        proof: &DeviceRequestProof,
        key: &TrustedKeyInfo,
        token: &str,
        existing_inventory: bool,
    ) -> Result<(TrustedKeyInfo, EnrolRollback), CodedError> {
        valid_key(key)?;
        proof
            .verify_device_key(&key.key_id, &key.public_key_b64)
            .map_err(|_| invalid_proof())?;
        let now = Timestamp::now();
        if proof.expires_at <= now.as_second() {
            return Err(invalid_proof());
        }
        let token_hash = sha256_hex(token.as_bytes());
        let max_devices = self.limits.server.enrolment.max_devices_default as usize;
        {
            let snapshot = self.credentials()?;
            check_enrol_slot(
                &snapshot,
                &proof.device_id,
                key,
                existing_inventory,
                max_devices,
            )?;
            if find_active_deployment_key(&snapshot.deployment_keys, &token_hash, now).is_none() {
                return Err(forbidden("Deployment key is unavailable for enrollment."));
            }
        }
        let (normalized, rollback) = self.update_credentials(|credentials| {
            let device_id = &proof.device_id;
            check_enrol_slot(credentials, device_id, key, existing_inventory, max_devices)?;
            let entry = find_deployment_key_mut(&mut credentials.deployment_keys, &token_hash)
                .ok_or_else(|| forbidden("Deployment key is unavailable for enrollment."))?;
            let now = Timestamp::now();
            if proof.expires_at <= now.as_second() {
                return Err(invalid_proof());
            }
            let deployment_key = use_deployment_key(entry, now)?;
            let previous = credentials.devices.get(device_id).cloned();
            let previous_keys = previous.as_ref().map_or_else(Vec::new, |device| {
                let mut keys = device.previous_keys.clone();
                keys.push(device.key.clone());
                keys
            });
            let normalized =
                TrustedKeyInfo::device_key(key.key_id.clone(), key.public_key_b64.clone());
            credentials.devices.insert(
                device_id.clone(),
                DeviceCredential {
                    key: normalized.clone(),
                    previous_keys,
                    deployment_key_id: deployment_key.id.clone(),
                    status: CredentialStatus::Active,
                },
            );
            Ok((
                normalized,
                EnrolRollback {
                    prior_device: previous,
                    deployment_key_id: deployment_key.id,
                },
            ))
        })?;
        if let Err(err) = self.sync_enrolled_device(&proof.device_id, Some(&normalized)) {
            if let Err(revert_err) = self.revert_endpoint_enrolment(&proof.device_id, &rollback) {
                tracing::warn!(code = %revert_err.code, "Could not revert endpoint enrolment");
            }
            return Err(err);
        }
        Ok((normalized, rollback))
    }

    pub(crate) fn revert_endpoint_enrolment(
        &self,
        device_id: &str,
        rollback: &EnrolRollback,
    ) -> Result<(), CodedError> {
        self.update_credentials(|credentials| {
            match &rollback.prior_device {
                Some(previous) => {
                    credentials
                        .devices
                        .insert(device_id.to_owned(), previous.clone());
                }
                None => {
                    credentials.devices.remove(device_id);
                }
            }
            if let Some(entry) = credentials
                .deployment_keys
                .get_mut(&rollback.deployment_key_id)
            {
                entry.key.used_count = entry.key.used_count.saturating_sub(1);
            }
            Ok(())
        })?;
        let active_key = rollback
            .prior_device
            .as_ref()
            .filter(|device| matches!(device.status, CredentialStatus::Active))
            .map(|device| &device.key);
        self.sync_enrolled_device(device_id, active_key)
    }

    pub(crate) fn verify_enrolled_endpoint_no_nonce(
        &self,
        proof: &DeviceRequestProof,
    ) -> Result<(TrustedKeyInfo, Vec<TrustedKeyInfo>), CodedError> {
        let credentials = self.credentials()?;
        let device = credentials
            .devices
            .get(&proof.device_id)
            .ok_or_else(not_enrolled)?;
        require_issuing_key(&credentials.deployment_keys, device)?;
        device.authenticate(proof)?;
        let mut keys = Vec::with_capacity(1usize.saturating_add(device.previous_keys.len()));
        keys.push(device.key.clone());
        keys.extend(device.previous_keys.iter().cloned());
        Ok((device.key.clone(), keys))
    }

    pub(crate) fn authenticate_endpoint_with_history(
        &self,
        proof: &DeviceRequestProof,
    ) -> Result<(TrustedKeyInfo, Vec<TrustedKeyInfo>), CodedError> {
        let verified = self.verify_enrolled_endpoint_no_nonce(proof)?;
        self.claim_endpoint_nonce(proof)?;
        Ok(verified)
    }

    pub(crate) async fn rotate_endpoint_key(
        &self,
        proof: &DeviceRequestProof,
        new_key: &TrustedKeyInfo,
        old_sig: &str,
        new_sig: &str,
    ) -> Result<(), CodedError> {
        valid_key(new_key)?;
        // Check-in and ingest hold the same lock while using the current key.
        let _inventory = self.inner.write().await;
        let rotated = self.update_credentials(|credentials| {
            if used_key(credentials, &proof.device_id, new_key) {
                return Err(forbidden("The proposed device key is already registered."));
            }
            let device = credentials
                .devices
                .get_mut(&proof.device_id)
                .ok_or_else(not_enrolled)?;
            require_issuing_key(&credentials.deployment_keys, device)?;
            device.authenticate(proof)?;
            if proof.expires_at <= Timestamp::now().as_second() {
                return Err(invalid_proof());
            }
            let payload = next_device_key_payload(
                self.fleet_replies.deployment_id(),
                &proof.device_id,
                &device.key.key_id,
                new_key,
            )
            .map_err(|_| invalid_proof())?;
            for (key, signature) in [(&device.key, old_sig), (new_key, new_sig)] {
                verify_bytes(
                    &key.public_key_b64,
                    NEXT_DEVICE_KEY_DOMAIN,
                    &payload,
                    signature,
                )
                .map_err(|_| invalid_proof())?;
            }
            device.previous_keys.push(device.key.clone());
            let rotated =
                TrustedKeyInfo::device_key(new_key.key_id.clone(), new_key.public_key_b64.clone());
            device.key = rotated.clone();
            Ok(rotated)
        })?;
        self.sync_enrolled_device(&proof.device_id, Some(&rotated))
    }

    pub(crate) async fn revoke_endpoint(&self, org_id: &str, id: &str) -> Result<(), CodedError> {
        let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
        let guard = self.inner.write().await;
        if !super::surfaces_exports::org_owns_device(
            &guard,
            org_id,
            self.org_id().as_str(),
            id,
            local,
        ) {
            return Err(CodedError::new(
                grdr_model::error::CODE_NOT_FOUND,
                format!("Device `{id}` was not found in this organisation."),
                "Check the device identifier in Inventory.",
            ));
        }
        self.update_credentials(|credentials| {
            let device = credentials.devices.get_mut(id).ok_or_else(not_enrolled)?;
            device.status = CredentialStatus::Revoked;
            Ok(())
        })?;
        self.sync_enrolled_device(id, None)?;
        drop(guard);
        if let Err(err) = self.forget_device_tls_pins(id) {
            tracing::warn!(code = %err.code, message = %err.message, "Could not drop a revoked device's server certificate report");
        }
        Ok(())
    }

    pub(crate) async fn allow_endpoint_reenrolment(
        &self,
        org_id: &str,
        id: &str,
        key: &TrustedKeyInfo,
    ) -> Result<(), CodedError> {
        valid_key(key)?;
        let local = self.outbox_mode() != super::surfaces_exports::OutboxMode::Shared;
        let guard = self.inner.write().await;
        if !super::surfaces_exports::org_owns_device(
            &guard,
            org_id,
            self.org_id().as_str(),
            id,
            local,
        ) {
            return Err(CodedError::new(
                grdr_model::error::CODE_NOT_FOUND,
                format!("Device `{id}` was not found in this organisation."),
                "Check the device identifier in Inventory.",
            ));
        }
        self.update_credentials(|credentials| {
            let status = &credentials.devices.get(id).ok_or_else(not_enrolled)?.status;
            if !matches!(
                status,
                CredentialStatus::Revoked | CredentialStatus::ReenrolmentAllowed(_)
            ) || used_key(credentials, id, key)
            {
                return Err(forbidden(
                    "Re-enrollment requires a revoked device and an unused replacement key.",
                ));
            }
            let device = credentials.devices.get_mut(id).ok_or_else(not_enrolled)?;
            device.status = CredentialStatus::ReenrolmentAllowed(TrustedKeyInfo::device_key(
                key.key_id.clone(),
                key.public_key_b64.clone(),
            ));
            Ok(())
        })?;
        self.sync_enrolled_device(id, None)
    }

    pub(super) fn receipt_device_keys(
        &self,
    ) -> Result<BTreeMap<String, Vec<TrustedKeyInfo>>, CodedError> {
        Ok(self
            .credentials()?
            .devices
            .into_iter()
            .map(|(id, device)| {
                let mut keys = device.previous_keys;
                keys.push(device.key);
                (id, keys)
            })
            .collect())
    }
}

pub(super) fn check_enrol_slot(
    credentials: &DeviceCredentials,
    device_id: &str,
    key: &TrustedKeyInfo,
    existing_inventory: bool,
    max_devices: usize,
) -> Result<(), CodedError> {
    let previous = credentials.devices.get(device_id);
    match previous.map(|device| &device.status) {
        Some(CredentialStatus::ReenrolmentAllowed(candidate)) if keys_match(candidate, key) => {}
        None if !existing_inventory && device_id == device_id_for_key(&key.public_key_b64) => {
            if credentials.devices.len() >= max_devices {
                return Err(forbidden("Organisation device limit reached."));
            }
        }
        _ => return Err(forbidden("Device ID is unavailable for enrollment.")),
    }
    if used_key(credentials, device_id, key) {
        return Err(forbidden("The proposed device key is already registered."));
    }
    Ok(())
}

fn used_key(credentials: &DeviceCredentials, device_id: &str, candidate: &TrustedKeyInfo) -> bool {
    credentials.devices.iter().any(|(id, device)| {
        let pending = match &device.status {
            CredentialStatus::ReenrolmentAllowed(pending) if id != device_id => Some(pending),
            _ => None,
        };
        std::iter::once(&device.key)
            .chain(&device.previous_keys)
            .chain(pending)
            .any(|key| {
                key.public_key_b64 == candidate.public_key_b64
                    || (id == device_id && key.key_id == candidate.key_id)
            })
    })
}
