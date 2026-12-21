// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Device credential rotation, revocation, re-enrolment approval, and enrollment slot checks.

use std::collections::BTreeMap;

use grdr_crypto::verify_bytes;
use grdr_model::enrolment::DeviceAdmission;
use grdr_model::{CodedError, TrustedKeyInfo};
use grdr_wire::device_request::{
    DeviceRequestProof, NEXT_DEVICE_KEY_DOMAIN, next_device_key_payload,
};
use jiff::Timestamp;

use super::{
    CredentialStatus, DeviceCredential, DeviceCredentials, device_id_for_key, ensure_tenant_realm,
    forbidden, invalid_proof, keys_match, not_enrolled, valid_key,
};
use crate::store::AppState;
use crate::store::deployment_credentials::require_issuing_key;

impl AppState {
    pub(crate) async fn rotate_endpoint_key(
        &self,
        proof: &DeviceRequestProof,
        new_key: &TrustedKeyInfo,
        old_sig: &str,
        new_sig: &str,
    ) -> Result<(), CodedError> {
        self.fleet_signer()?;
        valid_key(new_key)?;
        // Check-in and ingest hold the same lock while using the current key.
        let _inventory = self.inner.write().await;
        let (previous_device, rotated) = self.update_credentials(|credentials| {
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
            let previous_device = device.clone();
            device.previous_keys.push(device.key.clone());
            let rotated =
                TrustedKeyInfo::device_key(new_key.key_id.clone(), new_key.public_key_b64.clone());
            device.key = rotated.clone();
            Ok((previous_device, rotated))
        })?;
        if let Err(err) = self.sync_enrolled_device(&proof.device_id, Some(&rotated)) {
            if let Err(revert_err) = self.update_credentials(|credentials| {
                credentials
                    .devices
                    .insert(proof.device_id.clone(), previous_device.clone());
                Ok(())
            }) {
                tracing::warn!(
                    code = %revert_err.code,
                    device_id = %proof.device_id,
                    "Could not revert rotated endpoint key after operator sync failed"
                );
            }
            return Err(err);
        }
        Ok(())
    }

    pub(crate) async fn revoke_endpoint(&self, org_id: &str, id: &str) -> Result<(), CodedError> {
        ensure_tenant_realm(org_id)?;
        let _inventory = self.inner.write().await;
        let previous_status = self.update_credentials(|credentials| {
            let device = credentials
                .devices
                .get_mut(id)
                .filter(|device| device.org_id == org_id)
                .ok_or_else(not_enrolled)?;
            let previous_status = device.status.clone();
            device.status = CredentialStatus::Revoked;
            Ok(previous_status)
        })?;
        if let Err(err) = self.sync_enrolled_device(id, None) {
            if let Err(revert_err) = self.update_credentials(|credentials| {
                if let Some(device) = credentials
                    .devices
                    .get_mut(id)
                    .filter(|device| device.org_id == org_id)
                {
                    device.status = previous_status.clone();
                }
                Ok(())
            }) {
                tracing::warn!(
                    code = %revert_err.code,
                    device_id = %id,
                    "Could not restore revoked endpoint status after operator sync failed"
                );
            }
            return Err(err);
        }
        if let Err(err) = self.forget_device_tls_pins(id) {
            tracing::warn!(
                code = %err.code,
                message = %err.message,
                "Could not drop a revoked device's server certificate report"
            );
        }
        Ok(())
    }

    pub(crate) async fn allow_endpoint_reenrolment(
        &self,
        org_id: &str,
        id: &str,
        key: &TrustedKeyInfo,
    ) -> Result<(), CodedError> {
        ensure_tenant_realm(org_id)?;
        valid_key(key)?;
        let _inventory = self.inner.write().await;
        self.update_credentials(|credentials| {
            let status = &credentials
                .devices
                .get(id)
                .filter(|device| device.org_id == org_id)
                .ok_or_else(not_enrolled)?
                .status;
            if !matches!(
                status,
                CredentialStatus::Revoked | CredentialStatus::ReenrolmentAllowed(_)
            ) || used_key(credentials, id, key)
            {
                return Err(forbidden(
                    "Re-enrollment requires a revoked device and an unused replacement key.",
                ));
            }
            let device = credentials
                .devices
                .get_mut(id)
                .filter(|device| device.org_id == org_id)
                .ok_or_else(not_enrolled)?;
            device.status = CredentialStatus::ReenrolmentAllowed(TrustedKeyInfo::device_key(
                key.key_id.clone(),
                key.public_key_b64.clone(),
            ));
            Ok(())
        })?;
        self.sync_enrolled_device(id, None)
    }

    pub(in crate::store) fn receipt_device_keys(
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

pub(super) fn is_active_credential(device: &DeviceCredential) -> bool {
    matches!(device.status, CredentialStatus::Active)
        && device.admission != DeviceAdmission::Released
}

pub(super) fn active_org_device_count(credentials: &DeviceCredentials, org_id: &str) -> usize {
    credentials
        .devices
        .values()
        .filter(|device| device.org_id == org_id && is_active_credential(device))
        .count()
}

pub(in crate::store) fn check_enrol_slot(
    credentials: &DeviceCredentials,
    org_id: &str,
    device_id: &str,
    key: &TrustedKeyInfo,
    existing_inventory: bool,
    max_devices: usize,
) -> Result<(), CodedError> {
    let previous = credentials.devices.get(device_id);
    if let Some(device) = previous
        && device.admission == DeviceAdmission::Released
        && matches!(device.status, CredentialStatus::Active)
        && keys_match(&device.key, key)
    {
        // A released machine may join again with the key it already holds; that key is
        // registered to this device alone, so no other device can collide with it.
        return Ok(());
    }
    match previous.map(|device| &device.status) {
        Some(CredentialStatus::ReenrolmentAllowed(candidate)) if keys_match(candidate, key) => {}
        None if !existing_inventory && device_id == device_id_for_key(&key.public_key_b64) => {
            if active_org_device_count(credentials, org_id) >= max_devices {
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

pub(super) fn used_key(
    credentials: &DeviceCredentials,
    device_id: &str,
    candidate: &TrustedKeyInfo,
) -> bool {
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
