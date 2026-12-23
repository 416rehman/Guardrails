// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::verify_bytes;
use grdr_model::{CodedError, TrustedKeyInfo};
use grdr_wire::device_request::{
    DeviceRequestProof, NEXT_DEVICE_KEY_DOMAIN, next_device_key_payload,
};
use jiff::Timestamp;

use super::AppState;
use super::deployment_credentials::require_issuing_key;
use super::device_credentials::{
    CredentialStatus, ensure_tenant_realm, forbidden, invalid_proof, not_enrolled, used_key,
    valid_key,
};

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
        self.update_credentials(|credentials| {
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
            device.key =
                TrustedKeyInfo::device_key(new_key.key_id.clone(), new_key.public_key_b64.clone());
            Ok(())
        })
    }

    pub(crate) async fn revoke_endpoint(&self, org_id: &str, id: &str) -> Result<(), CodedError> {
        ensure_tenant_realm(org_id)?;
        let _inventory = self.inner.write().await;
        self.update_credentials(|credentials| {
            let device = credentials
                .devices
                .get_mut(id)
                .filter(|device| device.org_id == org_id)
                .ok_or_else(not_enrolled)?;
            device.status = CredentialStatus::Revoked;
            Ok(())
        })?;
        if let Err(err) = self.forget_device_tls_pins(id) {
            tracing::warn!(code = %err.code, message = %err.message, "Could not drop a revoked device's server certificate report");
        }
        if let Err(err) = self.forget_device_withheld(id) {
            tracing::warn!(code = %err.code, message = %err.message, "Could not drop a revoked device's record of left-out inventory fields");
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
        })
    }
}
