// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Device credential revocation, re-enrolment approval, and enrollment slot checks.

use std::collections::BTreeMap;

use grdr_model::{CodedError, TrustedKeyInfo};

use super::{
    CredentialStatus, DeviceCredentials, device_id_for_key, forbidden, keys_match, not_enrolled,
    valid_key,
};
use crate::store::AppState;
use crate::store::surfaces_exports::{OutboxMode, org_owns_device};

impl AppState {
    pub(crate) async fn revoke_endpoint(&self, org_id: &str, id: &str) -> Result<(), CodedError> {
        let local = self.outbox_mode() != OutboxMode::Shared;
        let guard = self.inner.write().await;
        if !org_owns_device(&guard, org_id, self.org_id().as_str(), id, local) {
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
        valid_key(key)?;
        let local = self.outbox_mode() != OutboxMode::Shared;
        let guard = self.inner.write().await;
        if !org_owns_device(&guard, org_id, self.org_id().as_str(), id, local) {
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

pub(in crate::store) fn check_enrol_slot(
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
