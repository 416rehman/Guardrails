// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_model::{
    CodedError, DeploymentKey, DeploymentKeyStatus, TrustedKeyInfo, error::CODE_NOT_FOUND,
};
use grdr_wire::device_request::DeviceRequestProof;
use jiff::Timestamp;
use uuid::Uuid;

use super::AppState;
use super::device_credentials::{
    DeploymentCredential, DeviceCredential, check_enrol_slot, forbidden, invalid_proof, valid_key,
};

pub(super) fn require_issuing_key(
    keys: &BTreeMap<String, DeploymentCredential>,
    device: &DeviceCredential,
) -> Result<(), CodedError> {
    if keys.contains_key(&device.deployment_key_id) {
        return Ok(());
    }
    Err(forbidden("Issuing deployment key is unavailable."))
}

/// The domain of the keyed digest a deployment key is stored as.
const ENROLMENT_KEY_DIGEST_DOMAIN: &str = "grdr.enrolment-key.v1";

pub(super) fn find_active_deployment_key<'a>(
    keys: &'a BTreeMap<String, DeploymentCredential>,
    token_digest: &str,
    now: Timestamp,
) -> Option<&'a DeploymentCredential> {
    keys.values().find(|entry| {
        crate::auth::constant_time_eq(&entry.token_digest, token_digest)
            && is_deployment_key_usable(&entry.key, now)
    })
}

pub(super) fn find_deployment_key_mut<'a>(
    keys: &'a mut BTreeMap<String, DeploymentCredential>,
    token_digest: &str,
) -> Option<&'a mut DeploymentCredential> {
    keys.values_mut()
        .find(|entry| crate::auth::constant_time_eq(&entry.token_digest, token_digest))
}

pub(super) fn use_deployment_key(
    entry: &mut DeploymentCredential,
    now: Timestamp,
) -> Result<DeploymentKey, CodedError> {
    if !is_deployment_key_usable(&entry.key, now) {
        return Err(forbidden(
            "Deployment key is revoked, expired, or exhausted.",
        ));
    }
    entry.key.used_count = entry.key.used_count.saturating_add(1);
    Ok(entry.key.clone())
}

fn is_deployment_key_usable(key: &DeploymentKey, now: Timestamp) -> bool {
    key.status == DeploymentKeyStatus::Active
        && key
            .expires_at
            .parse::<Timestamp>()
            .is_ok_and(|expires| expires > now)
        && key.used_count < key.max_uses
}

impl AppState {
    /// The stored form of an enrolment key: a digest keyed by the server's fleet signing key under
    /// its own domain, so a copy of the credential store does not let anyone test guesses
    /// offline. Replacing the fleet key ends every outstanding deployment key with the enrolment
    /// files that pin the old key: both are issued again from the new key.
    pub(super) fn enrolment_key_digest(&self, token: &str) -> String {
        self.signing_key
            .keyed_digest_hex(ENROLMENT_KEY_DIGEST_DOMAIN, token.as_bytes())
    }

    pub(crate) fn issue_deployment_credential(
        &self,
        org_id: &str,
        key: &DeploymentKey,
        token: &str,
    ) -> Result<(), CodedError> {
        let token_digest = self.enrolment_key_digest(token);
        self.update_credentials(|credentials| {
            if !credentials
                .deployment_keys
                .values()
                .any(|entry| crate::auth::constant_time_eq(&entry.token_digest, &token_digest))
            {
                credentials.deployment_keys.insert(
                    key.id.clone(),
                    DeploymentCredential {
                        key: key.clone(),
                        token_digest: token_digest.clone(),
                        org_id: org_id.to_owned(),
                    },
                );
            }
            Ok(())
        })
    }

    pub(crate) fn remove_deployment_credential(&self, id: &str) -> Result<(), CodedError> {
        self.update_credentials(|credentials| {
            credentials.deployment_keys.remove(id);
            Ok(())
        })
    }

    /// Reads the stored device-credentials record without writing, so a corrupt record
    /// refuses an enrolment-key start before any port opens.
    pub(crate) fn check_device_credentials(&self) -> Result<(), CodedError> {
        self.credentials().map(drop)
    }

    pub(crate) fn register_bootstrap_deployment_key(&self, token: &str) -> Result<(), CodedError> {
        let now = Timestamp::now();
        let seconds = i64::from(self.limits.server.enrolment.token_ttl_hours).saturating_mul(3600);
        let expires = Timestamp::from_second(now.as_second().saturating_add(seconds))
            .map_err(|_| invalid_proof())?;
        self.issue_deployment_credential(
            crate::auth::DEFAULT_TENANT,
            &DeploymentKey {
                id: format!("key-bootstrap-{}", Uuid::now_v7().simple()),
                label: "Server enrollment".into(),
                token_preview: String::new(),
                install_profile: "standard".into(),
                wave: String::new(),
                max_uses: 1,
                used_count: 0,
                status: DeploymentKeyStatus::Active,
                created_at: now.to_string(),
                expires_at: expires.to_string(),
                created_by: "server".into(),
                requires_approval: false,
                readers: Vec::new(),
            },
            token,
        )
    }

    pub(crate) fn deployment_keys(&self) -> Result<Vec<DeploymentKey>, CodedError> {
        let now = Timestamp::now().to_string();
        let mut keys: Vec<_> = self
            .credentials()?
            .deployment_keys
            .into_values()
            .map(|entry| {
                let mut key = entry.key;
                key.status = key.effective_status(&now);
                key
            })
            .collect();
        keys.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(keys)
    }

    pub(crate) fn revoke_deployment_credential(
        &self,
        id: &str,
    ) -> Result<(DeploymentKey, DeploymentKeyStatus), CodedError> {
        self.update_credentials(|credentials| {
            let entry = credentials.deployment_keys.get_mut(id).ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    "Deployment key was not found.",
                    "Refresh the deployment key list.",
                )
            })?;
            let previous = entry.key.status;
            entry.key.status = DeploymentKeyStatus::Revoked;
            Ok((entry.key.clone(), previous))
        })
    }

    pub(crate) fn restore_deployment_status(
        &self,
        id: &str,
        status: DeploymentKeyStatus,
    ) -> Result<(), CodedError> {
        self.update_credentials(|credentials| {
            if let Some(entry) = credentials.deployment_keys.get_mut(id) {
                entry.key.status = status;
            }
            Ok(())
        })
    }

    pub(crate) fn verify_active_deployment_token(
        &self,
        proof: &DeviceRequestProof,
        token: &str,
    ) -> Result<(), CodedError> {
        let now = Timestamp::now();
        if proof.expires_at <= now.as_second() {
            return Err(invalid_proof());
        }
        self.active_deployment_key(token, now).map(|_| ())
    }

    /// The active deployment key `token` names.
    pub(super) fn active_deployment_key(
        &self,
        token: &str,
        now: Timestamp,
    ) -> Result<DeploymentCredential, CodedError> {
        let credentials = self.credentials()?;
        let token_digest = self.enrolment_key_digest(token);
        find_active_deployment_key(&credentials.deployment_keys, &token_digest, now)
            .cloned()
            .ok_or_else(|| forbidden("Deployment key is unavailable for enrollment."))
    }

    pub(crate) async fn preauth_enrol_endpoint(
        &self,
        proof: &DeviceRequestProof,
        token: &str,
        body_device_id: Option<&str>,
        body_key: Option<&TrustedKeyInfo>,
    ) -> Result<(), CodedError> {
        self.verify_active_deployment_token(proof, token)?;
        if body_device_id.is_some_and(|id| id != proof.device_id) {
            return Err(forbidden(
                "Check-in device ID does not match the credential.",
            ));
        }
        let key = body_key.ok_or_else(invalid_proof)?;
        valid_key(key)?;
        proof
            .verify_device_key(&key.key_id, &key.public_key_b64)
            .map_err(|_| invalid_proof())?;
        let in_memory = self
            .inner
            .read()
            .await
            .devices
            .iter()
            .any(|device| device.id == proof.device_id);
        let in_storage = match &self.storage {
            Some(storage) => storage.inventory_device(&proof.device_id)?.is_some(),
            None => false,
        };
        let has_inventory = in_memory || in_storage;
        let credentials = self.credentials()?;
        let max_devices = self.limits.server.enrolment.max_devices_default as usize;
        check_enrol_slot(
            &credentials,
            &proof.device_id,
            key,
            has_inventory,
            max_devices,
        )?;
        self.claim_endpoint_nonce(proof)
    }
}
