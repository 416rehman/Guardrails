// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;
use std::path::Path;

use grdr_crypto::{SECRET_KEY_LEN, Zeroizing};
use grdr_model::error::CODE_STORE_IO;
use grdr_model::{
    CodedError, DeploymentKey, DeploymentKeyStatus, TrustedKeyInfo, error::CODE_NOT_FOUND,
};
use grdr_wire::device_request::DeviceRequestProof;
use jiff::Timestamp;
use uuid::Uuid;

use super::AppState;
use super::device_credentials::{
    CredentialIssuer, DeploymentCredential, DeviceCredential, check_enrol_slot,
    ensure_tenant_realm, forbidden, invalid_proof, valid_key,
};

/// The domain of the keyed digest a deployment key is stored as.
const ENROLMENT_KEY_DIGEST_DOMAIN: &str = "grdr.enrolment-key.v1";

pub(super) fn require_issuing_key(
    keys: &BTreeMap<String, DeploymentCredential>,
    device: &DeviceCredential,
) -> Result<(), CodedError> {
    match device.issuer.deployment_key_id() {
        Some(id) if !keys.contains_key(id) => {
            Err(forbidden("Issuing deployment key is unavailable."))
        }
        _ => Ok(()),
    }
}

/// The secret enrolment key digests are keyed with, kept beside the signing key in `dir`. A
/// server without a state folder keeps one for its own lifetime.
pub(super) fn load_enrolment_digest_key(
    dir: Option<&Path>,
) -> Result<Zeroizing<[u8; SECRET_KEY_LEN]>, CodedError> {
    let unavailable = |e: grdr_crypto::CryptoError| {
        CodedError::new(
            CODE_STORE_IO,
            format!("The enrolment key digest secret is unavailable: {e}"),
            "Verify write permissions in the server state directory.",
        )
    };
    match dir {
        Some(dir) => grdr_crypto::load_or_create_secret_key(
            &dir.join(grdr_server_config::state_layout::ENROLMENT_DIGEST_KEY_FILE),
        )
        .map_err(unavailable),
        None => {
            let mut key = Zeroizing::new([0_u8; SECRET_KEY_LEN]);
            grdr_crypto::fill_random(key.as_mut()).map_err(unavailable)?;
            Ok(key)
        }
    }
}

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
    /// The stored form of an enrolment key: a digest keyed by the server's own digest secret, so
    /// a copy of the credential store does not let anyone test guesses offline.
    pub(super) fn enrolment_key_digest(&self, token: &str) -> String {
        grdr_crypto::keyed_digest_hex(
            &self.enrolment_digest_key,
            ENROLMENT_KEY_DIGEST_DOMAIN,
            token.as_bytes(),
        )
    }

    pub(crate) fn issue_deployment_credential(
        &self,
        org_id: &str,
        key: &DeploymentKey,
        token: &str,
    ) -> Result<(), CodedError> {
        self.insert_deployment_credential(org_id, key, token, false)
    }

    fn insert_deployment_credential(
        &self,
        org_id: &str,
        key: &DeploymentKey,
        token: &str,
        allow_existing_digest: bool,
    ) -> Result<(), CodedError> {
        ensure_tenant_realm(org_id)?;
        if org_id != self.org_id().as_str() {
            return Err(CodedError::new(
                grdr_model::error::CODE_INVALID_INPUT,
                "Deployment keys are issued only in the organisation that owns this store.",
                "Issue the key from that organisation's console.",
            ));
        }
        let token_digest = self.enrolment_key_digest(token);
        let inserted = self.update_credentials(|credentials| {
            let digest_exists = credentials
                .deployment_keys
                .values()
                .any(|entry| crate::auth::constant_time_eq(&entry.token_digest, &token_digest));
            if digest_exists {
                if allow_existing_digest {
                    return Ok(false);
                }
                return Err(CodedError::new(
                    grdr_model::error::CODE_CONFLICT,
                    "A deployment key with that secret already exists.",
                    "Retry key creation.",
                ));
            }
            if credentials.deployment_keys.contains_key(&key.id) {
                return Err(CodedError::new(
                    grdr_model::error::CODE_CONFLICT,
                    "A deployment key with that identifier already exists.",
                    "Retry key creation.",
                ));
            }
            credentials.deployment_keys.insert(
                key.id.clone(),
                DeploymentCredential {
                    key: key.clone(),
                    token_digest: token_digest.clone(),
                    org_id: org_id.to_owned(),
                },
            );
            Ok(true)
        })?;
        if inserted
            && key.status == DeploymentKeyStatus::Active
            && let Err(err) =
                self.operator_plane
                    .register_enrolment_token(self.org_id(), &key.id, token)
        {
            if let Err(revert_err) = self.update_credentials(|credentials| {
                credentials.deployment_keys.remove(&key.id);
                Ok(())
            }) {
                tracing::warn!(
                    code = %revert_err.code,
                    key_id = %key.id,
                    "Could not roll back local deployment credential after operator registration failed"
                );
            }
            return Err(err);
        }
        Ok(())
    }

    pub(crate) fn remove_deployment_credential(
        &self,
        org_id: &str,
        id: &str,
    ) -> Result<(), CodedError> {
        ensure_tenant_realm(org_id)?;
        let removed = self.update_credentials(|credentials| {
            if credentials
                .deployment_keys
                .get(id)
                .is_some_and(|entry| entry.org_id == org_id)
            {
                Ok(credentials.deployment_keys.remove(id))
            } else {
                Ok(None)
            }
        })?;
        if removed.is_some() {
            self.operator_plane
                .remove_enrolment_token(self.org_id(), id)?;
        }
        Ok(())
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
        self.insert_deployment_credential(
            self.org_id().as_str(),
            &DeploymentKey {
                id: format!("key-bootstrap-{}", Uuid::now_v7().simple()),
                label: "Server enrollment".into(),
                token_preview: String::new(),
                install_profile: self.default_install_profile()?,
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
            true,
        )
    }

    pub(crate) fn deployment_keys(&self, org_id: &str) -> Result<Vec<DeploymentKey>, CodedError> {
        ensure_tenant_realm(org_id)?;
        let now = Timestamp::now().to_string();
        let mut keys: Vec<_> = self
            .credentials()?
            .deployment_keys
            .into_values()
            .filter(|entry| entry.org_id == org_id)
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
        org_id: &str,
        id: &str,
    ) -> Result<(DeploymentKey, DeploymentKeyStatus), CodedError> {
        ensure_tenant_realm(org_id)?;
        let (updated, previous) = self.update_credentials(|credentials| {
            let entry = credentials
                .deployment_keys
                .get_mut(id)
                .filter(|entry| entry.org_id == org_id)
                .ok_or_else(|| {
                    CodedError::new(
                        CODE_NOT_FOUND,
                        "Deployment key was not found.",
                        "Refresh the deployment key list.",
                    )
                })?;
            let previous = entry.key.status;
            entry.key.status = DeploymentKeyStatus::Revoked;
            Ok((entry.key.clone(), previous))
        })?;
        if let Err(err) = self
            .operator_plane
            .unregister_enrolment_token(self.org_id(), id)
        {
            if let Err(revert_err) = self.update_credentials(|credentials| {
                if let Some(entry) = credentials.deployment_keys.get_mut(id) {
                    entry.key.status = previous;
                }
                Ok(())
            }) {
                tracing::warn!(
                    code = %revert_err.code,
                    key_id = %id,
                    "Could not restore deployment key status after operator removal failed"
                );
            }
            return Err(err);
        }
        Ok((updated, previous))
    }

    pub(crate) fn restore_deployment_status(
        &self,
        org_id: &str,
        id: &str,
        status: DeploymentKeyStatus,
    ) -> Result<(), CodedError> {
        ensure_tenant_realm(org_id)?;
        let found = self.update_credentials(|credentials| {
            let Some(entry) = credentials
                .deployment_keys
                .get_mut(id)
                .filter(|entry| entry.org_id == org_id)
            else {
                return Ok(false);
            };
            entry.key.status = status;
            Ok(true)
        })?;
        if found {
            if status == DeploymentKeyStatus::Active {
                self.operator_plane
                    .reactivate_enrolment_token(self.org_id(), id)?;
            } else {
                self.operator_plane
                    .unregister_enrolment_token(self.org_id(), id)?;
            }
        }
        Ok(())
    }

    pub(super) fn enrolled_device_profile(
        &self,
        device_id: &str,
    ) -> Result<Option<grdr_model::InstallProfile>, CodedError> {
        let credentials = self.credentials()?;
        let Some(device) = credentials.devices.get(device_id) else {
            return Ok(None);
        };
        Ok(match &device.issuer {
            CredentialIssuer::DeploymentKey(id) => credentials
                .deployment_keys
                .get(id)
                .map(|entry| entry.key.install_profile),
            CredentialIssuer::EnrolmentRule(_) => Some(grdr_model::InstallProfile::Protected),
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
        self.fleet_signer()?;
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
        let token_digest = self.enrolment_key_digest(token);
        let entry = find_active_deployment_key(
            &credentials.deployment_keys,
            &token_digest,
            Timestamp::now(),
        )
        .ok_or_else(|| forbidden("Deployment key is unavailable for enrollment."))?;
        let max_devices = self.limits.server.enrolment.max_devices_default as usize;
        check_enrol_slot(
            &credentials,
            &entry.org_id,
            &proof.device_id,
            key,
            has_inventory,
            max_devices,
        )?;
        self.claim_endpoint_nonce(proof)
    }
}
