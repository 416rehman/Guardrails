// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::{sha256_hex, validate_public_key_b64, verify_bytes};
use grdr_model::{
    CodedError, DeploymentKey, DeploymentKeyStatus, TrustedKeyInfo,
    error::{CODE_NOT_FOUND, CODE_STORE_IO},
};
use grdr_wire::device_request::{
    DEVICE_NOT_ENROLLED, DeviceRequestProof, NEXT_DEVICE_KEY_DOMAIN, device_id_for_key,
    next_device_key_payload,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;

use super::AppState;
use super::kv::{Expect, KvError};

pub(crate) const CODE_DEVICE_PROOF: &str = "GRDR-ENROL-0004";
pub(crate) const CODE_DEVICE_FORBIDDEN: &str = "GRDR-ENROL-0005";
const CREDENTIALS: &str = "device_credentials";
const DEVICE_NONCES: &str = "device_nonces";

#[derive(Default, Serialize, Deserialize)]
struct DeviceCredentials {
    deployment_keys: BTreeMap<String, DeploymentCredential>,
    devices: BTreeMap<String, DeviceCredential>,
}

#[derive(Serialize, Deserialize)]
struct DeploymentCredential {
    key: DeploymentKey,
    token_hash: String,
}

#[derive(Serialize, Deserialize)]
struct DeviceCredential {
    key: TrustedKeyInfo,
    previous_keys: Vec<TrustedKeyInfo>,
    deployment_key_id: String,
    status: CredentialStatus,
}

#[derive(Serialize, Deserialize)]
enum CredentialStatus {
    Active,
    Revoked,
    ReenrolmentAllowed(TrustedKeyInfo),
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

fn not_enrolled() -> CodedError {
    CodedError::new(
        DEVICE_NOT_ENROLLED,
        "Device is not enrolled.",
        "Enrol the device before sending reports.",
    )
}

fn storage_error(error: KvError) -> CodedError {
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

fn valid_key(key: &TrustedKeyInfo) -> Result<(), CodedError> {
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
    fn credentials(&self) -> Result<DeviceCredentials, CodedError> {
        Ok(self
            .kv
            .get(CREDENTIALS, crate::auth::DEFAULT_TENANT)
            .map_err(storage_error)?
            .map_or_else(DeviceCredentials::default, |r| r.value))
    }

    fn update_credentials<T>(
        &self,
        update: impl FnMut(&mut DeviceCredentials) -> Result<T, CodedError>,
    ) -> Result<T, CodedError> {
        self.update_device_record(CREDENTIALS, crate::auth::DEFAULT_TENANT, update)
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

    fn claim_endpoint_nonce(&self, proof: &DeviceRequestProof) -> Result<(), CodedError> {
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

    pub(crate) fn issue_deployment_credential(
        &self,
        key: &DeploymentKey,
        token: &str,
    ) -> Result<(), CodedError> {
        let token_hash = sha256_hex(token.as_bytes());
        self.update_credentials(|credentials| {
            if !credentials
                .deployment_keys
                .values()
                .any(|entry| crate::auth::constant_time_eq(&entry.token_hash, &token_hash))
            {
                credentials.deployment_keys.insert(
                    key.id.clone(),
                    DeploymentCredential {
                        key: key.clone(),
                        token_hash: token_hash.clone(),
                    },
                );
            }
            Ok(())
        })
    }

    pub(crate) fn register_bootstrap_deployment_key(&self, token: &str) -> Result<(), CodedError> {
        let now = Timestamp::now();
        let seconds = i64::from(self.limits.server.enrolment.token_ttl_hours).saturating_mul(3600);
        let expires = Timestamp::from_second(now.as_second().saturating_add(seconds))
            .map_err(|_| invalid_proof())?;
        self.issue_deployment_credential(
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
    ) -> Result<DeploymentKey, CodedError> {
        self.update_credentials(|credentials| {
            let entry = credentials.deployment_keys.get_mut(id).ok_or_else(|| {
                CodedError::new(
                    CODE_NOT_FOUND,
                    "Deployment key was not found.",
                    "Refresh the deployment key list.",
                )
            })?;
            entry.key.status = DeploymentKeyStatus::Revoked;
            Ok(entry.key.clone())
        })
    }

    pub(crate) fn admit_federated_device(
        &self,
        deployment_key_id: &str,
    ) -> Result<DeploymentKey, CodedError> {
        self.update_credentials(|credentials| {
            let entry = credentials
                .deployment_keys
                .get_mut(deployment_key_id)
                .ok_or_else(|| {
                    CodedError::new(
                        CODE_NOT_FOUND,
                        "Deployment key was not found.",
                        "Refresh the deployment key list.",
                    )
                })?;
            use_deployment_key(entry, Timestamp::now())
        })
    }

    pub(crate) fn enrol_endpoint(
        &self,
        proof: &DeviceRequestProof,
        key: &TrustedKeyInfo,
        token: &str,
        existing_inventory: bool,
    ) -> Result<TrustedKeyInfo, CodedError> {
        valid_key(key)?;
        proof
            .verify_device_key(&key.key_id, &key.public_key_b64)
            .map_err(|_| invalid_proof())?;
        let token_hash = sha256_hex(token.as_bytes());
        self.update_credentials(|credentials| {
            let device_id = &proof.device_id;
            let previous = credentials.devices.get(device_id);
            match previous.map(|device| &device.status) {
                Some(CredentialStatus::ReenrolmentAllowed(candidate))
                    if keys_match(candidate, key) => {}
                None if !existing_inventory
                    && device_id == &device_id_for_key(&key.public_key_b64) =>
                {
                    if credentials.devices.len()
                        >= self.limits.server.enrolment.max_devices_default as usize
                    {
                        return Err(forbidden("Organisation device limit reached."));
                    }
                }
                _ => return Err(forbidden("Device ID is unavailable for enrollment.")),
            }
            if used_key(credentials, device_id, key) {
                return Err(forbidden("The proposed device key is already registered."));
            }
            let previous_keys = previous.map_or_else(Vec::new, |device| {
                let mut keys = device.previous_keys.clone();
                keys.push(device.key.clone());
                keys
            });
            let entry = credentials
                .deployment_keys
                .values_mut()
                .find(|entry| crate::auth::constant_time_eq(&entry.token_hash, &token_hash))
                .ok_or_else(|| forbidden("Deployment key is unavailable for enrollment."))?;
            let now = Timestamp::now();
            if proof.expires_at <= now.as_second() {
                return Err(invalid_proof());
            }
            let deployment_key = use_deployment_key(entry, now)?;
            let key = TrustedKeyInfo::device_key(key.key_id.clone(), key.public_key_b64.clone());
            credentials.devices.insert(
                device_id.clone(),
                DeviceCredential {
                    key: key.clone(),
                    previous_keys,
                    deployment_key_id: deployment_key.id,
                    status: CredentialStatus::Active,
                },
            );
            Ok(key)
        })
    }

    pub(crate) fn authenticate_endpoint(
        &self,
        proof: &DeviceRequestProof,
    ) -> Result<TrustedKeyInfo, CodedError> {
        let credentials = self.credentials()?;
        let device = credentials
            .devices
            .get(&proof.device_id)
            .ok_or_else(not_enrolled)?;
        require_issuing_key(&credentials.deployment_keys, device)?;
        device.authenticate(proof)?;
        self.claim_endpoint_nonce(proof)?;
        Ok(device.key.clone())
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
        self.authenticate_endpoint(proof)?;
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

    pub(crate) async fn revoke_endpoint(&self, id: &str) -> Result<(), CodedError> {
        let _inventory = self.inner.write().await;
        self.update_credentials(|credentials| {
            let device = credentials.devices.get_mut(id).ok_or_else(not_enrolled)?;
            device.status = CredentialStatus::Revoked;
            Ok(())
        })
    }

    pub(crate) async fn allow_endpoint_reenrolment(
        &self,
        id: &str,
        key: &TrustedKeyInfo,
    ) -> Result<(), CodedError> {
        valid_key(key)?;
        let _inventory = self.inner.write().await;
        self.update_credentials(|credentials| {
            let device = credentials.devices.get_mut(id).ok_or_else(not_enrolled)?;
            if !matches!(
                device.status,
                CredentialStatus::Revoked | CredentialStatus::ReenrolmentAllowed(_)
            ) || device.key.public_key_b64 == key.public_key_b64
                || device.key.key_id == key.key_id
            {
                return Err(forbidden(
                    "Re-enrollment requires a revoked device and a distinct replacement key.",
                ));
            }
            device.status = CredentialStatus::ReenrolmentAllowed(key.clone());
            Ok(())
        })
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

fn require_issuing_key(
    keys: &BTreeMap<String, DeploymentCredential>,
    device: &DeviceCredential,
) -> Result<(), CodedError> {
    if keys.contains_key(&device.deployment_key_id) {
        return Ok(());
    }
    Err(forbidden("Issuing deployment key is unavailable."))
}

fn use_deployment_key(
    entry: &mut DeploymentCredential,
    now: Timestamp,
) -> Result<DeploymentKey, CodedError> {
    if entry.key.status != DeploymentKeyStatus::Active
        || entry
            .key
            .expires_at
            .parse::<Timestamp>()
            .map_or(true, |expires| expires <= now)
        || entry.key.used_count >= entry.key.max_uses
    {
        return Err(forbidden(
            "Deployment key is revoked, expired, or exhausted.",
        ));
    }
    entry.key.used_count = entry.key.used_count.saturating_add(1);
    Ok(entry.key.clone())
}

fn used_key(credentials: &DeviceCredentials, device_id: &str, candidate: &TrustedKeyInfo) -> bool {
    credentials.devices.iter().any(|(id, device)| {
        std::iter::once(&device.key)
            .chain(&device.previous_keys)
            .any(|key| {
                key.public_key_b64 == candidate.public_key_b64
                    || (id == device_id && key.key_id == candidate.key_id)
            })
    })
}
