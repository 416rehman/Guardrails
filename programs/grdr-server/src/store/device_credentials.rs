// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::{sha256_hex, validate_public_key_b64, verify_bytes};
use grdr_model::{
    AuditEntry, CodedError, DeploymentKey, DeploymentKeyStatus, TrustedKeyInfo,
    error::{CODE_NOT_FOUND, CODE_STORE_IO},
};
use grdr_wire::device_request::{
    DEVICE_NOT_ENROLLED, DeviceRequestProof, NEXT_DEVICE_KEY_DOMAIN, device_id_for_key,
    next_device_key_payload,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::AppState;
use super::kv::{Expect, KvError};

pub(crate) const CODE_DEVICE_PROOF: &str = "GRDR-ENROL-0004";
pub(crate) const CODE_DEVICE_FORBIDDEN: &str = "GRDR-ENROL-0005";
const NAMESPACE: &str = "device_credentials";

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
    nonces: BTreeMap<String, i64>,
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
    fn authenticate(
        &mut self,
        proof: &DeviceRequestProof,
        now: Timestamp,
    ) -> Result<(), CodedError> {
        match self.status {
            CredentialStatus::Active => {}
            CredentialStatus::Revoked => {
                return Err(forbidden("Device credential has been revoked."));
            }
            CredentialStatus::ReenrolmentAllowed(_) => return Err(not_enrolled()),
        }
        proof
            .verify_device_key(&self.key.key_id, &self.key.public_key_b64)
            .map_err(|_| invalid_proof())?;
        self.nonces.retain(|_, expires| *expires > now.as_second());
        if proof.expires_at <= now.as_second() || self.nonces.contains_key(&proof.nonce) {
            return Err(invalid_proof());
        }
        self.nonces.insert(proof.nonce.clone(), proof.expires_at);
        Ok(())
    }
}

impl AppState {
    fn credentials(&self) -> Result<DeviceCredentials, CodedError> {
        Ok(self
            .kv
            .get(NAMESPACE, crate::auth::DEVICE_TENANT)
            .map_err(storage_error)?
            .map_or_else(DeviceCredentials::default, |r| r.value))
    }

    fn update_credentials<T>(
        &self,
        mut update: impl FnMut(&mut DeviceCredentials) -> Result<T, CodedError>,
    ) -> Result<T, CodedError> {
        loop {
            let record = self
                .kv
                .get::<DeviceCredentials>(NAMESPACE, crate::auth::DEVICE_TENANT)
                .map_err(storage_error)?;
            let (expect, mut credentials) = record.map_or_else(
                || (Expect::Absent, DeviceCredentials::default()),
                |r| (Expect::Version(r.version), r.value),
            );
            let result = update(&mut credentials)?;
            match self
                .kv
                .put(NAMESPACE, crate::auth::DEVICE_TENANT, expect, &credentials)
            {
                Ok(_) => return Ok(result),
                Err(KvError::Mismatch { .. }) => continue,
                Err(error) => return Err(storage_error(error)),
            }
        }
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
            match credentials.devices.get(device_id) {
                Some(device) if matches!(&device.status, CredentialStatus::ReenrolmentAllowed(candidate) if keys_match(candidate, key)) => {}
                None if !existing_inventory && device_id == &device_id_for_key(&key.public_key_b64) => {
                    if credentials.devices.len() >= self.limits.server.enrolment.max_devices_default as usize {
                        return Err(forbidden("Organisation device limit reached."));
                    }
                }
                _ => return Err(forbidden("Device ID is unavailable for enrollment.")),
            }
            let previous = credentials.devices.get(device_id);
            if used_key(credentials, key) {
                return Err(forbidden("The proposed device key is already registered."));
            }
            let previous_keys = previous.map_or_else(Vec::new, |device| {
                let mut keys = device.previous_keys.clone();
                keys.push(device.key.clone());
                keys
            });
            let entry = credentials.deployment_keys.values_mut().find(|entry| {
                crate::auth::constant_time_eq(&entry.token_hash, &token_hash)
            }).ok_or_else(|| forbidden("Deployment key is unavailable for enrollment."))?;
            let now = Timestamp::now();
            if proof.expires_at <= now.as_second() {
                return Err(invalid_proof());
            }
            let deployment_key = use_deployment_key(entry, now)?;
            let key = TrustedKeyInfo::device_key(key.key_id.clone(), key.public_key_b64.clone());
            credentials.devices.insert(device_id.clone(), DeviceCredential {
                key: key.clone(),
                previous_keys,
                deployment_key_id: deployment_key.id,
                status: CredentialStatus::Active,
                nonces: BTreeMap::from([(proof.nonce.clone(), proof.expires_at)]),
            });
            Ok(key)
        })
    }

    pub(crate) fn authenticate_endpoint(
        &self,
        proof: &DeviceRequestProof,
    ) -> Result<TrustedKeyInfo, CodedError> {
        self.update_credentials(|credentials| {
            let device = credentials
                .devices
                .get_mut(&proof.device_id)
                .ok_or_else(not_enrolled)?;
            check_issuing_key(&credentials.deployment_keys, device)?;
            device.authenticate(proof, Timestamp::now())?;
            Ok(device.key.clone())
        })
    }

    pub(crate) fn rotate_endpoint_key(
        &self,
        proof: &DeviceRequestProof,
        new_key: &TrustedKeyInfo,
        old_sig: &str,
        new_sig: &str,
    ) -> Result<(), CodedError> {
        valid_key(new_key)?;
        self.update_credentials(|credentials| {
            if used_key(credentials, new_key) {
                return Err(forbidden("The proposed device key is already registered."));
            }
            let device = credentials
                .devices
                .get_mut(&proof.device_id)
                .ok_or_else(not_enrolled)?;
            check_issuing_key(&credentials.deployment_keys, device)?;
            device.authenticate(proof, Timestamp::now())?;
            if device.key.public_key_b64 == new_key.public_key_b64
                || device.key.key_id == new_key.key_id
            {
                return Err(forbidden("Rotation requires a distinct device key."));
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

    pub(crate) fn revoke_endpoint(&self, id: &str) -> Result<(), CodedError> {
        self.update_credentials(|credentials| {
            let device = credentials.devices.get_mut(id).ok_or_else(not_enrolled)?;
            device.status = CredentialStatus::Revoked;
            Ok(())
        })
    }

    pub(crate) fn allow_endpoint_reenrolment(
        &self,
        id: &str,
        key: &TrustedKeyInfo,
    ) -> Result<(), CodedError> {
        valid_key(key)?;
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

    pub(crate) async fn audit_endpoint(
        &self,
        kind: &str,
        actor: &str,
        target: &str,
        summary: &str,
    ) -> Result<(), CodedError> {
        let mut data = self.inner.write().await;
        self.record_endpoint_audit(&mut data, kind, actor, target, summary)?;
        self.bump_revision(grdr_proto::common::CollectionKind::AuditEvents);
        Ok(())
    }

    fn record_endpoint_audit(
        &self,
        data: &mut super::StoreData,
        kind: &str,
        actor: &str,
        target: &str,
        summary: &str,
    ) -> Result<(), CodedError> {
        data.audit.insert(
            0,
            AuditEntry {
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: Timestamp::now(),
                kind: kind.to_owned(),
                actor: actor.to_owned(),
                summary: summary.to_owned(),
                target: target.to_owned(),
            },
        );
        data.audit.truncate(super::MAX_RETAINED_EVENTS);
        self.persist_store(data)
    }
}

fn check_issuing_key(
    keys: &BTreeMap<String, DeploymentCredential>,
    device: &DeviceCredential,
) -> Result<(), CodedError> {
    if keys
        .get(&device.deployment_key_id)
        .is_some_and(|entry| entry.key.status != DeploymentKeyStatus::Revoked)
    {
        return Ok(());
    }
    Err(forbidden(
        "Issuing deployment key is revoked or unavailable.",
    ))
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

fn used_key(credentials: &DeviceCredentials, candidate: &TrustedKeyInfo) -> bool {
    credentials.devices.values().any(|device| {
        std::iter::once(&device.key)
            .chain(&device.previous_keys)
            .any(|key| key.public_key_b64 == candidate.public_key_b64)
    })
}
