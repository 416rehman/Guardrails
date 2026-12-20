// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::validate_public_key_b64;
use grdr_model::enrolment::DeviceAdmission;
use grdr_model::{
    CodedError, DeploymentKey, InstallProfile, TrustedKeyInfo,
    error::{CODE_CONFLICT, CODE_STORE_IO},
};
use grdr_wire::device_request::{DEVICE_NOT_ENROLLED, DeviceRequestProof, device_id_for_key};
use jiff::Timestamp;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::AppState;
use super::deployment_credentials::{
    find_active_deployment_key, find_deployment_key_mut, require_issuing_key, use_deployment_key,
};
use super::kv::{Expect, KvError};

pub(crate) const CODE_DEVICE_PROOF: &str = "GRDR-ENROL-0004";
pub(crate) const CODE_DEVICE_FORBIDDEN: &str = "GRDR-ENROL-0005";
pub(crate) const CODE_DEVICE_RETIRED: &str = "GRDR-ENROL-0011";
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
    /// The enrolment key as a digest keyed by the server's digest secret; never the key itself.
    pub(super) token_digest: String,
    /// The organisation a machine that joins with this key belongs to.
    pub(super) org_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum CredentialIssuer {
    DeploymentKey { id: String },
    AttestedHardware { install_profile: InstallProfile },
    WorkloadOidc { install_profile: InstallProfile },
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct DeviceCredential {
    pub(super) key: TrustedKeyInfo,
    pub(super) previous_keys: Vec<TrustedKeyInfo>,
    pub(super) issuer: CredentialIssuer,
    pub(super) status: CredentialStatus,
    /// The organisation the device joined, from its issuing credential.
    pub(super) org_id: String,
    /// Whether organisation packs and grants reach the device.
    pub(super) admission: DeviceAdmission,
}

impl DeviceCredential {
    pub(super) fn deployment_key_id(&self) -> Option<&str> {
        match &self.issuer {
            CredentialIssuer::DeploymentKey { id } => Some(id.as_str()),
            CredentialIssuer::AttestedHardware { .. } | CredentialIssuer::WorkloadOidc { .. } => {
                None
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RetiredPriorStatus {
    Active,
    #[default]
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum CredentialStatus {
    Active,
    Revoked,
    ReenrolmentAllowed(TrustedKeyInfo),
    /// An administrator retired the device, or the device left. It enrols again with a
    /// deployment key; until then every call is refused.
    Retired {
        at: Timestamp,
        by: String,
        #[serde(default)]
        prior_status: RetiredPriorStatus,
    },
}

#[derive(Clone)]
pub(crate) struct EnrolRollback {
    prior_device: Option<DeviceCredential>,
    deployment_key_id: String,
}

/// Maps a deployment key's `install_profile` string to its `InstallProfile`.
pub(crate) fn deployment_profile_from_str(raw: &str) -> Result<InstallProfile, CodedError> {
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

/// The admission a deployment key gives a machine that joins with it.
pub(crate) fn initial_admission(key: &DeploymentKey) -> DeviceAdmission {
    if key.requires_approval {
        DeviceAdmission::Pending
    } else {
        DeviceAdmission::Admitted
    }
}

pub(crate) fn forbidden(message: &str) -> CodedError {
    CodedError::new(
        CODE_DEVICE_FORBIDDEN,
        message,
        "Check the device and organisation enrollment.",
    )
}

pub(super) fn ensure_tenant_realm(org_id: &str) -> Result<(), CodedError> {
    if org_id.trim().is_empty() || org_id == crate::bff::OPERATOR_TENANT {
        return Err(forbidden(
            "This operation is restricted to customer organisations.",
        ));
    }
    Ok(())
}

pub(crate) fn retired() -> CodedError {
    CodedError::new(
        CODE_DEVICE_RETIRED,
        "This device was retired and must enrol again.",
        "Run `grdr join` on the device with a deployment key from the console.",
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
    pub(super) fn authenticate(&self, proof: &DeviceRequestProof) -> Result<(), CodedError> {
        match self.status {
            CredentialStatus::Active => {}
            CredentialStatus::Revoked => {
                return Err(forbidden("Device credential has been revoked."));
            }
            CredentialStatus::ReenrolmentAllowed(_) => return Err(not_enrolled()),
            CredentialStatus::Retired { .. } => return Err(retired()),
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
            .get(CREDENTIALS, crate::auth::DEFAULT_TENANT)
            .map_err(storage_error)?
            .map_or_else(DeviceCredentials::default, |r| r.value))
    }

    pub(crate) fn credential_org(&self, device_id: &str) -> Result<Option<String>, CodedError> {
        Ok(self
            .credentials()?
            .devices
            .get(device_id)
            .map(|device| device.org_id.clone()))
    }

    pub(super) fn update_credentials<T>(
        &self,
        update: impl FnMut(&mut DeviceCredentials) -> Result<T, CodedError>,
    ) -> Result<T, CodedError> {
        self.update_device_record(CREDENTIALS, crate::auth::DEFAULT_TENANT, update)
    }

    #[cfg(test)]
    pub(crate) fn seed_test_admitted_device(
        &self,
        device_id: &str,
        org_id: &str,
        key: TrustedKeyInfo,
    ) -> Result<(), CodedError> {
        self.update_credentials(|creds| {
            creds.devices.insert(
                device_id.to_owned(),
                DeviceCredential {
                    key: key.clone(),
                    previous_keys: Vec::new(),
                    issuer: CredentialIssuer::DeploymentKey {
                        id: format!("dk-{org_id}"),
                    },
                    status: CredentialStatus::Active,
                    org_id: org_id.to_owned(),
                    admission: DeviceAdmission::Admitted,
                },
            );
            Ok(())
        })
    }

    #[cfg(test)]
    pub(crate) fn bind_test_device_org(
        &self,
        device_id: &str,
        org_id: &str,
    ) -> Result<(), CodedError> {
        self.update_credentials(|creds| {
            let device = creds.devices.get_mut(device_id).ok_or_else(not_enrolled)?;
            device.org_id = org_id.to_owned();
            device.admission = DeviceAdmission::Admitted;
            Ok(())
        })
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

    /// Registers a device an administrator admits with a deployment key; `admission_for` checks
    /// the key and says what admission the device starts with.
    pub(crate) fn admit_endpoint(
        &self,
        org_id: &str,
        deployment_key_id: &str,
        device_id: &str,
        key: &TrustedKeyInfo,
        admission_for: impl Fn(&DeploymentKey) -> Result<DeviceAdmission, CodedError>,
    ) -> Result<(DeploymentKey, EnrolRollback), CodedError> {
        ensure_tenant_realm(org_id)?;
        valid_key(key)?;
        if !grdr_wire::fleet_response::is_valid_rfc9421_token(device_id) {
            return Err(invalid_proof());
        }
        let max_devices = self.limits.server.enrolment.max_devices_default as usize;
        self.update_credentials(|credentials| {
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
                .filter(|entry| entry.org_id == org_id)
                .ok_or_else(|| {
                    CodedError::new(
                        grdr_model::error::CODE_NOT_FOUND,
                        "Deployment key was not found.",
                        "Refresh the deployment key list.",
                    )
                })?;
            let admission = admission_for(&entry.key)?;
            let org_id = entry.org_id.clone();
            let deployment_key = use_deployment_key(entry, Timestamp::now())?;
            let normalized =
                TrustedKeyInfo::device_key(key.key_id.clone(), key.public_key_b64.clone());
            credentials.devices.insert(
                device_id.to_owned(),
                DeviceCredential {
                    key: normalized,
                    previous_keys: Vec::new(),
                    issuer: CredentialIssuer::DeploymentKey {
                        id: deployment_key.id.clone(),
                    },
                    status: CredentialStatus::Active,
                    org_id,
                    admission,
                },
            );
            let rollback = EnrolRollback {
                prior_device: None,
                deployment_key_id: deployment_key.id.clone(),
            };
            Ok((deployment_key, rollback))
        })
    }

    /// Registers an attested hardware or workload OIDC device in the shared credential store,
    /// enforcing per-org caps and key uniqueness atomically.
    pub(crate) fn admit_federated_credential(
        &self,
        org_id: &str,
        device_id: &str,
        key: &TrustedKeyInfo,
        issuer: CredentialIssuer,
        max_devices: usize,
    ) -> Result<(), CodedError> {
        ensure_tenant_realm(org_id)?;
        valid_key(key)?;
        let normalized = TrustedKeyInfo::device_key(key.key_id.clone(), key.public_key_b64.clone());
        self.update_credentials(|credentials| {
            if let Some(existing) = credentials.devices.get(device_id) {
                if existing.org_id == org_id {
                    return Err(CodedError::new(
                        CODE_CONFLICT,
                        format!("device_id `{device_id}` is already enrolled"),
                        "Use a different device_id or retire the existing device first.",
                    ));
                }
                return Err(forbidden("Device ID is unavailable for enrollment."));
            }
            let held = credentials
                .devices
                .values()
                .filter(|device| device.org_id == org_id)
                .count();
            if held >= max_devices {
                return Err(forbidden("tenant enrolled device cap reached"));
            }
            if used_key(credentials, device_id, &normalized) {
                return Err(forbidden("The proposed device key is already registered."));
            }
            credentials.devices.insert(
                device_id.to_owned(),
                DeviceCredential {
                    key: normalized.clone(),
                    previous_keys: Vec::new(),
                    issuer: issuer.clone(),
                    status: CredentialStatus::Active,
                    org_id: org_id.to_owned(),
                    admission: DeviceAdmission::Admitted,
                },
            );
            Ok(())
        })
    }

    pub(crate) fn remove_federated_credential_if_matches(
        &self,
        org_id: &str,
        device_id: &str,
        key: &TrustedKeyInfo,
        issuer: &CredentialIssuer,
    ) -> Result<(), CodedError> {
        self.update_credentials(|credentials| {
            let matches = credentials.devices.get(device_id).is_some_and(|device| {
                device.org_id == org_id
                    && keys_match(&device.key, key)
                    && device.issuer == *issuer
                    && matches!(device.status, CredentialStatus::Active)
            });
            if matches {
                credentials.devices.remove(device_id);
            }
            Ok(())
        })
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
        let token_digest = self.enrolment_key_digest(token);
        let max_devices = self.limits.server.enrolment.max_devices_default as usize;
        {
            let snapshot = self.credentials()?;
            let dk = find_active_deployment_key(&snapshot.deployment_keys, &token_digest, now)
                .ok_or_else(|| forbidden("Deployment key is unavailable for enrollment."))?;
            check_enrol_slot(
                &snapshot,
                &dk.org_id,
                &proof.device_id,
                key,
                existing_inventory,
                max_devices,
            )?;
        }
        self.update_credentials(|credentials| {
            let device_id = &proof.device_id;
            let now = Timestamp::now();
            if proof.expires_at <= now.as_second() {
                return Err(invalid_proof());
            }
            let org_id =
                find_active_deployment_key(&credentials.deployment_keys, &token_digest, now)
                    .ok_or_else(|| forbidden("Deployment key is unavailable for enrollment."))?
                    .org_id
                    .clone();
            check_enrol_slot(
                credentials,
                &org_id,
                device_id,
                key,
                existing_inventory,
                max_devices,
            )?;
            let entry = find_deployment_key_mut(&mut credentials.deployment_keys, &token_digest)
                .ok_or_else(|| forbidden("Deployment key is unavailable for enrollment."))?;
            let org_id = entry.org_id.clone();
            let deployment_key = use_deployment_key(entry, now)?;
            let previous = credentials.devices.get(device_id).cloned();
            let normalized =
                TrustedKeyInfo::device_key(key.key_id.clone(), key.public_key_b64.clone());
            let previous_keys = previous.as_ref().map_or_else(Vec::new, |device| {
                let mut keys = device.previous_keys.clone();
                if !keys_match(&device.key, &normalized) {
                    keys.push(device.key.clone());
                }
                keys
            });
            credentials.devices.insert(
                device_id.clone(),
                DeviceCredential {
                    key: normalized.clone(),
                    previous_keys,
                    issuer: CredentialIssuer::DeploymentKey {
                        id: deployment_key.id.clone(),
                    },
                    status: CredentialStatus::Active,
                    org_id,
                    admission: initial_admission(&deployment_key),
                },
            );
            Ok((
                normalized,
                EnrolRollback {
                    prior_device: previous,
                    deployment_key_id: deployment_key.id,
                },
            ))
        })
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
        })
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
    org_id: &str,
    device_id: &str,
    key: &TrustedKeyInfo,
    existing_inventory: bool,
    max_devices: usize,
) -> Result<(), CodedError> {
    let previous = credentials.devices.get(device_id);
    if let Some(device) = previous
        && device.org_id == org_id
        && keys_match(&device.key, key)
        && (device.admission == DeviceAdmission::Released
            && matches!(device.status, CredentialStatus::Active)
            || matches!(
                device.status,
                CredentialStatus::Retired {
                    prior_status: RetiredPriorStatus::Active,
                    ..
                }
            ))
    {
        // A released machine or one retired from Active may join the same org again with the
        // key it already holds; that key belongs to this device alone.
        return Ok(());
    }
    match previous.map(|device| &device.status) {
        Some(CredentialStatus::ReenrolmentAllowed(candidate))
            if previous.is_some_and(|device| device.org_id == org_id)
                && keys_match(candidate, key) => {}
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
