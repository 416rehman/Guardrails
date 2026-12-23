// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The deployment's online signing keys (fleet, and the deployment `targets`, snapshot and
//! timestamp roles). Each Ed25519 seed is sealed under a deployment KEK, and only that KEK
//! reaches the root back end, so the Keys port is called once per load, never per signature.

use std::collections::BTreeSet;
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use grdr_crypto::{KeyFileScope, SigningKeypair, read_verified_key_bytes};
use grdr_ports::{KeyError, KeyPort, RootBinding, WrappedRootSecret};
use grdr_schema::{is_valid_deployment_id, is_valid_rfc9421_token};

use crate::cipher::{AesKey, KEY_LEN, bound_aad};

const DEPLOYMENT_BINDING_PREFIX: &str = "grdr:deployment:";
const DEPLOYMENT_KEK_VERSION: u32 = 1;
const SEED_AAD_DOMAIN: &[u8] = b"grdr.keys.deployment-key.v1";
const SEED_LEN: usize = 32;

/// The online keys of one deployment as stored at rest: public halves in the clear, seeds
/// sealed under a KEK that only the root back end can unwrap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnlineKeySet {
    pub deployment_id: String,
    pub created_at: Timestamp,
    pub kek: WrappedRootSecret,
    pub keys: Vec<OnlineKeyRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnlineKeyRecord {
    pub role: String,
    pub key_id: String,
    pub public_key_b64: String,
    pub sealed_seed: String,
}

/// Unsealed online keys, held in memory only.
pub struct OnlineSigners {
    signers: Vec<(String, SigningKeypair)>,
}

impl OnlineKeySet {
    /// Generates one key per role and seals each under a fresh deployment KEK wrapped by `port`.
    pub fn place(
        port: &dyn KeyPort,
        deployment_id: &str,
        roles: &[&str],
        now: Timestamp,
    ) -> Result<Self, KeyError> {
        check_deployment_id(deployment_id)?;
        if roles.is_empty() {
            return Err(KeyError::invalid(
                "No online roles were named.",
                "Name the deployment roles whose keys to place.",
            ));
        }
        let kek = AesKey::generate().map_err(|_| entropy())?;
        let wrapped = wrap_kek(port, deployment_id, &kek)?;
        let mut keys: Vec<OnlineKeyRecord> = Vec::with_capacity(roles.len());
        for role in roles {
            check_role(role)?;
            if keys.iter().any(|k| k.role == *role) {
                return Err(KeyError::invalid(
                    format!("Role `{role}` is named twice."),
                    "Name each online role once.",
                ));
            }
            let mut seed = Zeroizing::new([0u8; SEED_LEN]);
            grdr_crypto::fill_random(seed.as_mut_slice()).map_err(|_| entropy())?;
            let keypair = SigningKeypair::from_seed(*seed);
            let aad = seed_aad(deployment_id, role, keypair.key_id());
            let sealed_seed = kek.seal(&aad, seed.as_slice()).map_err(|_| {
                KeyError::unavailable("Sealing a key failed.", "Retry the ceremony.")
            })?;
            keys.push(OnlineKeyRecord {
                role: (*role).to_owned(),
                key_id: keypair.key_id().to_owned(),
                public_key_b64: keypair.public_key_b64(),
                sealed_seed,
            });
        }
        Ok(Self {
            deployment_id: deployment_id.to_owned(),
            created_at: now,
            kek: wrapped,
            keys,
        })
    }

    /// Unwraps the KEK once through `port` and unseals every key, checking each against the
    /// public key recorded beside it. The set must hold exactly one key for each of `roles`.
    pub fn open(&self, port: &dyn KeyPort, roles: &[&str]) -> Result<OnlineSigners, KeyError> {
        check_deployment_id(&self.deployment_id)?;
        self.check_roles(roles)?;
        let kek = self.unwrap_kek(port)?;
        self.open_with_kek(&kek)
    }

    /// Reads the set stored at `path`, or `None` when no set was placed there.
    pub fn read(path: &Path, max_bytes: usize) -> Result<Option<Self>, KeyError> {
        let Some(raw) =
            read_verified_key_bytes(path, max_bytes, KeyFileScope::User).map_err(|e| {
                KeyError::unavailable(
                    format!("`{}` could not be read: {e}", path.display()),
                    "Make the deployment key file owner-only and readable by the server.",
                )
            })?
        else {
            return Ok(None);
        };
        serde_json::from_slice(&raw).map(Some).map_err(|e| {
            KeyError::integrity(
                format!("`{}` is not a deployment key file: {e}", path.display()),
                "Restore the deployment key file this deployment placed.",
            )
        })
    }

    /// Unwraps the KEK once through `port` and unseals only the key of `role`, so a server that
    /// signs with one role never holds the others. The set must hold that role exactly once.
    pub fn open_role(&self, port: &dyn KeyPort, role: &str) -> Result<SigningKeypair, KeyError> {
        check_deployment_id(&self.deployment_id)?;
        let mut records = self.keys.iter().filter(|record| record.role == role);
        let (Some(record), None) = (records.next(), records.next()) else {
            return Err(KeyError::integrity(
                format!("The deployment key file does not hold exactly one `{role}` key."),
                "Restore the deployment key file this deployment placed.",
            ));
        };
        let kek = self.unwrap_kek(port)?;
        self.open_record(&kek, record)
    }

    fn open_with_kek(&self, kek: &AesKey) -> Result<OnlineSigners, KeyError> {
        let signers = self
            .keys
            .iter()
            .map(|record| Ok((record.role.clone(), self.open_record(kek, record)?)))
            .collect::<Result<Vec<_>, KeyError>>()?;
        Ok(OnlineSigners { signers })
    }

    fn open_record(
        &self,
        kek: &AesKey,
        record: &OnlineKeyRecord,
    ) -> Result<SigningKeypair, KeyError> {
        let aad = seed_aad(&self.deployment_id, &record.role, &record.key_id);
        let seed = kek.open(&aad, &record.sealed_seed).map_err(|_| {
            KeyError::integrity(
                format!("The `{}` key did not authenticate.", record.role),
                "Restore the deployment key file this deployment placed.",
            )
        })?;
        let seed: Zeroizing<[u8; SEED_LEN]> =
            Zeroizing::new(seed.as_slice().try_into().map_err(|_| {
                KeyError::integrity(
                    format!("The `{}` key has the wrong length.", record.role),
                    "Restore the deployment key file this deployment placed.",
                )
            })?);
        let keypair = SigningKeypair::from_seed(*seed);
        if keypair.key_id() != record.key_id || keypair.public_key_b64() != record.public_key_b64 {
            return Err(KeyError::integrity(
                format!("The `{}` key does not match its public key.", record.role),
                "Restore the deployment key file this deployment placed.",
            ));
        }
        Ok(keypair)
    }

    /// Refuses a set that does not hold exactly one key for each of `roles` and nothing else,
    /// such as a file with a record dropped or a role repeated.
    pub fn check_roles(&self, roles: &[&str]) -> Result<(), KeyError> {
        if roles.is_empty() {
            return Err(KeyError::invalid(
                "No online roles were named.",
                "Name the deployment roles to verify.",
            ));
        }
        let mut requested = BTreeSet::new();
        for role in roles {
            if !requested.insert(*role) {
                return Err(KeyError::invalid(
                    format!("Role `{role}` is named twice."),
                    "Name each online role once.",
                ));
            }
        }
        let exactly_once =
            |role: &&str| self.keys.iter().filter(|k| k.role == *role).take(2).count() == 1;
        if self.keys.len() != roles.len() || !roles.iter().all(exactly_once) {
            return Err(KeyError::integrity(
                "The deployment key file does not hold exactly one key for each online role.",
                "Restore the deployment key file this deployment placed.",
            ));
        }
        Ok(())
    }

    /// Wraps the KEK again under the root back end's current version, after `rotate_root`.
    pub fn rewrap(&self, port: &dyn KeyPort) -> Result<Self, KeyError> {
        check_deployment_id(&self.deployment_id)?;
        let kek = self.unwrap_kek(port)?;
        let kek_wrapped = wrap_kek(port, &self.deployment_id, &kek)?;
        Ok(Self {
            kek: kek_wrapped,
            ..self.clone()
        })
    }

    /// Verifies the set's roles, sealed seeds, and public keys, then rewraps the KEK under
    /// `port`'s current root version in a single unwrap and a single wrap.
    pub fn rewrap_verified(&self, port: &dyn KeyPort, roles: &[&str]) -> Result<Self, KeyError> {
        check_deployment_id(&self.deployment_id)?;
        self.check_roles(roles)?;
        let kek = self.unwrap_kek(port)?;
        let _ = self.open_with_kek(&kek)?;
        let kek_wrapped = wrap_kek(port, &self.deployment_id, &kek)?;
        Ok(Self {
            kek: kek_wrapped,
            ..self.clone()
        })
    }

    fn unwrap_kek(&self, port: &dyn KeyPort) -> Result<AesKey, KeyError> {
        if self.kek.backend != port.backend() || self.kek.key_ref != port.key_ref() {
            return Err(crate::foreign_key_error());
        }
        let binding_org = deployment_binding_org(&self.deployment_id);
        let binding = RootBinding {
            organisation: &binding_org,
            kek_version: DEPLOYMENT_KEK_VERSION,
        };
        let secret = port.root_unwrap(&binding, &self.kek)?;
        let bytes: &[u8; KEY_LEN] = secret.expose().try_into().map_err(|_| {
            KeyError::integrity(
                "The deployment KEK has the wrong length.",
                "Restore the deployment key file this deployment placed.",
            )
        })?;
        Ok(AesKey::from_bytes(bytes))
    }
}

impl OnlineSigners {
    pub fn signer(&self, role: &str) -> Option<&SigningKeypair> {
        self.signers
            .iter()
            .find(|(name, _)| name == role)
            .map(|(_, keypair)| keypair)
    }
}

impl std::fmt::Debug for OnlineSigners {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.signers.iter().map(|(role, kp)| (role, kp.key_id())))
            .finish()
    }
}

fn deployment_binding_org(deployment_id: &str) -> String {
    format!("{DEPLOYMENT_BINDING_PREFIX}{deployment_id}")
}

fn wrap_kek(
    port: &dyn KeyPort,
    deployment_id: &str,
    kek: &AesKey,
) -> Result<WrappedRootSecret, KeyError> {
    let binding_org = deployment_binding_org(deployment_id);
    let binding = RootBinding {
        organisation: &binding_org,
        kek_version: DEPLOYMENT_KEK_VERSION,
    };
    port.root_wrap(&binding, kek.expose())
}

fn seed_aad(deployment_id: &str, role: &str, key_id: &str) -> Vec<u8> {
    bound_aad(&[
        SEED_AAD_DOMAIN,
        deployment_id.as_bytes(),
        role.as_bytes(),
        key_id.as_bytes(),
    ])
}

fn check_deployment_id(value: &str) -> Result<(), KeyError> {
    if !is_valid_deployment_id(value) {
        return Err(KeyError::invalid(
            format!("Deployment id `{value}` is not usable."),
            "Pass a bounded printable ASCII deployment id without spaces, quotes, or backslashes.",
        ));
    }
    Ok(())
}

fn check_role(value: &str) -> Result<(), KeyError> {
    if !is_valid_rfc9421_token(value) {
        return Err(KeyError::invalid(
            format!("Role `{value}` is empty or has invalid characters."),
            "Pass a plain ASCII role name without spaces, quotes, or backslashes.",
        ));
    }
    Ok(())
}

fn entropy() -> KeyError {
    KeyError::unavailable("No entropy for a key.", "Retry the ceremony.")
}
