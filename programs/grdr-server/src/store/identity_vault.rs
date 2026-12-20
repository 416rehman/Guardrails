// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

use grdr_crypto::{AeadKey, SECRET_KEY_LEN, Zeroizing, fill_random, hmac_sha256};
use grdr_identity::pseudonym::{derive_device_pseudonym, re_pseudonymize_for_org};
use grdr_identity::{IdentityVault, VaultPolicy, VaultUnsealAuth};
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use serde::{Deserialize, Serialize};

use super::StoreData;
use super::users::DirectoryUserRecord;

const DEVICE_KEY_DOMAIN: &str = "grdr.identity.device-key.v1";
const ORG_KEY_DOMAIN: &str = "grdr.identity.org-key.v1";
const VAULT_AEAD_DOMAIN: &str = "grdr.identity.vault-aead.v1";
pub(crate) const MASKED_EMAIL: &str = "masked@works-council.invalid";
pub(crate) const MASKED_DEPARTMENT: &str = "Protected group";
pub(crate) const MASKED_IDP_SOURCE: &str = "vault-sealed";
pub(crate) const DEFAULT_PSEUDONYM_EPOCH: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedDirectoryPayload {
    display_name: String,
    email: String,
}

pub(crate) struct OrgVaultKeys {
    pub(crate) device_key: [u8; SECRET_KEY_LEN],
    pub(crate) org_key: [u8; SECRET_KEY_LEN],
    pub(crate) aead_key: AeadKey,
    pub(crate) epoch: u32,
}

impl OrgVaultKeys {
    pub(crate) fn pseudonym_for(&self, raw_user_id: &str) -> String {
        let device_pseudonym = derive_device_pseudonym(&self.device_key, raw_user_id);
        re_pseudonymize_for_org(&self.org_key, self.epoch, &device_pseudonym)
    }

    pub(crate) fn vault_for(&self, org_id: &str) -> IdentityVault {
        IdentityVault::new(
            org_id,
            self.org_key,
            self.aead_key.clone(),
            self.epoch,
            VaultPolicy::default(),
        )
    }
}

pub(crate) fn load_identity_vault_key(
    dir: Option<&Path>,
) -> Result<Zeroizing<[u8; SECRET_KEY_LEN]>, CodedError> {
    let unavailable = |e: grdr_crypto::CryptoError| {
        CodedError::new(
            CODE_STORE_IO,
            format!("The identity vault key is unavailable: {e}"),
            "Verify write permissions in the server state directory.",
        )
    };
    match dir {
        Some(dir) => grdr_crypto::load_or_create_secret_key(
            &dir.join(grdr_server_config::state_layout::IDENTITY_VAULT_KEY_FILE),
        )
        .map_err(unavailable),
        None => {
            let mut key = Zeroizing::new([0_u8; SECRET_KEY_LEN]);
            fill_random(key.as_mut()).map_err(unavailable)?;
            Ok(key)
        }
    }
}

pub(crate) fn ephemeral_root_key() -> Result<Arc<Zeroizing<[u8; SECRET_KEY_LEN]>>, CodedError> {
    static FALLBACK: Mutex<Option<Arc<Zeroizing<[u8; SECRET_KEY_LEN]>>>> = Mutex::new(None);
    let mut guard = FALLBACK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = guard.as_ref() {
        return Ok(Arc::clone(existing));
    }
    let mut key = Zeroizing::new([0_u8; SECRET_KEY_LEN]);
    fill_random(key.as_mut()).map_err(|e| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Failed to generate ephemeral identity vault key: {e}"),
            "Check system CSPRNG availability and server state directory.",
        )
    })?;
    let arc = Arc::new(key);
    *guard = Some(Arc::clone(&arc));
    Ok(arc)
}

pub(crate) fn user_owning_orgs(data: &StoreData, user_id: &str, fallback_org: &str) -> Vec<String> {
    let mut orgs = BTreeSet::new();
    for dev in &data.devices {
        if dev.user_id.as_deref() == Some(user_id)
            && let Some(org) = data.respond.device_orgs.get(&dev.id)
        {
            orgs.insert(org.clone());
        }
    }
    for att in &data.attempts {
        if att.user_id.as_deref() == Some(user_id)
            && let Some(org) = data
                .respond
                .device_orgs
                .get(&att.device_id)
                .or_else(|| data.respond.session_orgs.get(&att.session_id))
        {
            orgs.insert(org.clone());
        }
    }
    if orgs.is_empty() {
        orgs.insert(fallback_org.to_owned());
    }
    orgs.into_iter().collect()
}

pub(crate) fn derive_domain_key(
    root: &[u8; SECRET_KEY_LEN],
    domain: &str,
    org_id: &str,
) -> [u8; SECRET_KEY_LEN] {
    hmac_sha256(root, format!("{domain}\0{org_id}").as_bytes())
}

pub(crate) fn org_vault_keys(data: &StoreData, org_id: &str) -> Result<OrgVaultKeys, CodedError> {
    let ephemeral;
    let root = match data.identity_vault_root.as_ref() {
        Some(r) => r.as_ref(),
        None => {
            ephemeral = ephemeral_root_key()?;
            ephemeral.as_ref()
        }
    };
    let device_key = derive_domain_key(root, DEVICE_KEY_DOMAIN, org_id);
    let org_key = data
        .org_vault_keys
        .get(org_id)
        .copied()
        .unwrap_or_else(|| derive_domain_key(root, ORG_KEY_DOMAIN, org_id));
    let aead_bytes = derive_domain_key(root, VAULT_AEAD_DOMAIN, org_id);
    let epoch = data
        .org_vault_epochs
        .get(org_id)
        .copied()
        .unwrap_or(DEFAULT_PSEUDONYM_EPOCH);
    Ok(OrgVaultKeys {
        device_key,
        org_key,
        aead_key: AeadKey::from_bytes(aead_bytes),
        epoch,
    })
}

pub(crate) fn seal_directory_user(
    keys: &OrgVaultKeys,
    org_id: &str,
    rec: &DirectoryUserRecord,
    existing_token: Option<&str>,
) -> Result<(DirectoryUserRecord, String), CodedError> {
    let pseudonym_id = keys.pseudonym_for(&rec.id);
    let already_masked = rec.display_name == pseudonym_id && rec.email == MASKED_EMAIL;
    let sealed_token = if already_masked && let Some(existing) = existing_token {
        existing.to_owned()
    } else if rec.email == MASKED_EMAIL && existing_token.is_some() {
        return Err(CodedError::new(
            CODE_STORE_IO,
            format!(
                "Cannot re-seal already masked directory record `{}` after key or epoch change.",
                rec.id
            ),
            "Re-sync the directory record from the identity provider or rotate using the previous epoch key.",
        ));
    } else {
        let payload = SealedDirectoryPayload {
            display_name: rec.display_name.clone(),
            email: rec.email.clone(),
        };
        let hint = serde_json::to_string(&payload).map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Directory identity serialization failed: {e}"),
                "Verify directory record fields contain valid UTF-8.",
            )
        })?;
        keys.vault_for(org_id)
            .seal_subject_token(&pseudonym_id, &rec.id, &hint)
            .map_err(|e| {
                CodedError::new(
                    CODE_STORE_IO,
                    format!("Directory identity sealing failed: {e}"),
                    "Check the server identity vault key configuration.",
                )
            })?
    };
    let masked = DirectoryUserRecord {
        id: rec.id.clone(),
        display_name: pseudonym_id.clone(),
        email: MASKED_EMAIL.into(),
        department: rec.department.clone(),
        idp_source: rec.idp_source.clone(),
        pseudonym_id,
    };
    Ok((masked, sealed_token))
}

pub(crate) fn open_directory_user_identity(
    keys: &OrgVaultKeys,
    org_id: &str,
    pseudonym_id: &str,
    sealed_token: Option<&str>,
    auth: Option<VaultUnsealAuth<'_>>,
) -> Result<Option<(String, String)>, CodedError> {
    let Some(sealed) = sealed_token else {
        return Ok(None);
    };
    let Some(auth) = auth else {
        return Err(CodedError::new(
            CODE_STORE_IO,
            "Directory identity unseal refused: missing authorization.",
            "Unsealing requires named mode or an approved re-identification grant.",
        ));
    };
    let subject = keys
        .vault_for(org_id)
        .open_subject_token(pseudonym_id, sealed, auth)
        .map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Directory identity unseal refused: {e}"),
                "Verify identity mode or approved re-identification grant.",
            )
        })?;
    let payload: SealedDirectoryPayload =
        serde_json::from_str(&subject.display_hint).map_err(|e| {
            CodedError::new(
                CODE_STORE_IO,
                format!("Directory identity payload invalid: {e}"),
                "Restore or re-sync the affected directory record.",
            )
        })?;
    Ok(Some((payload.display_name, payload.email)))
}
