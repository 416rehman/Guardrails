// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::BTreeMap;

use grdr_crypto::{SigningKeypair, open_token, seal_token, validate_public_key_b64};
use grdr_intel::{
    OrgIntelVerifyError, OrgIntelWatermark, SignedOrgIntelPack, check_org_intel_watermark,
    verify_org_intel_pack_signature,
};
use grdr_model::error::{CODE_CONFLICT, CODE_INVALID_INPUT, CODE_STORE_IO};
use grdr_model::{AuditEntry, CodedError, Finding, KeyPurpose, TrustedKeyInfo};
use jiff::Timestamp;
use uuid::Uuid;

use super::integrity::{Artifact, server_keys};
use super::kv::{DurableKv, Expect, KvError, Versioned};
use super::persistence::EmbeddedStorage;
use super::{AppState, MAX_RETAINED_EVENTS};

pub(super) const KV_NAMESPACE_ORG_INTEL: &str = "org_intel";
pub(super) const KV_PREFIX_PACK: &str = "pack:";
pub(super) const KV_KEY_KEYS: &str = "trusted_keys";
pub(super) const KV_KEY_WATERMARKS: &str = "watermarks";
pub(super) const SEAL_DOMAIN_KEYS: &str = "grdr.store.org_intel_keys.v1";
pub(super) const SEAL_DOMAIN_WATERMARKS: &str = "grdr.store.org_intel_watermarks.v1";

pub(super) fn kv_storage_err(err: KvError) -> CodedError {
    match err {
        KvError::Storage(coded) => coded,
        KvError::Mismatch { .. } => CodedError::new(
            CODE_CONFLICT,
            "Organisation intel state changed concurrently.",
            "Retry the request.",
        ),
    }
}

pub(super) fn invalid_input(message: impl Into<String>, fix: impl Into<String>) -> CodedError {
    CodedError::new(CODE_INVALID_INPUT, message, fix)
}

pub(super) fn verify_error_to_coded(err: &OrgIntelVerifyError) -> CodedError {
    match err {
        OrgIntelVerifyError::Rollback { .. } | OrgIntelVerifyError::RoleDowngrade { .. } => {
            CodedError::new(
                CODE_CONFLICT,
                err.to_string(),
                "Advance the pack version and keep signer role ownership unchanged.",
            )
        }
        _ => invalid_input(
            err.to_string(),
            "Provide a valid, non-expired, properly signed org-intel envelope.",
        ),
    }
}

pub(super) fn expect_from_version(version: Option<u64>) -> Expect {
    match version {
        Some(v) => Expect::Version(v),
        None => Expect::Absent,
    }
}

pub(super) fn seal_json<T: serde::Serialize>(
    signing_key: &SigningKeypair,
    domain: &str,
    aad: &[u8],
    value: &T,
) -> Result<String, CodedError> {
    let bytes = serde_json::to_vec(value).map_err(|e| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Encode org-intel store state failed: {e}"),
            "Check server state storage and retry.",
        )
    })?;
    let aead = signing_key.derive_aead_key(domain);
    seal_token(&aead, domain, aad, &bytes).map_err(|_| {
        CodedError::new(
            CODE_STORE_IO,
            "Sealing org-intel store state failed.",
            "Check the server signing key and retry.",
        )
    })
}

pub(super) fn unseal_json<T: serde::de::DeserializeOwned>(
    signing_key: &SigningKeypair,
    domain: &str,
    aad: &[u8],
    token: &str,
) -> Result<T, ()> {
    let aead = signing_key.derive_aead_key(domain);
    let plain = open_token(&aead, domain, aad, token).map_err(|_| ())?;
    serde_json::from_slice(&plain).map_err(|_| ())
}

pub(super) fn load_sealed_keys(
    kv: &DurableKv,
    signing_key: &SigningKeypair,
) -> Result<(Option<u64>, Vec<TrustedKeyInfo>), CodedError> {
    let Some(ver) = kv
        .get::<String>(KV_NAMESPACE_ORG_INTEL, KV_KEY_KEYS)
        .map_err(kv_storage_err)?
    else {
        return Ok((None, Vec::new()));
    };
    let keys = unseal_json(
        signing_key,
        SEAL_DOMAIN_KEYS,
        KV_KEY_KEYS.as_bytes(),
        &ver.value,
    )
    .map_err(|()| {
        CodedError::new(
            CODE_STORE_IO,
            "Stored org-intel key ring seal could not be opened.",
            "Inspect or restore the server org-intel key ring.",
        )
    })?;
    Ok((Some(ver.version), keys))
}

pub(super) fn load_sealed_watermarks(
    kv: &DurableKv,
    signing_key: &SigningKeypair,
) -> Result<(Option<u64>, BTreeMap<String, OrgIntelWatermark>), CodedError> {
    let Some(ver) = kv
        .get::<String>(KV_NAMESPACE_ORG_INTEL, KV_KEY_WATERMARKS)
        .map_err(kv_storage_err)?
    else {
        return Ok((None, BTreeMap::new()));
    };
    let wms = unseal_json(
        signing_key,
        SEAL_DOMAIN_WATERMARKS,
        KV_KEY_WATERMARKS.as_bytes(),
        &ver.value,
    )
    .map_err(|()| {
        CodedError::new(
            CODE_STORE_IO,
            "Stored org-intel watermark seal could not be opened.",
            "Inspect or restore server org-intel watermarks.",
        )
    })?;
    Ok((Some(ver.version), wms))
}

pub(super) fn signed_pack_wire_bytes(pack: &SignedOrgIntelPack) -> Result<usize, CodedError> {
    serde_json::to_vec(pack).map(|b| b.len()).map_err(|e| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Encode org-intel pack size failed: {e}"),
            "Check the org-intel pack payload.",
        )
    })
}

fn is_valid_key_id(key_id: &str, max_chars: usize) -> bool {
    !key_id.is_empty()
        && key_id.chars().count() <= max_chars
        && !key_id.chars().any(|c| c.is_control() || c.is_whitespace())
}

pub(super) fn verify_org_intel_kv_rows(
    storage: &EmbeddedStorage,
    signing_key: &SigningKeypair,
    findings: &mut Vec<Finding>,
    now: Timestamp,
) -> Result<(), CodedError> {
    let mut org_keys: Vec<TrustedKeyInfo> = Vec::new();
    if let Some(raw) = storage.kv_get(KV_NAMESPACE_ORG_INTEL, KV_KEY_KEYS)? {
        let valid = serde_json::from_str::<Versioned<String>>(&raw)
            .ok()
            .and_then(|v| {
                unseal_json::<Vec<TrustedKeyInfo>>(
                    signing_key,
                    SEAL_DOMAIN_KEYS,
                    KV_KEY_KEYS.as_bytes(),
                    &v.value,
                )
                .ok()
            });
        match valid {
            Some(keys) => org_keys = keys,
            None => {
                storage.quarantine(KV_KEY_KEYS, Artifact::OrgIntelKey(&raw), findings, now)?;
                storage.kv_delete(KV_NAMESPACE_ORG_INTEL, KV_KEY_KEYS)?;
            }
        }
    }

    let mut watermarks: BTreeMap<String, OrgIntelWatermark> = BTreeMap::new();
    if let Some(raw) = storage.kv_get(KV_NAMESPACE_ORG_INTEL, KV_KEY_WATERMARKS)? {
        let valid = serde_json::from_str::<Versioned<String>>(&raw)
            .ok()
            .and_then(|v| {
                unseal_json::<BTreeMap<String, OrgIntelWatermark>>(
                    signing_key,
                    SEAL_DOMAIN_WATERMARKS,
                    KV_KEY_WATERMARKS.as_bytes(),
                    &v.value,
                )
                .ok()
            });
        match valid {
            Some(wms) => watermarks = wms,
            None => {
                storage.quarantine(
                    KV_KEY_WATERMARKS,
                    Artifact::OrgIntelPack(&raw),
                    findings,
                    now,
                )?;
                storage.kv_delete(KV_NAMESPACE_ORG_INTEL, KV_KEY_WATERMARKS)?;
            }
        }
    }

    let mut all_keys = server_keys(signing_key);
    all_keys.extend(org_keys);

    for (key, raw) in storage.kv_list(KV_NAMESPACE_ORG_INTEL)? {
        if !key.starts_with(KV_PREFIX_PACK) {
            continue;
        }
        let ok = serde_json::from_str::<Versioned<SignedOrgIntelPack>>(&raw)
            .ok()
            .is_some_and(|ver| {
                key == format!("{KV_PREFIX_PACK}{}", ver.value.id)
                    && verify_org_intel_pack_signature(&ver.value, &all_keys).is_ok()
                    && check_org_intel_watermark(&ver.value, &watermarks).is_ok()
            });
        if !ok {
            storage.quarantine(&key, Artifact::OrgIntelPack(&raw), findings, now)?;
            storage.kv_delete(KV_NAMESPACE_ORG_INTEL, &key)?;
        }
    }
    Ok(())
}

impl AppState {
    pub(super) fn org_intel_byte_cap(&self) -> usize {
        usize::try_from(self.limits.packs.org_intel_max_kb)
            .unwrap_or(usize::MAX)
            .saturating_mul(1024)
            .min(self.limits.endpoint.ipc.max_frame_bytes)
    }

    pub(super) fn org_intel_file_cap(&self) -> usize {
        usize::try_from(self.limits.packs.org_intel_max_files).unwrap_or(usize::MAX)
    }

    pub(super) fn all_org_intel_verification_keys(
        &self,
    ) -> Result<Vec<TrustedKeyInfo>, CodedError> {
        let mut keys = self.trusted_keys();
        let (_, org_keys) = load_sealed_keys(&self.kv, &self.signing_key)?;
        keys.extend(org_keys);
        Ok(keys)
    }

    pub(super) async fn record_org_intel_audit(
        &self,
        now: Timestamp,
        kind: &str,
        target: &str,
        summary: String,
    ) -> Result<(), CodedError> {
        let mut guard = self.inner.write().await;
        let snapshot_before = guard.audit.clone();
        guard.audit.insert(
            0,
            AuditEntry {
                id: format!("aud_{}", Uuid::now_v7().simple()),
                timestamp: now,
                kind: kind.to_owned(),
                actor: "console-operator".to_owned(),
                summary,
                target: target.to_owned(),
                org_id: Some(crate::auth::DEFAULT_TENANT.to_owned()),
                policy_change: None,
            },
        );
        guard.audit.truncate(MAX_RETAINED_EVENTS);
        if let Err(err) = self.persist_store(&guard) {
            guard.audit = snapshot_before;
            return Err(err);
        }
        Ok(())
    }

    pub(crate) async fn register_org_intel_key(
        &self,
        key: TrustedKeyInfo,
    ) -> Result<TrustedKeyInfo, CodedError> {
        let now = Timestamp::now();
        let max_id_chars = usize::try_from(self.limits.uplink.schedule.checkin_key_id_max_chars)
            .unwrap_or(128)
            .min(128);
        if !is_valid_key_id(&key.key_id, max_id_chars) {
            return Err(invalid_input(
                "Trusted key key_id is empty, too long, or contains invalid characters.",
                "Provide a compact ASCII key_id without spaces or control characters.",
            ));
        }
        validate_public_key_b64(&key.public_key_b64).map_err(|err| {
            invalid_input(
                format!("Invalid Ed25519 public key: {err}"),
                "Supply a valid base64-encoded 32-byte Ed25519 public key.",
            )
        })?;
        if key.purposes.is_empty()
            || key
                .purposes
                .iter()
                .any(|p| !matches!(p, KeyPurpose::OrgIntelOrganisation | KeyPurpose::OrgIntel))
        {
            return Err(invalid_input(
                "Organisation intel key must authorize only org-intel purposes.",
                "Set purpose to org-intel-organisation or org-intel.",
            ));
        }

        if self
            .trusted_keys()
            .iter()
            .any(|k| k.key_id == key.key_id && k.public_key_b64 != key.public_key_b64)
        {
            return Err(CodedError::new(
                CODE_CONFLICT,
                "key_id conflicts with the server deployment key.",
                "Choose a distinct key_id for the organisation key.",
            ));
        }

        {
            let _kv_gate = self.kv.lock().await;
            let (kv_version, mut keys) = load_sealed_keys(&self.kv, &self.signing_key)?;
            if let Some(existing) = keys.iter_mut().find(|k| k.key_id == key.key_id) {
                if existing.public_key_b64 != key.public_key_b64 {
                    return Err(CodedError::new(
                        CODE_CONFLICT,
                        "key_id is already registered with different public key material.",
                        "Register a fresh key_id for key rotation.",
                    ));
                }
                existing.purposes = key.purposes.clone();
            } else {
                keys.push(key.clone());
            }
            let sealed = seal_json(
                &self.signing_key,
                SEAL_DOMAIN_KEYS,
                KV_KEY_KEYS.as_bytes(),
                &keys,
            )?;
            self.kv
                .put(
                    KV_NAMESPACE_ORG_INTEL,
                    KV_KEY_KEYS,
                    expect_from_version(kv_version),
                    &sealed,
                )
                .map_err(kv_storage_err)?;
        }

        self.record_org_intel_audit(
            now,
            "org_intel.key_registered",
            &key.key_id,
            format!("Registered org-intel signing key `{}`", key.key_id),
        )
        .await?;
        self.emit_live(
            crate::auth::DEFAULT_TENANT,
            "policy:read",
            "policy.org_intel",
            format!("Registered org-intel key `{}`", key.key_id),
            None,
        );
        Ok(key)
    }
}
