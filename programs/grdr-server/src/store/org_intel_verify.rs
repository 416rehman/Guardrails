// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use grdr_crypto::SigningKeypair;
use grdr_intel::{
    OrgIntelWatermark, SignedOrgIntelPack, check_org_intel_watermark, validate_org_intel_pack_json,
    verify_org_intel_pack_signature,
};
use grdr_model::{CodedError, Finding, TrustedKeyInfo};
use grdr_ports::OrgId;
use jiff::Timestamp;

use super::integrity::{Artifact, server_keys};
use super::kv::Versioned;
use super::org_intel_store::{
    KV_KEY_ORG_INTEL_ORGS, KV_NAMESPACE_ORG_INTEL, KV_NAMESPACE_STATE, KV_PREFIX_PACK,
    SEAL_DOMAIN_KEYS, SEAL_DOMAIN_ORG_REGISTRY, SEAL_DOMAIN_WATERMARKS, org_keys_key, org_pack_key,
    org_pack_prefix, org_watermarks_key, unseal_json,
};
use super::persistence::EmbeddedStorage;

pub(super) fn verify_org_intel_kv_rows(
    storage: &EmbeddedStorage,
    extra_org_ids: &[String],
    signing_key: &SigningKeypair,
    findings: &mut Vec<Finding>,
    now: Timestamp,
) -> Result<(), CodedError> {
    let mut orgs = BTreeSet::new();
    orgs.insert(storage.embedded_org_id().clone());
    let multi_org = storage.postgres().is_some();
    if multi_org {
        for raw_org in extra_org_ids {
            if let Ok(org_id) = OrgId::new(raw_org.as_str()) {
                orgs.insert(org_id);
            }
        }
    }
    if let Some(raw) = storage.kv_get(KV_NAMESPACE_STATE, KV_KEY_ORG_INTEL_ORGS)? {
        let valid = serde_json::from_str::<Versioned<String>>(&raw)
            .ok()
            .and_then(|v| {
                unseal_json::<BTreeSet<String>>(
                    signing_key,
                    SEAL_DOMAIN_ORG_REGISTRY,
                    KV_KEY_ORG_INTEL_ORGS.as_bytes(),
                    &v.value,
                )
                .ok()
            });
        match valid {
            Some(registered) => {
                if multi_org {
                    for raw_org in registered {
                        if let Ok(org_id) = OrgId::new(raw_org.as_str()) {
                            orgs.insert(org_id);
                        }
                    }
                }
            }
            None => {
                storage.quarantine(
                    KV_KEY_ORG_INTEL_ORGS,
                    Artifact::OrgIntelKey(&raw),
                    findings,
                    now,
                )?;
                storage.kv_delete(KV_NAMESPACE_STATE, KV_KEY_ORG_INTEL_ORGS)?;
            }
        }
    }

    for org_id in orgs {
        verify_org_intel_kv_rows_for_org(storage, &org_id, signing_key, findings, now)?;
    }
    Ok(())
}

fn verify_org_intel_kv_rows_for_org(
    storage: &EmbeddedStorage,
    org_id: &OrgId,
    signing_key: &SigningKeypair,
    findings: &mut Vec<Finding>,
    now: Timestamp,
) -> Result<(), CodedError> {
    let keys_key = org_keys_key(org_id);
    let mut org_keys: Vec<TrustedKeyInfo> = Vec::new();
    if let Some(raw) = storage.kv_get_for_org(org_id, KV_NAMESPACE_ORG_INTEL, &keys_key)? {
        let valid = serde_json::from_str::<Versioned<String>>(&raw)
            .ok()
            .and_then(|v| {
                unseal_json::<Vec<TrustedKeyInfo>>(
                    signing_key,
                    SEAL_DOMAIN_KEYS,
                    keys_key.as_bytes(),
                    &v.value,
                )
                .ok()
            });
        match valid {
            Some(keys) => org_keys = keys,
            None => {
                storage.quarantine_for_org(
                    org_id,
                    &keys_key,
                    Artifact::OrgIntelKey(&raw),
                    findings,
                    now,
                )?;
                storage.kv_delete_for_org(org_id, KV_NAMESPACE_ORG_INTEL, &keys_key)?;
            }
        }
    }

    let wm_key = org_watermarks_key(org_id);
    let mut watermarks: BTreeMap<String, OrgIntelWatermark> = BTreeMap::new();
    if let Some(raw) = storage.kv_get_for_org(org_id, KV_NAMESPACE_ORG_INTEL, &wm_key)? {
        let valid = serde_json::from_str::<Versioned<String>>(&raw)
            .ok()
            .and_then(|v| {
                unseal_json::<BTreeMap<String, OrgIntelWatermark>>(
                    signing_key,
                    SEAL_DOMAIN_WATERMARKS,
                    wm_key.as_bytes(),
                    &v.value,
                )
                .ok()
            });
        match valid {
            Some(wms) => watermarks = wms,
            None => {
                storage.quarantine_for_org(
                    org_id,
                    &wm_key,
                    Artifact::OrgIntelWatermark(&raw),
                    findings,
                    now,
                )?;
                storage.kv_delete_for_org(org_id, KV_NAMESPACE_ORG_INTEL, &wm_key)?;
            }
        }
    }

    let mut all_keys = server_keys(signing_key);
    all_keys.extend(org_keys);

    let pack_prefix = org_pack_prefix(org_id);
    for (key, raw) in storage.kv_list_for_org(org_id, KV_NAMESPACE_ORG_INTEL)? {
        if key == keys_key || key == wm_key {
            continue;
        }
        if !key.starts_with(&pack_prefix) && !key.starts_with(KV_PREFIX_PACK) {
            continue;
        }
        let ok = serde_json::from_str::<Versioned<SignedOrgIntelPack>>(&raw)
            .ok()
            .is_some_and(|ver| {
                key == org_pack_key(org_id, &ver.value.id)
                    && validate_org_intel_pack_json(&ver.value.pack).is_ok()
                    && verify_org_intel_pack_signature(&ver.value, &all_keys).is_ok()
                    && check_org_intel_watermark(&ver.value, &watermarks).is_ok()
            });
        if !ok {
            storage.quarantine_for_org(
                org_id,
                &key,
                Artifact::OrgIntelPack(&raw),
                findings,
                now,
            )?;
            storage.kv_delete_for_org(org_id, KV_NAMESPACE_ORG_INTEL, &key)?;
        }
    }
    Ok(())
}
