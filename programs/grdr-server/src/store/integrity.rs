// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, HashMap, HashSet};

use grdr_crypto::{SigningKeypair, open_token, seal_token, sha256_hex, validate_public_key_b64};
use grdr_model::error::{CODE_INVALID_INPUT, CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_model::{
    CodedError, DecisionReceipt, Finding, FindingClass, FindingLifecycle, FindingSeverity,
    KeyPurpose, PolicyPack, SignatureStatus, SigningKeypairExt as _, TrustedKeyInfo, verify_pack,
    verify_receipt,
};
use grdr_ports::{OrgId, SingleCtx, TenantCtx};
use jiff::Timestamp;
use serde::Serialize;
use serde_json::Value;

use super::persistence::{
    EmbeddedStorage, KV_KEY_PACKS_BY_ORG, KV_KEY_RECEIPTS, KV_NAMESPACE_STATE,
};
use super::{AppState, StoreData};

pub(super) const QUARANTINE: &str = "store_quarantine";
const RECEIPT_KEY_PINS: &str = "receipt_key_pins";
const RECEIPT_KEY_DOMAIN: &str = "grdr.store.receipt_key_pin.v1";

#[derive(Serialize)]
#[serde(tag = "kind", content = "record", rename_all = "snake_case")]
pub(super) enum Artifact<'a> {
    PolicyPack(&'a str),
    DecisionReceipt(&'a Value),
    OrgIntelPack(&'a str),
    OrgIntelKey(&'a str),
    OrgIntelWatermark(&'a str),
}

#[derive(Serialize)]
struct QuarantineRecord<'a> {
    code: &'static str,
    row_id: &'a str,
    artifact: Artifact<'a>,
}

pub(super) fn server_keys(signing_key: &SigningKeypair) -> Vec<TrustedKeyInfo> {
    vec![signing_key.public_info_for(&KeyPurpose::fleet_delegable())]
}

pub(super) fn receipt_signature_error() -> CodedError {
    CodedError::new(
        CODE_INVALID_INPUT,
        "Decision receipt signature could not be verified.",
        "Use the signing key registered by the source device.",
    )
}

impl AppState {
    pub(super) fn verify_ingested_receipt(
        &self,
        receipt: &DecisionReceipt,
    ) -> Result<bool, CodedError> {
        match &self.storage {
            Some(store) => store.verify_device_receipt(&self.signing_key, receipt),
            None => Ok(self
                .receipt_device_keys()?
                .get(&receipt.device_id)
                .is_some_and(|keys| verify_receipt(receipt, keys) == SignatureStatus::Verified)),
        }
    }
}

impl EmbeddedStorage {
    pub(super) fn restore_store_data(
        &self,
        signing_key: &SigningKeypair,
        now: Timestamp,
    ) -> Result<StoreData, CodedError> {
        let mut data = self.load_auxiliary_state()?;
        let keys = server_keys(signing_key);
        let ctx = TenantCtx::Single(self.org_ctx.clone());
        for stored in self.relational.list_pack_rows(&ctx)? {
            if let Ok(pack) = stored.decode()
                && stored.row_id == pack.id
                && verify_pack(&pack, &keys) == SignatureStatus::Verified
            {
                data.packs.push(pack);
            } else {
                self.quarantine(
                    &stored.row_id,
                    Artifact::PolicyPack(&stored.payload_json),
                    &mut data.findings,
                    now,
                )?;
                if !self
                    .relational
                    .delete_pack_if_unchanged(&self.org_ctx, &stored)?
                {
                    return Err(CodedError::new(
                        CODE_STORE_IO,
                        "Stored policy pack changed during verification.",
                        "Restart to verify the current policy packs.",
                    ));
                }
            }
        }
        self.restore_packs_by_org(signing_key, &keys, &mut data, now)?;

        let mut device_receipt_ids = HashMap::<String, HashSet<String>>::new();
        if let Some(raw) = self.kv_get(KV_NAMESPACE_STATE, KV_KEY_RECEIPTS)? {
            let receipts: Vec<Value> = serde_json::from_str(&raw).map_err(|_| {
                CodedError::new(
                    CODE_STORE_CORRUPT,
                    "Could not read stored decision receipts.",
                    "Inspect the receipt collection in the relational store.",
                )
            })?;
            let stored_count = receipts.len();
            for row in receipts {
                if let Ok(mut receipt) = serde_json::from_value::<DecisionReceipt>(row.clone()) {
                    let server_signed =
                        verify_receipt(&receipt, &keys) == SignatureStatus::Verified;
                    let device_signed =
                        !server_signed && self.verify_device_receipt(signing_key, &receipt)?;
                    if server_signed || device_signed {
                        if device_signed {
                            device_receipt_ids
                                .entry(receipt.device_id.clone())
                                .or_default()
                                .insert(receipt.receipt_id.clone());
                        }
                        receipt.signature_verified = Some(true);
                        data.receipts.push(receipt);
                        continue;
                    }
                }
                self.quarantine(
                    row.get("receipt_id")
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                    Artifact::DecisionReceipt(&row),
                    &mut data.findings,
                    now,
                )?;
            }
            if data.receipts.len() != stored_count
                && !self.kv_put_if_unchanged(
                    KV_NAMESPACE_STATE,
                    KV_KEY_RECEIPTS,
                    Some(&raw),
                    &encode(&data.receipts)?,
                )?
            {
                return Err(CodedError::new(
                    CODE_STORE_IO,
                    "Stored decision receipts changed during verification.",
                    "Restart to verify the current receipt collection.",
                ));
            }
        }
        super::session_evidence::resolve_stored_provenance(&mut data, &device_receipt_ids);
        let mut extra_orgs: Vec<String> = data.packs_by_org.keys().cloned().collect();
        extra_orgs.extend(data.respond.device_orgs.values().cloned());
        extra_orgs.extend(
            data.audit
                .iter()
                .filter_map(|entry| entry.organisation.as_ref().cloned()),
        );
        super::org_intel_ops::verify_org_intel_storage(
            self,
            &extra_orgs,
            signing_key,
            &mut data.findings,
            now,
        )?;
        Ok(data)
    }

    fn restore_packs_by_org(
        &self,
        signing_key: &SigningKeypair,
        keys: &[TrustedKeyInfo],
        data: &mut StoreData,
        now: Timestamp,
    ) -> Result<(), CodedError> {
        let Some(raw) = self.kv_get(KV_NAMESPACE_STATE, KV_KEY_PACKS_BY_ORG)? else {
            return Ok(());
        };
        let raw_by_org: BTreeMap<String, Vec<Value>> =
            serde_json::from_str(&raw).map_err(|_| {
                CodedError::new(
                    CODE_STORE_CORRUPT,
                    "Could not read stored per-organisation policy packs.",
                    "Inspect the per-organisation policy packs in the relational store.",
                )
            })?;
        let signed_essentials = signed_essentials_pack(signing_key)?;
        let baseline = verified_essentials_baseline(&data.packs, keys, &signed_essentials);
        let mut needs_persist = false;
        let mut verified = BTreeMap::new();
        for (org_id, entries) in raw_by_org {
            let mut org_packs = Vec::new();
            for row in entries {
                if let Ok(pack) = serde_json::from_value::<PolicyPack>(row.clone())
                    && !pack.id.trim().is_empty()
                    && verify_pack(&pack, keys) == SignatureStatus::Verified
                {
                    org_packs.push(pack);
                    continue;
                }
                needs_persist = true;
                let row_id = row
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                    .map_or_else(|| org_id.clone(), |id| format!("{org_id}:{id}"));
                let raw_pack = encode(&row)?;
                self.quarantine(
                    &row_id,
                    Artifact::PolicyPack(&raw_pack),
                    &mut data.findings,
                    now,
                )?;
            }
            if ensure_essentials_baseline(&mut org_packs, &baseline) {
                needs_persist = true;
            }
            verified.insert(org_id, org_packs);
        }
        data.packs_by_org = verified;
        if needs_persist
            && !self.kv_put_if_unchanged(
                KV_NAMESPACE_STATE,
                KV_KEY_PACKS_BY_ORG,
                Some(&raw),
                &encode(&data.packs_by_org)?,
            )?
        {
            return Err(CodedError::new(
                CODE_STORE_IO,
                "Stored per-organisation policy packs changed during verification.",
                "Restart to verify the current policy packs.",
            ));
        }
        Ok(())
    }

    pub(super) fn quarantine(
        &self,
        row_id: &str,
        artifact: Artifact<'_>,
        findings: &mut Vec<Finding>,
        now: Timestamp,
    ) -> Result<(), CodedError> {
        self.quarantine_for_org(
            self.org_ctx.organisation_id(),
            row_id,
            artifact,
            findings,
            now,
        )
    }

    pub(super) fn quarantine_for_org(
        &self,
        org_id: &OrgId,
        row_id: &str,
        artifact: Artifact<'_>,
        findings: &mut Vec<Finding>,
        now: Timestamp,
    ) -> Result<(), CodedError> {
        let title = match artifact {
            Artifact::PolicyPack(_) => "Policy pack set aside",
            Artifact::DecisionReceipt(_) => "Decision receipt set aside",
            Artifact::OrgIntelPack(_) => "Organisation intel pack set aside",
            Artifact::OrgIntelKey(_) => "Organisation intel key record set aside",
            Artifact::OrgIntelWatermark(_) => "Organisation intel watermark set aside",
        };
        let record = QuarantineRecord {
            code: CODE_STORE_CORRUPT,
            row_id,
            artifact,
        };
        let encoded = encode(&record)?;
        let digest = sha256_hex(encoded.as_bytes());
        let finding_id = format!("fnd_store_{digest}");
        let ctx = SingleCtx::new(org_id.clone());
        self.relational
            .put_kv(&ctx, QUARANTINE, &digest, &encoded)?;
        if !findings.iter().any(|finding| finding.id == finding_id) {
            let finding = Finding {
                organisation: None,
                id: finding_id,
                session_id: String::new(),
                device_id: String::new(),
                device_name: String::new(),
                agent_name: String::new(),
                class: FindingClass::Tamper,
                finding_class_other: None,
                severity: FindingSeverity::High,
                lifecycle: FindingLifecycle::Open,
                rule_id: None,
                title: title.into(),
                summary: format!("{CODE_STORE_CORRUPT} Stored signature could not be verified."),
                target: digest,
                detected_at: now,
            };
            self.relational.upsert_finding(&ctx, &finding)?;
            findings.insert(0, finding);
        }
        Ok(())
    }

    pub(super) fn pin_receipt_key(
        &self,
        signing_key: &SigningKeypair,
        device_id: &str,
        key: &TrustedKeyInfo,
    ) -> Result<(), CodedError> {
        validate_public_key_b64(&key.public_key_b64).map_err(|_| receipt_signature_error())?;
        let pin_id = pin_id(device_id, &key.key_id)?;
        let mut prior = self.kv_get(RECEIPT_KEY_PINS, &pin_id)?;
        let sealing_key = signing_key.derive_aead_key(RECEIPT_KEY_DOMAIN);
        loop {
            if let Some(raw) = prior.as_deref()
                && let Ok(token) = serde_json::from_str::<String>(raw)
                && let Ok(public_key) =
                    open_token(&sealing_key, RECEIPT_KEY_DOMAIN, pin_id.as_bytes(), &token)
            {
                return if public_key == key.public_key_b64.as_bytes() {
                    Ok(())
                } else {
                    Err(receipt_signature_error())
                };
            }
            let sealed = seal_token(
                &sealing_key,
                RECEIPT_KEY_DOMAIN,
                pin_id.as_bytes(),
                key.public_key_b64.as_bytes(),
            )
            .map_err(|_| store_encoding_error())?;
            if self.kv_put_if_unchanged(
                RECEIPT_KEY_PINS,
                &pin_id,
                prior.as_deref(),
                &encode(&sealed)?,
            )? {
                return Ok(());
            }
            prior = self.kv_get(RECEIPT_KEY_PINS, &pin_id)?;
        }
    }

    fn verify_device_receipt(
        &self,
        signing_key: &SigningKeypair,
        receipt: &DecisionReceipt,
    ) -> Result<bool, CodedError> {
        let Some(id) = receipt
            .key_id
            .as_deref()
            .filter(|_| receipt.signature.is_some())
        else {
            return Ok(false);
        };
        let pin_id = pin_id(&receipt.device_id, id)?;
        let Some(raw) = self.kv_get(RECEIPT_KEY_PINS, &pin_id)? else {
            return Ok(false);
        };
        let Ok(token) = serde_json::from_str::<String>(&raw) else {
            return Ok(false);
        };
        let key = signing_key.derive_aead_key(RECEIPT_KEY_DOMAIN);
        let Ok(public_key) = open_token(&key, RECEIPT_KEY_DOMAIN, pin_id.as_bytes(), &token) else {
            return Ok(false);
        };
        let Ok(public_key) = String::from_utf8(public_key) else {
            return Ok(false);
        };
        let keys = [TrustedKeyInfo::device_key(id, public_key)];
        Ok(verify_receipt(receipt, &keys) == SignatureStatus::Verified)
    }
}

pub(super) fn ensure_essentials_baseline(
    packs: &mut Vec<PolicyPack>,
    baseline: &PolicyPack,
) -> bool {
    if packs.iter().any(|pack| pack.id == baseline.id) {
        return false;
    }
    packs.insert(0, baseline.clone());
    true
}

pub(super) fn verified_essentials_baseline(
    global_packs: &[PolicyPack],
    keys: &[TrustedKeyInfo],
    signed_fallback: &PolicyPack,
) -> PolicyPack {
    global_packs
        .iter()
        .find(|pack| {
            pack.id == signed_fallback.id && verify_pack(pack, keys) == SignatureStatus::Verified
        })
        .cloned()
        .unwrap_or_else(|| signed_fallback.clone())
}

pub(super) fn normalize_restored_packs(
    signing_key: &SigningKeypair,
    data: &mut StoreData,
) -> Result<PolicyPack, CodedError> {
    let essentials = grdr_core::policy::essentials_pack();
    let signed_essentials = signed_essentials_pack(signing_key)?;
    ensure_essentials_baseline(&mut data.packs, &essentials);
    let keys = server_keys(signing_key);
    let org_baseline = verified_essentials_baseline(&data.packs, &keys, &signed_essentials);
    data.signed_baseline = Some(org_baseline.clone());
    for org_packs in data
        .packs_by_org
        .values_mut()
        .filter(|packs| !packs.is_empty())
    {
        ensure_essentials_baseline(org_packs, &org_baseline);
    }
    Ok(signed_essentials)
}

fn signed_essentials_pack(signing_key: &SigningKeypair) -> Result<PolicyPack, CodedError> {
    let mut essentials = grdr_core::policy::essentials_pack();
    super::policy_ops::sign_policy_pack(signing_key, &mut essentials)?;
    Ok(essentials)
}

fn pin_id(device_id: &str, key_id: &str) -> Result<String, CodedError> {
    Ok(sha256_hex(encode(&(device_id, key_id))?.as_bytes()))
}

fn encode(value: &impl Serialize) -> Result<String, CodedError> {
    serde_json::to_string(value).map_err(|_| store_encoding_error())
}

fn store_encoding_error() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "Could not encode a store integrity record.",
        "Check server state storage and retry.",
    )
}
