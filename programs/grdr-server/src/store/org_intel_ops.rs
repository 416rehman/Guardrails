// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use grdr_crypto::SigningKeypair;
use grdr_intel::{
    OrgIntelPackDraft, OrgIntelSignerRole, OrgIntelWatermark, SignedOrgIntelPack,
    check_org_intel_watermark, sanitized_refusal_reason, sign_org_intel_pack,
    validate_org_intel_id, validate_org_intel_mode_and_role, validate_org_intel_pack_json,
    verify_org_intel_pack, verify_org_intel_pack_signature,
};
use grdr_model::error::{CODE_CONFLICT, CODE_NOT_FOUND};
use grdr_model::live_topic::LiveTopic;
use grdr_model::{CodedError, Finding, Mode};
use grdr_ports::OrgId;
use jiff::Timestamp;

use super::AppState;
use super::org_intel_store::{
    KV_NAMESPACE_ORG_INTEL, SEAL_DOMAIN_WATERMARKS, expect_from_version, invalid_input,
    kv_storage_err, load_sealed_watermarks_for_org, org_pack_key, org_pack_prefix,
    org_watermarks_key, register_org_intel_tenant, seal_json, signed_pack_wire_bytes,
    verify_error_to_coded,
};
use super::org_intel_verify::verify_org_intel_kv_rows;
use super::persistence::EmbeddedStorage;

pub(crate) enum UpsertOrgIntelPackInput {
    Signed(SignedOrgIntelPack),
    Draft {
        id: String,
        version: u64,
        expires_at: Timestamp,
        mode: Mode,
        pack: String,
    },
}

pub(super) fn verify_org_intel_storage(
    storage: &EmbeddedStorage,
    extra_org_ids: &[String],
    signing_key: &SigningKeypair,
    findings: &mut Vec<Finding>,
    now: Timestamp,
) -> Result<(), CodedError> {
    verify_org_intel_kv_rows(storage, extra_org_ids, signing_key, findings, now)
}

impl AppState {
    pub(crate) async fn list_org_intel_packs(
        &self,
        tenant_id: &str,
    ) -> Result<Vec<SignedOrgIntelPack>, CodedError> {
        let org_id = OrgId::new(tenant_id)?;
        let _kv_gate = self.kv.lock().await;
        let org_kv = self.kv.for_org(&org_id).map_err(kv_storage_err)?;
        let keys = self.all_org_intel_verification_keys_for_org(&org_kv, &org_id)?;
        let (_, watermarks) = load_sealed_watermarks_for_org(&org_kv, &self.signing_key, &org_id)?;
        let rows = org_kv
            .list::<SignedOrgIntelPack>(KV_NAMESPACE_ORG_INTEL, &org_pack_prefix(&org_id))
            .map_err(kv_storage_err)?;
        let mut out: Vec<SignedOrgIntelPack> = rows
            .into_iter()
            .filter_map(|(_, ver)| {
                let valid = verify_org_intel_pack_signature(&ver.value, &keys).is_ok()
                    && check_org_intel_watermark(&ver.value, &watermarks).is_ok()
                    && validate_org_intel_pack_json(&ver.value.pack).is_ok();
                valid.then_some(ver.value)
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub(crate) async fn upsert_org_intel_pack(
        &self,
        tenant_id: &str,
        actor: &str,
        input: UpsertOrgIntelPackInput,
        now: Timestamp,
    ) -> Result<SignedOrgIntelPack, CodedError> {
        let org_id = OrgId::new(tenant_id)?;
        let max_files = self.org_intel_file_cap();
        let max_bytes = self.org_intel_byte_cap();
        let signed = match input {
            UpsertOrgIntelPackInput::Draft {
                id,
                version,
                expires_at,
                mode,
                pack,
            } => {
                validate_org_intel_id(&id).map_err(|e| verify_error_to_coded(&e))?;
                if version == 0 {
                    return Err(invalid_input(
                        "Organisation intel pack version must be >= 1.",
                        "Provide version >= 1.",
                    ));
                }
                if now >= expires_at {
                    return Err(invalid_input(
                        "Organisation intel pack expires_at must be in the future.",
                        "Set a future RFC3339 expires_at timestamp.",
                    ));
                }
                validate_org_intel_mode_and_role(mode, OrgIntelSignerRole::Deployment)
                    .map_err(|e| verify_error_to_coded(&e))?;
                validate_org_intel_pack_json(&pack).map_err(|err| {
                    invalid_input(
                        sanitized_refusal_reason(&err),
                        "Supply valid restrict-only intel JSON without a mode field.",
                    )
                })?;
                sign_org_intel_pack(
                    &self.signing_key,
                    OrgIntelPackDraft {
                        id: &id,
                        version,
                        expires_at,
                        mode,
                        signer_role: OrgIntelSignerRole::Deployment,
                        pack: &pack,
                    },
                )?
            }
            UpsertOrgIntelPackInput::Signed(pack) => {
                validate_org_intel_pack_json(&pack.pack).map_err(|err| {
                    invalid_input(
                        sanitized_refusal_reason(&err),
                        "Supply valid restrict-only intel JSON without a mode field.",
                    )
                })?;
                pack
            }
        };

        {
            let _kv_gate = self.kv.lock().await;
            let org_kv = self.kv.for_org(&org_id).map_err(kv_storage_err)?;
            let keys = self.all_org_intel_verification_keys_for_org(&org_kv, &org_id)?;
            verify_org_intel_pack(&signed, &keys, now).map_err(|e| verify_error_to_coded(&e))?;
            let (wm_version, mut watermarks) =
                load_sealed_watermarks_for_org(&org_kv, &self.signing_key, &org_id)?;
            check_org_intel_watermark(&signed, &watermarks)
                .map_err(|e| verify_error_to_coded(&e))?;

            let rows = org_kv
                .list::<SignedOrgIntelPack>(KV_NAMESPACE_ORG_INTEL, &org_pack_prefix(&org_id))
                .map_err(kv_storage_err)?;
            let mut existing_pack_version: Option<u64> = None;
            let mut next_count = 1usize;
            let mut total_bytes = signed_pack_wire_bytes(&signed)?;
            for (_, ver) in &rows {
                if ver.value.id == signed.id {
                    existing_pack_version = Some(ver.version);
                    if ver.value.version == signed.version
                        && ver.value.content_digest() != signed.content_digest()
                    {
                        return Err(CodedError::new(
                            CODE_CONFLICT,
                            "Organisation intel pack at this version already has different content.",
                            "Increment pack version before uploading updated content.",
                        ));
                    }
                    continue;
                }
                next_count = next_count.saturating_add(1);
                total_bytes = total_bytes.saturating_add(signed_pack_wire_bytes(&ver.value)?);
            }
            if next_count > max_files {
                return Err(invalid_input(
                    format!("Organisation intel pack count exceeds {max_files} file limit."),
                    "Delete unused org-intel packs before uploading new ones.",
                ));
            }
            if total_bytes > max_bytes {
                return Err(invalid_input(
                    format!("Organisation intel pack set exceeds {max_bytes} byte limit."),
                    "Reduce pack size or delete unused org-intel packs.",
                ));
            }

            watermarks.insert(signed.id.clone(), OrgIntelWatermark::active(&signed));
            let wm_key = org_watermarks_key(&org_id);
            let sealed_wm = seal_json(
                &self.signing_key,
                SEAL_DOMAIN_WATERMARKS,
                wm_key.as_bytes(),
                &watermarks,
            )?;
            register_org_intel_tenant(&self.kv, &self.signing_key, &org_id)?;
            // Commit watermark CAS before the pack payload so a CAS conflict leaves packs untouched.
            org_kv
                .put(
                    KV_NAMESPACE_ORG_INTEL,
                    &wm_key,
                    expect_from_version(wm_version),
                    &sealed_wm,
                )
                .map_err(kv_storage_err)?;
            org_kv
                .put(
                    KV_NAMESPACE_ORG_INTEL,
                    &org_pack_key(&org_id, &signed.id),
                    expect_from_version(existing_pack_version),
                    &signed,
                )
                .map_err(kv_storage_err)?;
        }

        self.record_org_intel_audit(
            &org_id,
            actor,
            now,
            "org_intel.pack_upserted",
            &signed.id,
            format!(
                "Upserted org-intel pack `{}` v{} ({})",
                signed.id,
                signed.version,
                signed.mode.label()
            ),
        )
        .await?;
        self.emit_live(
            org_id.as_str(),
            crate::access::perm::POLICY_READ,
            LiveTopic::PolicyOrgIntel,
            format!("Updated org-intel pack `{}` v{}", signed.id, signed.version),
            None,
        );
        Ok(signed)
    }

    pub(crate) async fn delete_org_intel_pack(
        &self,
        tenant_id: &str,
        actor: &str,
        id: &str,
    ) -> Result<(), CodedError> {
        let org_id = OrgId::new(tenant_id)?;
        validate_org_intel_id(id).map_err(|e| verify_error_to_coded(&e))?;
        let now = Timestamp::now();
        {
            let _kv_gate = self.kv.lock().await;
            let org_kv = self.kv.for_org(&org_id).map_err(kv_storage_err)?;
            let kv_key = org_pack_key(&org_id, id);
            let Some(existing_pack) = org_kv
                .get::<SignedOrgIntelPack>(KV_NAMESPACE_ORG_INTEL, &kv_key)
                .map_err(kv_storage_err)?
            else {
                return Err(CodedError::new(
                    CODE_NOT_FOUND,
                    format!("Organisation intel pack `{id}` was not found."),
                    "List existing org-intel packs and specify a valid pack id.",
                ));
            };
            let (wm_version, mut watermarks) =
                load_sealed_watermarks_for_org(&org_kv, &self.signing_key, &org_id)?;
            let tombstone = match watermarks.get(id).cloned() {
                Some(wm) if wm.version >= existing_pack.value.version => wm.into_deleted(),
                _ => OrgIntelWatermark::deleted_from_pack(&existing_pack.value),
            };
            watermarks.insert(id.to_owned(), tombstone);
            let wm_key = org_watermarks_key(&org_id);
            let sealed_wm = seal_json(
                &self.signing_key,
                SEAL_DOMAIN_WATERMARKS,
                wm_key.as_bytes(),
                &watermarks,
            )?;
            register_org_intel_tenant(&self.kv, &self.signing_key, &org_id)?;
            org_kv
                .put(
                    KV_NAMESPACE_ORG_INTEL,
                    &wm_key,
                    expect_from_version(wm_version),
                    &sealed_wm,
                )
                .map_err(kv_storage_err)?;
            org_kv
                .delete(KV_NAMESPACE_ORG_INTEL, &kv_key)
                .map_err(kv_storage_err)?;
        }
        self.record_org_intel_audit(
            &org_id,
            actor,
            now,
            "org_intel.pack_deleted",
            id,
            format!("Deleted org-intel pack `{id}`"),
        )
        .await?;
        self.emit_live(
            org_id.as_str(),
            crate::access::perm::POLICY_READ,
            LiveTopic::PolicyOrgIntel,
            format!("Deleted org-intel pack `{id}`"),
            None,
        );
        Ok(())
    }

    /// The packs a check-in reply carries: none for a device that is not admitted, and none when
    /// the store cannot be read, so a store fault never fails the check-in.
    pub(crate) async fn checkin_org_intel_packs(
        &self,
        admitted: bool,
        tenant_id: &str,
        device_id: &str,
        now: Timestamp,
    ) -> Vec<SignedOrgIntelPack> {
        if !admitted {
            return Vec::new();
        }
        self.active_org_intel_packs(tenant_id, now)
            .await
            .unwrap_or_else(|err| {
                tracing::warn!(code = %err.code, message = %err.message, device = %device_id, "Organisation intel packs withheld from a check-in reply");
                Vec::new()
            })
    }

    pub(crate) async fn active_org_intel_packs(
        &self,
        tenant_id: &str,
        now: Timestamp,
    ) -> Result<Vec<SignedOrgIntelPack>, CodedError> {
        let org_id = OrgId::new(tenant_id)?;
        let max_files = self.org_intel_file_cap();
        let max_bytes = self.org_intel_byte_cap();
        let _kv_gate = self.kv.lock().await;
        let org_kv = self.kv.for_org(&org_id).map_err(kv_storage_err)?;
        let keys = self.all_org_intel_verification_keys_for_org(&org_kv, &org_id)?;
        let (_, watermarks) = load_sealed_watermarks_for_org(&org_kv, &self.signing_key, &org_id)?;
        let rows = org_kv
            .list::<SignedOrgIntelPack>(KV_NAMESPACE_ORG_INTEL, &org_pack_prefix(&org_id))
            .map_err(kv_storage_err)?;
        let mut active: Vec<SignedOrgIntelPack> = rows
            .into_iter()
            .filter_map(|(_, ver)| {
                let valid = verify_org_intel_pack(&ver.value, &keys, now).is_ok()
                    && check_org_intel_watermark(&ver.value, &watermarks).is_ok()
                    && validate_org_intel_pack_json(&ver.value.pack).is_ok();
                valid.then_some(ver.value)
            })
            .collect();
        active.sort_by(|a, b| a.id.cmp(&b.id));
        let mut out = Vec::new();
        let mut used = 0usize;
        for pack in active {
            if out.len() >= max_files {
                break;
            }
            let size = signed_pack_wire_bytes(&pack)?;
            if used.saturating_add(size) > max_bytes {
                break;
            }
            used = used.saturating_add(size);
            out.push(pack);
        }
        Ok(out)
    }
}
