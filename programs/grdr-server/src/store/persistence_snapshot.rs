// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_model::error::{CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_model::{AuditEntry, CodedError, Device, Finding, PolicyPack, summarize_sessions};
use grdr_ports::{OrgId, SingleCtx, TenantCtx, TenantUserRecord};

use super::{
    EmbeddedStorage, KV_KEY_PACKS_BY_ORG, KV_KEY_RECEIPTS, KV_KEY_RETAINED, KV_KEY_RULE_AUTHORS,
    KV_KEY_RULE_HITS, KV_NAMESPACE_STATE,
};
use crate::detect::{OrgDetectState, QuarantinedDetectState};
use crate::store::StoreData;
use crate::store::adapters::ServerRelational;
use crate::store::device_audit::AUDIT_KEY;
use crate::store::integrity::QUARANTINE;
use crate::store::users::DirectoryUserRecord;

const KV_NAMESPACE_DETECT_STATE: &str = "detect_state";
const KV_KEY_DETECT_ORG: &str = "org_state";
const KV_KEY_IDENTITY_VAULT_SUBJECTS: &str = "identity_vault_subjects";
const KV_KEY_ORG_VAULT_EPOCHS: &str = "org_vault_epochs";

pub(in crate::store) fn signed_packs_by_org(
    by_org: &BTreeMap<String, Vec<PolicyPack>>,
) -> BTreeMap<&str, Vec<&PolicyPack>> {
    by_org
        .iter()
        .filter_map(|(org, org_packs)| {
            let signed: Vec<&PolicyPack> = org_packs
                .iter()
                .filter(|pack| pack.signature.is_some())
                .collect();
            (!signed.is_empty()).then_some((org.as_str(), signed))
        })
        .collect()
}

impl EmbeddedStorage {
    pub(in crate::store) fn load_auxiliary_state(&self) -> Result<StoreData, CodedError> {
        let read_ctx = TenantCtx::Single(self.org_ctx.clone());

        let mut data = StoreData {
            devices: self.relational.list_devices(&read_ctx)?,
            findings: self.relational.list_findings(&read_ctx)?,
            user_directory: self
                .relational
                .list_users(&read_ctx)?
                .into_iter()
                .map(|u| DirectoryUserRecord {
                    id: u.id,
                    display_name: u.display_name,
                    email: u.email,
                    department: u.department,
                    idp_source: u.idp_source,
                    pseudonym_id: u.pseudonym_id,
                })
                .collect(),
            ..StoreData::default()
        };

        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "privacy")? {
            data.privacy = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "privacy_by_org")? {
            data.privacy_by_org = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "otlp_config")? {
            data.otlp_config = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "kill_switch")? {
            data.kill_switch = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "kill_switch_by_org")? {
            data.kill_switch_by_org = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "integrations")? {
            data.integrations = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "integrations_by_org")? {
            data.integrations_by_org = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, KV_KEY_RULE_HITS)? {
            data.rule_hits_by_org = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "browser_policies")? {
            data.browser_policies = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "browser_policies_by_org")? {
            data.browser_policies_by_org = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "approvals")? {
            data.approvals = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "grants")? {
            data.grants = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "device_owners")? {
            data.device_owners = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, KV_KEY_RULE_AUTHORS)? {
            data.rule_authors = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, AUDIT_KEY)? {
            data.audit = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "attempts")? {
            data.attempts = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "surfaces")? {
            data.surfaces = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "update_reports")? {
            data.update_reports = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, KV_KEY_RETAINED)? {
            data.retained = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "detections")? {
            data.detections = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, KV_KEY_ORG_VAULT_EPOCHS)? {
            data.org_vault_epochs = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, KV_KEY_IDENTITY_VAULT_SUBJECTS)?
        {
            data.identity_vault_subjects = v;
        }
        Ok(data)
    }

    pub(crate) fn persist_store_data(&self, data: &StoreData) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        for pack in data.packs.iter().filter(|pack| pack.signature.is_some()) {
            self.relational.upsert_pack(&self.org_ctx, pack)?;
        }
        for dev in &data.devices {
            self.relational.upsert_device(&self.org_ctx, dev)?;
        }
        for finding in &data.findings {
            self.relational.upsert_finding(&self.org_ctx, finding)?;
        }
        let fallback_org = self.org_ctx.organisation_id().as_str();
        let mut sealed_subjects: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for user in &data.user_directory {
            let owners =
                crate::store::identity_vault::user_owning_orgs(data, &user.id, fallback_org);
            let mut primary_masked = None;
            for owner_org in &owners {
                let owner_keys = crate::store::identity_vault::org_vault_keys(data, owner_org)?;
                let existing = data
                    .identity_vault_subjects
                    .get(owner_org)
                    .and_then(|m| m.get(&user.id))
                    .map(String::as_str);
                let (masked, token) = crate::store::identity_vault::seal_directory_user(
                    &owner_keys,
                    owner_org,
                    user,
                    existing,
                )?;
                sealed_subjects
                    .entry(owner_org.clone())
                    .or_default()
                    .insert(user.id.clone(), token);
                if primary_masked.is_none() {
                    primary_masked = Some(masked);
                }
            }
            if let Some(masked) = primary_masked {
                self.relational.upsert_user(
                    &self.org_ctx,
                    &TenantUserRecord {
                        id: masked.id,
                        display_name: masked.display_name,
                        email: masked.email,
                        department: masked.department,
                        idp_source: masked.idp_source,
                        pseudonym_id: masked.pseudonym_id,
                    },
                )?;
            }
        }
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            KV_KEY_ORG_VAULT_EPOCHS,
            &data.org_vault_epochs,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            KV_KEY_IDENTITY_VAULT_SUBJECTS,
            &sealed_subjects,
        )?;
        for summary in summarize_sessions(&data.attempts, &data.receipts) {
            self.relational
                .upsert_session_summary(&self.org_ctx, &summary)?;
        }

        put_kv_json(&self.relational, &self.org_ctx, "privacy", &data.privacy)?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "privacy_by_org",
            &data.privacy_by_org,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "otlp_config",
            &data.otlp_config,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "kill_switch",
            &data.kill_switch,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "kill_switch_by_org",
            &data.kill_switch_by_org,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "integrations",
            &data.integrations,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "integrations_by_org",
            &data.integrations_by_org,
        )?;
        let signed_by_org = signed_packs_by_org(&data.packs_by_org);
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            KV_KEY_PACKS_BY_ORG,
            &signed_by_org,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            KV_KEY_RULE_HITS,
            &data.rule_hits_by_org,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "browser_policies",
            &data.browser_policies,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "browser_policies_by_org",
            &data.browser_policies_by_org,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "approvals",
            &data.approvals,
        )?;
        put_kv_json(&self.relational, &self.org_ctx, "grants", &data.grants)?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "device_owners",
            &data.device_owners,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            KV_KEY_RULE_AUTHORS,
            &data.rule_authors,
        )?;
        if !data.audit.is_empty() {
            self.merge_audit(&data.audit)?;
        }
        put_kv_json(&self.relational, &self.org_ctx, "attempts", &data.attempts)?;
        let receipts: Vec<_> = data
            .receipts
            .iter()
            .filter(|r| r.signature.is_some())
            .collect();
        put_kv_json(&self.relational, &self.org_ctx, KV_KEY_RECEIPTS, &receipts)?;
        put_kv_json(&self.relational, &self.org_ctx, "surfaces", &data.surfaces)?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "update_reports",
            &data.update_reports,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            KV_KEY_RETAINED,
            &data.retained,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "detections",
            &data.detections,
        )?;
        Ok(())
    }

    pub(in crate::store) fn persist_detect_state(
        &self,
        org_id: &str,
        state: &OrgDetectState,
    ) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        let ctx = SingleCtx::new(OrgId::new(org_id)?);
        put_kv_json_in(
            &self.relational,
            &ctx,
            KV_NAMESPACE_DETECT_STATE,
            KV_KEY_DETECT_ORG,
            state,
        )
    }

    pub(in crate::store) fn delete_detect_state(&self, org_id: &str) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        let ctx = SingleCtx::new(OrgId::new(org_id)?);
        self.relational
            .delete_kv(&ctx, KV_NAMESPACE_DETECT_STATE, KV_KEY_DETECT_ORG)
    }

    pub(in crate::store) fn load_detect_states(
        &self,
        org_ids: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, OrgDetectState>, CodedError> {
        let mut out = BTreeMap::new();
        for org_id in org_ids {
            let ctx = TenantCtx::Single(SingleCtx::new(OrgId::new(org_id)?));
            if let Some(state) = load_kv_json_in::<OrgDetectState>(
                &self.relational,
                &ctx,
                KV_NAMESPACE_DETECT_STATE,
                KV_KEY_DETECT_ORG,
            )? {
                out.insert(org_id.clone(), state);
            }
        }
        Ok(out)
    }

    pub(in crate::store) fn quarantine_detect_states(
        &self,
        items: &[QuarantinedDetectState],
    ) -> Result<(), CodedError> {
        if items.is_empty() {
            return Ok(());
        }
        self.claim_store_writer()?;
        for item in items {
            let ctx = SingleCtx::new(OrgId::new(&item.org_id)?);
            self.relational
                .put_kv(&ctx, QUARANTINE, &item.digest, &item.encoded)?;
        }
        Ok(())
    }

    pub(in crate::store) fn persist_update_reports(
        &self,
        reports: &[grdr_model::UpdateReport],
    ) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        put_kv_json(&self.relational, &self.org_ctx, "update_reports", reports)
    }

    pub(crate) fn inventory_device(&self, id: &str) -> Result<Option<Device>, CodedError> {
        self.relational
            .get_device(&TenantCtx::Single(self.org_ctx.clone()), id)
    }

    pub(in crate::store) fn persist_inventory_device(
        &self,
        device: &Device,
    ) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        self.relational.upsert_device(&self.org_ctx, device)
    }

    pub(crate) fn delete_inventory_device(&self, id: &str) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        self.relational.delete_device(&self.org_ctx, id)
    }

    pub(crate) fn delete_finding(&self, id: &str) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        self.relational.delete_finding(&self.org_ctx, id)
    }

    pub(crate) fn delete_session_summary(&self, id: &str) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        self.relational.delete_session_summary(&self.org_ctx, id)
    }

    pub(crate) fn persist_policy_audit(
        &self,
        packs: &[PolicyPack],
        removed_pack_ids: &[&str],
        extra_kv: &[(&str, &str)],
        audit: &[AuditEntry],
        finding: Option<&Finding>,
    ) -> Result<(), CodedError> {
        self.claim_store_writer()?;
        let signed_packs: Vec<PolicyPack> = packs
            .iter()
            .filter(|pack| pack.signature.is_some())
            .cloned()
            .collect();
        let audit_json = serde_json::to_string(audit).map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "The server could not serialize the policy audit history.",
                "Retry the policy change.",
            )
        })?;
        let mut kv_entries = Vec::with_capacity(extra_kv.len().saturating_add(1));
        kv_entries.push((KV_NAMESPACE_STATE, AUDIT_KEY, audit_json.as_str()));
        for &(key, val) in extra_kv {
            kv_entries.push((KV_NAMESPACE_STATE, key, val));
        }
        self.relational.write_policy_audit(
            &self.org_ctx,
            &signed_packs,
            removed_pack_ids,
            &kv_entries,
            finding,
        )
    }
}

fn load_kv_json<T: DeserializeOwned>(
    store: &ServerRelational,
    ctx: &TenantCtx,
    key: &str,
) -> Result<Option<T>, CodedError> {
    load_kv_json_in(store, ctx, KV_NAMESPACE_STATE, key)
}

fn load_kv_json_in<T: DeserializeOwned>(
    store: &ServerRelational,
    ctx: &TenantCtx,
    namespace: &str,
    key: &str,
) -> Result<Option<T>, CodedError> {
    let Some(raw) = store.get_kv(ctx, namespace, key)? else {
        return Ok(None);
    };
    let parsed = serde_json::from_str(&raw).map_err(|e| {
        CodedError::new(
            CODE_STORE_CORRUPT,
            format!("Corrupt relational KV payload for `{namespace}/{key}`: {e}"),
            "Inspect relational database state.",
        )
    })?;
    Ok(Some(parsed))
}

fn put_kv_json<T: Serialize + ?Sized>(
    store: &ServerRelational,
    ctx: &SingleCtx,
    key: &str,
    value: &T,
) -> Result<(), CodedError> {
    put_kv_json_in(store, ctx, KV_NAMESPACE_STATE, key, value)
}

fn put_kv_json_in<T: Serialize + ?Sized>(
    store: &ServerRelational,
    ctx: &SingleCtx,
    namespace: &str,
    key: &str,
    value: &T,
) -> Result<(), CodedError> {
    let json = serde_json::to_string(value).map_err(|e| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Failed encoding relational KV payload for `{namespace}/{key}`: {e}"),
            "Check server state serialization.",
        )
    })?;
    store.put_kv(ctx, namespace, key, &json)
}
