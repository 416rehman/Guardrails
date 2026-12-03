// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_model::error::{CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_model::{AuditEntry, CodedError, Finding, PolicyPack, summarize_sessions};
use grdr_ports::{SingleCtx, TenantCtx, TenantUserRecord};

use super::super::{StoreData, users::DirectoryUserRecord};
use super::{EmbeddedStorage, ServerRelational};

const KV_NAMESPACE_STATE: &str = "server_state";
const AUDIT_KEY: &str = "audit";

impl EmbeddedStorage {
    pub(crate) fn load_store_data(&self) -> Result<StoreData, CodedError> {
        let read_ctx = TenantCtx::Single(self.org_ctx.clone());
        let initialized = self
            .relational
            .get_kv(&read_ctx, KV_NAMESPACE_STATE, "initialized")?;
        if initialized.is_none() {
            return Ok(StoreData::default());
        }

        let mut data = StoreData {
            packs: self.relational.list_packs(&read_ctx)?,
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
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "otlp_config")? {
            data.otlp_config = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "kill_switch")? {
            data.kill_switch = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "deployment_keys")? {
            data.deployment_keys = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "integrations")? {
            data.integrations = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "browser_policies")? {
            data.browser_policies = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "approvals")? {
            data.approvals = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "grants")? {
            data.grants = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, AUDIT_KEY)? {
            data.audit = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "attempts")? {
            data.attempts = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "receipts")? {
            data.receipts = v;
        }
        if let Some(v) = load_kv_json(&self.relational, &read_ctx, "surfaces")? {
            data.surfaces = v;
        }
        Ok(data)
    }

    pub(crate) fn persist_policy_audit(
        &self,
        packs: &[PolicyPack],
        removed_pack_ids: &[&str],
        audit: &[AuditEntry],
        finding: Option<&Finding>,
    ) -> Result<(), CodedError> {
        let audit_json = serde_json::to_string(audit).map_err(|_| {
            CodedError::new(
                CODE_STORE_IO,
                "The server could not serialize the policy audit history.",
                "Retry the policy change.",
            )
        })?;
        self.relational.write_policy_audit(
            &self.org_ctx,
            packs,
            removed_pack_ids,
            (KV_NAMESPACE_STATE, AUDIT_KEY),
            &audit_json,
            finding,
        )
    }

    pub(crate) fn persist_store_data(&self, data: &StoreData) -> Result<(), CodedError> {
        for pack in &data.packs {
            self.relational.upsert_pack(&self.org_ctx, pack)?;
        }
        for dev in &data.devices {
            self.relational.upsert_device(&self.org_ctx, dev)?;
        }
        for finding in &data.findings {
            self.relational.upsert_finding(&self.org_ctx, finding)?;
        }
        for user in &data.user_directory {
            self.relational.upsert_user(
                &self.org_ctx,
                &TenantUserRecord {
                    id: user.id.clone(),
                    display_name: user.display_name.clone(),
                    email: user.email.clone(),
                    department: user.department.clone(),
                    idp_source: user.idp_source.clone(),
                    pseudonym_id: user.pseudonym_id.clone(),
                },
            )?;
        }
        for summary in summarize_sessions(&data.attempts, &data.receipts) {
            self.relational
                .upsert_session_summary(&self.org_ctx, &summary)?;
        }

        put_kv_json(&self.relational, &self.org_ctx, "privacy", &data.privacy)?;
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
            "deployment_keys",
            &data.deployment_keys,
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
            "browser_policies",
            &data.browser_policies,
        )?;
        put_kv_json(
            &self.relational,
            &self.org_ctx,
            "approvals",
            &data.approvals,
        )?;
        put_kv_json(&self.relational, &self.org_ctx, "grants", &data.grants)?;
        put_kv_json(&self.relational, &self.org_ctx, AUDIT_KEY, &data.audit)?;
        put_kv_json(&self.relational, &self.org_ctx, "attempts", &data.attempts)?;
        put_kv_json(&self.relational, &self.org_ctx, "receipts", &data.receipts)?;
        put_kv_json(&self.relational, &self.org_ctx, "surfaces", &data.surfaces)?;
        self.relational
            .put_kv(&self.org_ctx, KV_NAMESPACE_STATE, "initialized", "true")?;
        Ok(())
    }
}

fn load_kv_json<T: DeserializeOwned>(
    store: &ServerRelational,
    ctx: &TenantCtx,
    key: &str,
) -> Result<Option<T>, CodedError> {
    let Some(raw) = store.get_kv(ctx, KV_NAMESPACE_STATE, key)? else {
        return Ok(None);
    };
    let parsed = serde_json::from_str(&raw).map_err(|e| {
        CodedError::new(
            CODE_STORE_CORRUPT,
            format!("Corrupt relational KV payload for `{key}`: {e}"),
            "Inspect relational database state.",
        )
    })?;
    Ok(Some(parsed))
}

fn put_kv_json<T: Serialize>(
    store: &ServerRelational,
    ctx: &SingleCtx,
    key: &str,
    value: &T,
) -> Result<(), CodedError> {
    let json = serde_json::to_string(value).map_err(|e| {
        CodedError::new(
            CODE_STORE_IO,
            format!("Failed encoding relational KV payload for `{key}`: {e}"),
            "Check server state serialization.",
        )
    })?;
    store.put_kv(ctx, KV_NAMESPACE_STATE, key, &json)
}
