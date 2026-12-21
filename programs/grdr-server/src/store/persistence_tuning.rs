// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Tenant-scoped KV persistence for rule suppressions and tunable overrides (`D-54`).

use std::collections::BTreeSet;

use serde::Serialize;
use serde::de::DeserializeOwned;

use grdr_core::detect::tunables::TunableLayerOverride;
use grdr_model::error::{CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_model::{CodedError, Suppression};
use grdr_ports::{OrgId, SingleCtx, TenantCtx};

use super::EmbeddedStorage;
use crate::store::StoreData;
use crate::store::adapters::ServerRelational;

const KV_NAMESPACE_SUPPRESSIONS: &str = "suppressions";
const KV_KEY_ORG_SUPPRESSIONS: &str = "items";
const KV_NAMESPACE_RULE_TUNABLES: &str = "rule_tunables";
const KV_KEY_ORG_TUNABLES: &str = "items";

impl EmbeddedStorage {
    fn require_bound_org(&self, org_id: &str) -> Result<SingleCtx, CodedError> {
        let bound = self.org_ctx.organisation_id().as_str();
        if org_id != bound {
            return Err(CodedError::new(
                grdr_ports::CODE_TENANT_SCOPE_MISMATCH,
                "Organisation tuning record belongs to a different organisation.",
                "Operate only on this store's bound organisation.",
            ));
        }
        let _ = OrgId::new(org_id)?;
        Ok(self.org_ctx.clone())
    }

    pub(in crate::store) fn persist_org_tuning(&self, data: &StoreData) -> Result<(), CodedError> {
        let mut tuning_orgs = data.detections.org_tuning_index.clone();
        for sup in &data.respond.suppressions {
            tuning_orgs.insert(sup.org_id.clone());
        }
        for ov in &data.detections.tunable_overrides {
            tuning_orgs.insert(ov.org_id.clone());
        }
        let mut validated = Vec::with_capacity(tuning_orgs.len());
        for org_id in &tuning_orgs {
            validated.push((org_id, self.require_bound_org(org_id)?));
        }
        for (org_id, ctx) in validated {
            let org_sups: Vec<&Suppression> = data
                .respond
                .suppressions
                .iter()
                .filter(|s| &s.org_id == org_id)
                .collect();
            let org_tunables: Vec<&TunableLayerOverride> = data
                .detections
                .tunable_overrides
                .iter()
                .filter(|o| &o.org_id == org_id)
                .collect();
            put_kv_json_if_changed(
                &self.relational,
                &ctx,
                KV_NAMESPACE_SUPPRESSIONS,
                KV_KEY_ORG_SUPPRESSIONS,
                &org_sups,
            )?;
            put_kv_json_if_changed(
                &self.relational,
                &ctx,
                KV_NAMESPACE_RULE_TUNABLES,
                KV_KEY_ORG_TUNABLES,
                &org_tunables,
            )?;
        }
        Ok(())
    }

    pub(in crate::store) fn load_org_suppressions(
        &self,
        org_ids: &BTreeSet<String>,
    ) -> Result<Vec<Suppression>, CodedError> {
        let mut out = Vec::new();
        for org_id in org_ids {
            let ctx = TenantCtx::Single(self.require_bound_org(org_id)?);
            if let Some(items) = load_kv_json_in::<Vec<Suppression>>(
                &self.relational,
                &ctx,
                KV_NAMESPACE_SUPPRESSIONS,
                KV_KEY_ORG_SUPPRESSIONS,
            )? {
                out.extend(items.into_iter().filter(|s| &s.org_id == org_id));
            }
        }
        Ok(out)
    }

    pub(in crate::store) fn load_org_tunables(
        &self,
        org_ids: &BTreeSet<String>,
    ) -> Result<Vec<TunableLayerOverride>, CodedError> {
        let mut out = Vec::new();
        for org_id in org_ids {
            let ctx = TenantCtx::Single(self.require_bound_org(org_id)?);
            if let Some(items) = load_kv_json_in::<Vec<TunableLayerOverride>>(
                &self.relational,
                &ctx,
                KV_NAMESPACE_RULE_TUNABLES,
                KV_KEY_ORG_TUNABLES,
            )? {
                out.extend(items.into_iter().filter(|o| &o.org_id == org_id));
            }
        }
        Ok(out)
    }
}

pub(super) fn load_kv_json_in<T: DeserializeOwned>(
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

pub(super) fn put_kv_json_if_changed<T: Serialize + ?Sized>(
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
    let read_ctx = TenantCtx::Single(ctx.clone());
    if store.get_kv(&read_ctx, namespace, key)?.as_deref() == Some(json.as_str()) {
        return Ok(());
    }
    store.put_kv(ctx, namespace, key, &json)
}

pub(super) fn put_kv_json_in<T: Serialize + ?Sized>(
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
