// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! On-demand PostgreSQL `SingleCtx` helpers for cross-organisation support access (`D-70`).

use std::collections::BTreeMap;

use grdr_model::error::{CODE_CONFLICT, CODE_STORE_CORRUPT};
use grdr_model::{AuditEntry, CodedError, OverviewResponse, PolicyPack};
use grdr_ports::{
    DeviceRepo as _, FindingRepo as _, KvSnapshotRepo as _, OrgId, PolicyRepo as _, SingleCtx,
    TenantCtx,
};
use grdr_rel_postgres::PostgresRelationalStore;
use jiff::Timestamp;
use serde::de::DeserializeOwned;

use crate::store::device_audit::{
    AUDIT_KEY, add_entries, audit_error, decode_audit, filter_org_audit, is_support_record,
    trim_support_records,
};
use crate::store::overview::build_overview;
use crate::store::persistence::{KV_KEY_PACKS_BY_ORG, KV_KEY_RECEIPTS, KV_NAMESPACE_STATE};
use crate::store::{StorageBackend, StoreData};

const MAX_CAS_RETRIES: usize = 32;

pub(super) fn pg_overview(
    pg: &PostgresRelationalStore,
    org: &OrgId,
    _backend: &StorageBackend,
) -> Result<OverviewResponse, CodedError> {
    let ctx = TenantCtx::Single(SingleCtx::new(org.clone()));
    let mut owned = StoreData {
        devices: pg.list_devices(&ctx)?,
        findings: pg.list_findings(&ctx)?,
        ..StoreData::default()
    };
    if let Some(approvals) = load_kv_json(pg, &ctx, "approvals")? {
        owned.approvals = approvals;
    }
    if let Some(grants) = load_kv_json(pg, &ctx, "grants")? {
        owned.grants = grants;
    }
    if let Some(attempts) = load_kv_json(pg, &ctx, "attempts")? {
        owned.attempts = attempts;
    }
    if let Some(receipts) = load_kv_json::<Vec<serde_json::Value>>(pg, &ctx, KV_KEY_RECEIPTS)? {
        owned.receipts = receipts
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect();
    }
    if let Some(ks) = load_kv_json(pg, &ctx, "kill_switch")? {
        owned.kill_switch = ks;
    }
    if let Some(mut ks_by_org) = load_kv_json::<BTreeMap<String, grdr_model::KillSwitchState>>(
        pg,
        &ctx,
        "kill_switch_by_org",
    )? && let Some(ks) = ks_by_org.remove(org.as_str())
    {
        owned.kill_switch = ks;
    }
    let mut packs: Vec<PolicyPack> = pg
        .list_pack_rows(&ctx)?
        .into_iter()
        .filter_map(|row| row.decode().ok())
        .collect();
    if let Some(mut by_org) =
        load_kv_json::<BTreeMap<String, Vec<PolicyPack>>>(pg, &ctx, KV_KEY_PACKS_BY_ORG)?
        && let Some(org_packs) = by_org.remove(org.as_str())
    {
        packs.extend(org_packs);
    }
    let audit = decode_audit(pg.get_kv(&ctx, KV_NAMESPACE_STATE, AUDIT_KEY)?.as_deref())?;
    let kill_switch = owned.kill_switch.clone();
    let first_run = crate::store::surfaces_types::FirstRunPersistedState::default();
    Ok(build_overview(
        &owned,
        &packs,
        kill_switch,
        &audit,
        &first_run,
        grdr_schema::setup::FactReading::NotChecked,
    ))
}

pub(super) fn pg_audit_snapshot(
    pg: &PostgresRelationalStore,
    org: &OrgId,
    cutoff: Timestamp,
) -> Result<Vec<AuditEntry>, CodedError> {
    let ctx = TenantCtx::Single(SingleCtx::new(org.clone()));
    let mut audit = decode_audit(pg.get_kv(&ctx, KV_NAMESPACE_STATE, AUDIT_KEY)?.as_deref())?;
    trim_support_records(&mut audit, cutoff);
    filter_org_audit(&mut audit, org.as_str(), org.as_str());
    Ok(audit)
}

pub(super) fn pg_append_audit(
    pg: &PostgresRelationalStore,
    org: &OrgId,
    entry: AuditEntry,
    cutoff: Timestamp,
) -> Result<(), CodedError> {
    let single = SingleCtx::new(org.clone());
    let ctx = TenantCtx::Single(single.clone());
    let entries = [entry];
    for _ in 0..MAX_CAS_RETRIES {
        let previous = pg.get_kv(&ctx, KV_NAMESPACE_STATE, AUDIT_KEY)?;
        let mut audit = decode_audit(previous.as_deref())?;
        add_entries(&mut audit, &entries);
        trim_support_records(&mut audit, cutoff);
        let encoded = serde_json::to_string(&audit).map_err(|_| audit_error())?;
        if previous.as_deref() == Some(encoded.as_str()) {
            return Ok(());
        }
        if pg.put_kv_if_unchanged(
            &single,
            KV_NAMESPACE_STATE,
            AUDIT_KEY,
            previous.as_deref(),
            &encoded,
        )? {
            return Ok(());
        }
    }
    Err(CodedError::new(
        CODE_CONFLICT,
        "Concurrent writes prevented appending the support audit entry.",
        "Retry the request.",
    ))
}

pub(super) fn pg_trim_audit(
    pg: &PostgresRelationalStore,
    org: &OrgId,
    cutoff: Timestamp,
) -> Result<(), CodedError> {
    let single = SingleCtx::new(org.clone());
    let ctx = TenantCtx::Single(single.clone());
    let Some(previous) = pg.get_kv(&ctx, KV_NAMESPACE_STATE, AUDIT_KEY)? else {
        return Ok(());
    };
    let audit = decode_audit(Some(&previous))?;
    if !audit
        .iter()
        .any(|entry| is_support_record(&entry.kind) && entry.timestamp < cutoff)
    {
        return Ok(());
    }
    for _ in 0..MAX_CAS_RETRIES {
        let current = pg.get_kv(&ctx, KV_NAMESPACE_STATE, AUDIT_KEY)?;
        let mut audit = decode_audit(current.as_deref())?;
        let before = audit.len();
        trim_support_records(&mut audit, cutoff);
        if audit.len() == before {
            return Ok(());
        }
        let encoded = serde_json::to_string(&audit).map_err(|_| audit_error())?;
        if pg.put_kv_if_unchanged(
            &single,
            KV_NAMESPACE_STATE,
            AUDIT_KEY,
            current.as_deref(),
            &encoded,
        )? {
            return Ok(());
        }
    }
    Err(CodedError::new(
        CODE_CONFLICT,
        "Concurrent writes prevented trimming the support audit log.",
        "Retry on the next prune cycle.",
    ))
}

fn load_kv_json<T: DeserializeOwned>(
    pg: &PostgresRelationalStore,
    ctx: &TenantCtx,
    key: &str,
) -> Result<Option<T>, CodedError> {
    let Some(raw) = pg.get_kv(ctx, KV_NAMESPACE_STATE, key)? else {
        return Ok(None);
    };
    serde_json::from_str(&raw).map(Some).map_err(|err| {
        CodedError::new(
            CODE_STORE_CORRUPT,
            format!("Corrupt relational KV payload for `{key}`: {err}"),
            "Inspect relational database state.",
        )
    })
}
