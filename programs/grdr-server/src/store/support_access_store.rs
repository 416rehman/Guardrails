// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where support grants live: the operator realm's `operator_kv` rows, one record per grant keyed
//! `<organisation>/<grant>`, and one settings record per organisation. Every change is a
//! conditional write on the record's version, so replicas never lose a decision and nothing
//! changes in memory before the store has it.
//!
//! Cost: a lookup by grant id lists the namespace, which holds at most
//! `support_grant_records` grants plus the open ones (bounded per requester).

use grdr_ports::operator_namespaces::{SUPPORT_GRANTS as GRANTS, SUPPORT_SETTINGS as SETTINGS};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::connect_error::ApiError;

use super::kv::{DurableKv, Expect, KvError, Versioned};
use super::support_access::{SupportGrantRecord, conflict, not_found};

/// An organisation's support access settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SupportSettings {
    pub break_glass_allowed: bool,
}

/// A grant as stored, with the version its next write must match.
pub(crate) struct StoredGrant {
    pub key: String,
    pub version: u64,
    pub record: SupportGrantRecord,
}

impl Default for SupportSettings {
    fn default() -> Self {
        Self {
            break_glass_allowed: true,
        }
    }
}

fn grant_key(org_id: &str, grant_id: &str) -> String {
    format!("{org_id}/{grant_id}")
}

pub(crate) fn raced() -> ApiError {
    conflict(
        "This support grant changed while you were acting on it.",
        "Reload the support access list and try again.",
    )
}

pub(crate) fn all_grants(kv: &DurableKv) -> Result<Vec<StoredGrant>, ApiError> {
    let mut grants: Vec<StoredGrant> = kv
        .list::<SupportGrantRecord>(GRANTS, "")?
        .into_iter()
        .map(|(key, stored)| StoredGrant {
            key,
            version: stored.version,
            record: stored.value,
        })
        .collect();
    grants.sort_by_key(|g| std::cmp::Reverse(g.record.requested_at));
    Ok(grants)
}

pub(crate) fn organisation_grants(
    kv: &DurableKv,
    org_id: &str,
) -> Result<Vec<SupportGrantRecord>, ApiError> {
    let prefix = format!("{org_id}/");
    let mut grants: Vec<SupportGrantRecord> = kv
        .list::<SupportGrantRecord>(GRANTS, &prefix)?
        .into_iter()
        .map(|(_, stored)| stored.value)
        .collect();
    grants.sort_by_key(|g| std::cmp::Reverse(g.requested_at));
    Ok(grants)
}

pub(crate) fn find_grant(kv: &DurableKv, grant_id: &str) -> Result<StoredGrant, ApiError> {
    let suffix = format!("/{grant_id}");
    kv.list::<SupportGrantRecord>(GRANTS, "")?
        .into_iter()
        .find(|(key, stored)| key.ends_with(&suffix) && stored.value.id == grant_id)
        .map(|(key, stored)| StoredGrant {
            key,
            version: stored.version,
            record: stored.value,
        })
        .ok_or_else(not_found)
}

pub(crate) fn insert_grant(
    kv: &DurableKv,
    record: &SupportGrantRecord,
) -> Result<StoredGrant, ApiError> {
    let key = grant_key(&record.org_id, &record.id);
    let version = kv.put(GRANTS, &key, Expect::Absent, record)?;
    Ok(StoredGrant {
        key,
        version,
        record: record.clone(),
    })
}

/// Writes `next` over the stored grant only if nobody changed it since it was read; a grant
/// changed since is `None`, so the caller reads it again or reports the race.
pub(crate) fn replace_grant(
    kv: &DurableKv,
    stored: &StoredGrant,
    next: &SupportGrantRecord,
) -> Result<Option<StoredGrant>, ApiError> {
    match kv.put(GRANTS, &stored.key, Expect::Version(stored.version), next) {
        Ok(version) => Ok(Some(StoredGrant {
            key: stored.key.clone(),
            version,
            record: next.clone(),
        })),
        Err(KvError::Mismatch { .. }) => Ok(None),
        Err(other) => Err(other.into()),
    }
}

/// Undoes a grant change whose audit records could not be written.
pub(crate) fn restore_grant(
    kv: &DurableKv,
    written: &StoredGrant,
    previous: Option<&SupportGrantRecord>,
) -> Result<(), ApiError> {
    match previous {
        Some(record) => {
            kv.put(
                GRANTS,
                &written.key,
                Expect::Version(written.version),
                record,
            )?;
        }
        None => kv.delete(GRANTS, &written.key)?,
    }
    Ok(())
}

/// Drops the oldest finished grants once more than `limit` are stored. Open grants stay.
pub(crate) fn bound_grants(kv: &DurableKv, limit: u32, now: Timestamp) -> Result<(), ApiError> {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let grants = all_grants(kv)?;
    let excess = grants.len().saturating_sub(limit);
    for stored in grants
        .iter()
        .rev()
        .filter(|stored| stored.record.is_finished(now))
        .take(excess)
    {
        kv.delete(GRANTS, &stored.key)?;
    }
    Ok(())
}

pub(crate) fn settings(
    kv: &DurableKv,
    org_id: &str,
) -> Result<(Option<u64>, SupportSettings), ApiError> {
    Ok(kv.get::<SupportSettings>(SETTINGS, org_id)?.map_or(
        (None, SupportSettings::default()),
        |Versioned { version, value }| (Some(version), value),
    ))
}

pub(crate) fn put_settings(
    kv: &DurableKv,
    org_id: &str,
    seen: Option<u64>,
    next: &SupportSettings,
) -> Result<u64, ApiError> {
    let expect = seen.map_or(Expect::Absent, Expect::Version);
    match kv.put(SETTINGS, org_id, expect, next) {
        Ok(version) => Ok(version),
        Err(KvError::Mismatch { .. }) => Err(raced()),
        Err(other) => Err(other.into()),
    }
}
