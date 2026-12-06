// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Where support grants live: the operator realm's `operator_kv` rows, one record per grant keyed
//! `<organisation>/<grant>`, one read tally per grant and kind of read keyed
//! `<organisation>/<grant>/<kind>`, and one settings record per organisation. Every change is a
//! conditional write on the record's version, so replicas never lose a decision and nothing
//! changes in memory before the store has it. Reads only touch their tally, so the grant's
//! version moves only when a decision changes it.
//!
//! Cost: a lookup by grant id lists the grant namespace and that grant's tallies. Grants stay for
//! `support_record_retention_days` after they end, and each operator asks for at most
//! `support_requests_per_requester_day`, which bounds the namespace.

use std::collections::BTreeMap;

use grdr_ports::operator_namespaces::{
    SUPPORT_GRANTS as GRANTS, SUPPORT_READS as READS, SUPPORT_SETTINGS as SETTINGS,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::connect_error::ApiError;

use super::kv::{DurableKv, Expect, KvError, Versioned};
use super::support_access::{ReadTally, SupportGrantRecord, conflict, not_found};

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

fn read_key(grant_key: &str, what: &str) -> String {
    format!("{grant_key}/{what}")
}

pub(crate) fn raced() -> ApiError {
    conflict(
        "This support grant changed while you were acting on it.",
        "Reload the support access list and try again.",
    )
}

/// The grants under `prefix`, newest first, each with its read tallies.
fn load_grants(kv: &DurableKv, prefix: &str) -> Result<Vec<StoredGrant>, ApiError> {
    let mut tallies: BTreeMap<String, BTreeMap<String, ReadTally>> = BTreeMap::new();
    for (key, tally) in kv.list::<ReadTally>(READS, prefix)? {
        if let Some((grant, what)) = key.rsplit_once('/') {
            tallies
                .entry(grant.to_owned())
                .or_default()
                .insert(what.to_owned(), tally.value);
        }
    }
    let mut grants: Vec<StoredGrant> = kv
        .list::<SupportGrantRecord>(GRANTS, prefix)?
        .into_iter()
        .map(|(key, stored)| {
            let mut record = stored.value;
            record.reads = tallies.remove(&key).unwrap_or_default();
            StoredGrant {
                key,
                version: stored.version,
                record,
            }
        })
        .collect();
    grants.sort_by_key(|g| std::cmp::Reverse(g.record.requested_at));
    Ok(grants)
}

pub(crate) fn all_grants(kv: &DurableKv) -> Result<Vec<StoredGrant>, ApiError> {
    load_grants(kv, "")
}

pub(crate) fn organisation_grants(
    kv: &DurableKv,
    org_id: &str,
) -> Result<Vec<SupportGrantRecord>, ApiError> {
    Ok(load_grants(kv, &format!("{org_id}/"))?
        .into_iter()
        .map(|grant| grant.record)
        .collect())
}

pub(crate) fn find_grant(kv: &DurableKv, grant_id: &str) -> Result<StoredGrant, ApiError> {
    let suffix = format!("/{grant_id}");
    let (key, stored) = kv
        .list::<SupportGrantRecord>(GRANTS, "")?
        .into_iter()
        .find(|(key, stored)| key.ends_with(&suffix) && stored.value.id == grant_id)
        .ok_or_else(not_found)?;
    let mut record = stored.value;
    for (tally_key, tally) in kv.list::<ReadTally>(READS, &format!("{key}/"))? {
        if let Some((_, what)) = tally_key.rsplit_once('/') {
            record.reads.insert(what.to_owned(), tally.value);
        }
    }
    Ok(StoredGrant {
        key,
        version: stored.version,
        record,
    })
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

/// Undoes a grant change whose audit records could not be written. Reads never write the grant,
/// so it moves on only when a later decision, with its own records, changed it; that decision
/// stands.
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

/// Counts one read of kind `what` under the grant and returns the tally as it now stands.
pub(crate) fn count_read(
    kv: &DurableKv,
    stored: &StoredGrant,
    what: &str,
    now: Timestamp,
) -> Result<ReadTally, ApiError> {
    Ok(
        kv.update(READS, &read_key(&stored.key, what), |tally: ReadTally| {
            ReadTally {
                count: tally.count.saturating_add(1),
                first_at: if tally.count == 0 {
                    now
                } else {
                    tally.first_at
                },
                last_at: now,
                recorded: tally.recorded,
            }
        })?,
    )
}

/// Notes that a read of kind `what` is in the audit logs, so later reads only count.
pub(crate) fn mark_read_recorded(
    kv: &DurableKv,
    stored: &StoredGrant,
    what: &str,
) -> Result<(), ApiError> {
    kv.update(READS, &read_key(&stored.key, what), |tally: ReadTally| {
        ReadTally {
            recorded: true,
            ..tally
        }
    })?;
    Ok(())
}

/// Drops grants, and their read tallies, that ended before `cutoff`. Open grants stay.
pub(crate) fn drop_grants_ended_before(
    kv: &DurableKv,
    cutoff: Timestamp,
    now: Timestamp,
) -> Result<(), ApiError> {
    for stored in all_grants(kv)?
        .iter()
        .filter(|stored| stored.record.is_finished(now) && stored.record.last_change() < cutoff)
    {
        for what in stored.record.reads.keys() {
            kv.delete(READS, &read_key(&stored.key, what))?;
        }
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
