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

use std::collections::{BTreeMap, HashSet};

use grdr_ports::operator_namespaces::{
    SUPPORT_GRANTS as GRANTS, SUPPORT_QUOTAS as QUOTAS, SUPPORT_READS as READS,
    SUPPORT_SETTINGS as SETTINGS,
};
use jiff::{SignedDuration, Timestamp};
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

/// One in-flight support request slot held while its audit records and grant write finish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct InFlightRequest {
    pub grant_id: String,
    pub reserved_at: Timestamp,
}

/// Conditional per-requester reservation list so concurrent requests cannot exceed open or daily caps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RequesterQuota {
    pub in_flight: Vec<InFlightRequest>,
}

/// Bounds checked atomically before reserving a support request slot for a requester.
pub(crate) struct RequestQuotaCheck {
    pub now: Timestamp,
    pub window_start: Timestamp,
    pub in_flight_ttl: SignedDuration,
    pub max_open: usize,
    pub max_daily: usize,
}

/// Read tally state held between counting a read and recording first-read audit logs.
pub(crate) struct CountedRead {
    pub previous: Option<Versioned<ReadTally>>,
    pub written: Versioned<ReadTally>,
    pub needs_audit: bool,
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
        None => {
            if !kv.delete_if_version(GRANTS, &written.key, written.version)?
                && kv
                    .get::<SupportGrantRecord>(GRANTS, &written.key)?
                    .is_some()
            {
                return Err(raced());
            }
        }
    }
    Ok(())
}

/// Reads the current read tally for kind `what` without modifying it.
#[cfg(test)]
pub(crate) fn read_tally(
    kv: &DurableKv,
    stored: &StoredGrant,
    what: &str,
) -> Result<Option<ReadTally>, ApiError> {
    Ok(kv
        .get::<ReadTally>(READS, &read_key(&stored.key, what))?
        .map(|v| v.value))
}

/// Increments the read count first without setting `recorded`, so failed writes prevent
/// phantom audit records and later reads observe completion cleanly.
pub(crate) fn begin_counted_read(
    kv: &DurableKv,
    stored: &StoredGrant,
    what: &str,
    now: Timestamp,
) -> Result<CountedRead, ApiError> {
    let key = read_key(&stored.key, what);
    loop {
        let found = kv.get::<ReadTally>(READS, &key)?;
        let (expect, previous, next) = match found {
            Some(prev) => {
                let next = ReadTally {
                    count: prev.value.count.saturating_add(1),
                    first_at: if prev.value.count == 0 {
                        now
                    } else {
                        prev.value.first_at
                    },
                    last_at: now,
                    recorded: prev.value.recorded,
                };
                (Expect::Version(prev.version), Some(prev), next)
            }
            None => (
                Expect::Absent,
                None,
                ReadTally {
                    count: 1,
                    first_at: now,
                    last_at: now,
                    recorded: false,
                },
            ),
        };
        match kv.put(READS, &key, expect, &next) {
            Ok(version) => {
                let needs_audit = !next.recorded;
                return Ok(CountedRead {
                    previous,
                    written: Versioned {
                        version,
                        value: next,
                    },
                    needs_audit,
                });
            }
            Err(KvError::Mismatch { .. }) => {}
            Err(other) => return Err(other.into()),
        }
    }
}

/// Marks the grant's read kind as recorded after both audit logs accept the first-read entry.
pub(crate) fn mark_read_recorded(
    kv: &DurableKv,
    stored: &StoredGrant,
    what: &str,
) -> Result<(), ApiError> {
    let _ = kv.update(
        READS,
        &read_key(&stored.key, what),
        |mut tally: ReadTally| {
            tally.recorded = true;
            tally
        },
    )?;
    Ok(())
}

/// Undoes one counted read increment when audit commit fails before data leaves the server.
pub(crate) fn undo_counted_read(
    kv: &DurableKv,
    stored: &StoredGrant,
    what: &str,
    counted: &CountedRead,
) {
    let key = read_key(&stored.key, what);
    if counted.previous.is_none()
        && matches!(
            kv.delete_if_version(READS, &key, counted.written.version),
            Ok(true)
        )
    {
        return;
    }
    loop {
        let Ok(Some(current)) = kv.get::<ReadTally>(READS, &key) else {
            return;
        };
        if current.value.count <= 1 && !current.value.recorded {
            match kv.delete_if_version(READS, &key, current.version) {
                Ok(true) => return,
                Ok(false) => continue,
                Err(err) => {
                    tracing::warn!(key = %key, error = ?err, "failed to remove unrecorded read tally");
                    return;
                }
            }
        }
        let next = match &counted.previous {
            Some(prev) if current.version == counted.written.version => prev.value.clone(),
            _ => ReadTally {
                count: current.value.count.saturating_sub(1),
                ..current.value
            },
        };
        match kv.put(READS, &key, Expect::Version(current.version), &next) {
            Ok(_) => return,
            Err(KvError::Mismatch { .. }) => {}
            Err(err) => {
                tracing::warn!(key = %key, error = ?err, "failed to decrement read tally");
                return;
            }
        }
    }
}

/// Atomically checks per-requester open and daily caps and reserves an in-flight slot.
pub(crate) fn reserve_request_slot(
    kv: &DurableKv,
    requester: &str,
    grant_id: &str,
    check: &RequestQuotaCheck,
) -> Result<(), ApiError> {
    loop {
        let found = kv.get::<RequesterQuota>(QUOTAS, requester)?;
        let (expect, mut quota) = match found {
            Some(stored) => (Expect::Version(stored.version), stored.value),
            None => (Expect::Absent, RequesterQuota::default()),
        };
        let grants = all_grants(kv)?;
        let mut open = 0usize;
        let mut recent = 0usize;
        let mut committed = HashSet::new();
        for grant in grants.iter().filter(|g| g.record.requested_by == requester) {
            committed.insert(grant.record.id.as_str());
            open = open.saturating_add(usize::from(grant.record.is_pending(check.now)));
            recent =
                recent.saturating_add(usize::from(grant.record.requested_at > check.window_start));
        }
        quota.in_flight.retain(|entry| {
            !committed.contains(entry.grant_id.as_str())
                && entry
                    .reserved_at
                    .checked_add(check.in_flight_ttl)
                    .is_ok_and(|until| until > check.now)
        });
        let pending_total = open.saturating_add(quota.in_flight.len());
        if pending_total >= check.max_open {
            return Err(conflict(
                format!(
                    "You already have {pending_total} support requests waiting for a decision."
                ),
                "Withdraw a request you no longer need, or wait for a decision.",
            ));
        }
        let in_flight_recent = quota
            .in_flight
            .iter()
            .filter(|entry| entry.reserved_at > check.window_start)
            .count();
        let daily_total = recent.saturating_add(in_flight_recent);
        if daily_total >= check.max_daily {
            return Err(conflict(
                format!(
                    "You have asked for support access {daily_total} times in the last 24 hours."
                ),
                "Use a grant you already hold, or ask again tomorrow.",
            ));
        }
        quota.in_flight.push(InFlightRequest {
            grant_id: grant_id.to_owned(),
            reserved_at: check.now,
        });
        match kv.put(QUOTAS, requester, expect, &quota) {
            Ok(_) => return Ok(()),
            Err(KvError::Mismatch { .. }) => {}
            Err(other) => return Err(other.into()),
        }
    }
}

/// Releases a previously reserved in-flight slot for `grant_id`, preserving concurrent reservations.
pub(crate) fn release_request_slot(
    kv: &DurableKv,
    requester: &str,
    grant_id: &str,
    max_attempts: usize,
) {
    for _ in 0..max_attempts {
        let Ok(Some(mut stored)) = kv.get::<RequesterQuota>(QUOTAS, requester) else {
            return;
        };
        let before = stored.value.in_flight.len();
        stored
            .value
            .in_flight
            .retain(|entry| entry.grant_id != grant_id);
        if stored.value.in_flight.len() == before {
            return;
        }
        match kv.put(
            QUOTAS,
            requester,
            Expect::Version(stored.version),
            &stored.value,
        ) {
            Ok(_) => return,
            Err(KvError::Mismatch { .. }) => {}
            Err(err) => {
                tracing::warn!(requester = %requester, grant = %grant_id, error = ?err, "support quota slot release failed");
                return;
            }
        }
    }
}

/// Drops grants, and their read tallies, that ended before `cutoff`. Open grants stay.
/// Continues past individual delete errors and returns the first failure, if any.
pub(crate) fn drop_grants_ended_before(
    kv: &DurableKv,
    cutoff: Timestamp,
    now: Timestamp,
) -> Result<(), ApiError> {
    let mut first_err: Option<ApiError> = None;
    for stored in all_grants(kv)?
        .iter()
        .filter(|stored| stored.record.is_finished(now) && stored.record.last_change() < cutoff)
    {
        let mut tally_failed = false;
        for what in stored.record.reads.keys() {
            if let Err(err) = kv.delete(READS, &read_key(&stored.key, what)) {
                tally_failed = true;
                if first_err.is_none() {
                    first_err = Some(err.into());
                }
            }
        }
        if !tally_failed {
            match kv.delete_if_version(GRANTS, &stored.key, stored.version) {
                Ok(_) => {}
                Err(err) if first_err.is_none() => first_err = Some(err.into()),
                Err(_) => {}
            }
        }
    }
    first_err.map_or(Ok(()), Err)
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

/// Writes `next` settings only when version still matches `seen`; returns `Ok(None)` on race.
pub(crate) fn try_put_settings(
    kv: &DurableKv,
    org_id: &str,
    seen: Option<u64>,
    next: &SupportSettings,
) -> Result<Option<u64>, ApiError> {
    let expect = seen.map_or(Expect::Absent, Expect::Version);
    match kv.put(SETTINGS, org_id, expect, next) {
        Ok(version) => Ok(Some(version)),
        Err(KvError::Mismatch { .. }) => Ok(None),
        Err(other) => Err(other.into()),
    }
}

pub(crate) fn put_settings(
    kv: &DurableKv,
    org_id: &str,
    seen: Option<u64>,
    next: &SupportSettings,
) -> Result<u64, ApiError> {
    try_put_settings(kv, org_id, seen, next)?.ok_or_else(raced)
}
