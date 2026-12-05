// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Per-organisation KEK cache slot. State and cached keys sit behind short-held locks; root
//! back end calls are serialised per (organisation, version) by a separate flight lock, so a
//! slow key for one version never blocks reads of the slot's state or other versions.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use jiff::Timestamp;

use grdr_ports::{KeyError, KeyFailure};

use crate::cipher::AesKey;
use crate::kek::{KekVersionRecord, KeyMode};

/// Whether an organisation's keys can be used right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgKeyState {
    Available,
    /// Refreshes fail but the cached KEK is still inside its hard lifetime.
    Degraded {
        since: Timestamp,
        failure: KeyFailure,
    },
    /// No usable KEK: ingest answers retry-after, detection pauses, data stays intact.
    /// `mode` names the root that failed; only a customer-managed refusal can lead to deletion.
    KeyUnavailable {
        since: Timestamp,
        failure: KeyFailure,
        mode: KeyMode,
    },
}

pub(crate) struct OrgSlot {
    state: Mutex<OrgKeyState>,
    keks: Mutex<BTreeMap<u32, CachedKek>>,
    flights: Mutex<HashMap<u32, Arc<Mutex<()>>>>,
}

pub(crate) struct CachedKek {
    pub(crate) key: AesKey,
    /// The persisted record this key was unwrapped from; a lookup with any other record for
    /// the same version is a miss, so a key never serves a record it did not come from.
    pub(crate) record: KekVersionRecord,
    pub(crate) refresh_at: Timestamp,
    pub(crate) expires_at: Timestamp,
    pub(crate) last_used: Timestamp,
}

impl OrgSlot {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(OrgKeyState::Available),
            keks: Mutex::new(BTreeMap::new()),
            flights: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn state(&self) -> Result<OrgKeyState, KeyError> {
        Ok(*lock(&self.state)?)
    }

    pub(crate) fn mark_available(&self) -> Result<(), KeyError> {
        *lock(&self.state)? = OrgKeyState::Available;
        Ok(())
    }

    /// Keeps the start of an ongoing outage so `since` measures the whole outage.
    pub(crate) fn mark_unavailable(
        &self,
        now: Timestamp,
        failure: KeyFailure,
        mode: KeyMode,
    ) -> Result<(), KeyError> {
        let mut state = lock(&self.state)?;
        *state = OrgKeyState::KeyUnavailable {
            since: since_of(*state, now),
            failure,
            mode,
        };
        Ok(())
    }

    /// A failed background refresh degrades an available slot; it never hides an outage
    /// that is already `KeyUnavailable`.
    pub(crate) fn mark_degraded(
        &self,
        now: Timestamp,
        failure: KeyFailure,
    ) -> Result<(), KeyError> {
        let mut state = lock(&self.state)?;
        if !matches!(*state, OrgKeyState::KeyUnavailable { .. }) {
            *state = OrgKeyState::Degraded {
                since: since_of(*state, now),
                failure,
            };
        }
        Ok(())
    }

    pub(crate) fn lookup(
        &self,
        record: &KekVersionRecord,
        now: Timestamp,
    ) -> Result<Option<AesKey>, KeyError> {
        let mut keks = lock(&self.keks)?;
        let Some(entry) = keks.get_mut(&record.version) else {
            return Ok(None);
        };
        if now >= entry.expires_at || !same_source(&entry.record, record) {
            return Ok(None);
        }
        entry.last_used = now;
        Ok(Some(entry.key.clone()))
    }

    pub(crate) fn insert(&self, entry: CachedKek) -> Result<(), KeyError> {
        lock(&self.keks)?.insert(entry.record.version, entry);
        Ok(())
    }

    /// Replaces a cached key only if it is still cached from the same record, so a refresh
    /// that finishes after an eviction never brings the key back.
    pub(crate) fn replace(&self, entry: CachedKek) -> Result<bool, KeyError> {
        let mut keks = lock(&self.keks)?;
        match keks.get_mut(&entry.record.version) {
            Some(current) if same_source(&current.record, &entry.record) => {
                *current = entry;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub(crate) fn clear(&self) -> Result<(), KeyError> {
        lock(&self.keks)?.clear();
        Ok(())
    }

    pub(crate) fn remove(&self, version: u32) -> Result<(), KeyError> {
        lock(&self.keks)?.remove(&version);
        Ok(())
    }

    pub(crate) fn remove_expired(&self, version: u32, now: Timestamp) -> Result<(), KeyError> {
        let mut keks = lock(&self.keks)?;
        if keks.get(&version).is_some_and(|e| now >= e.expires_at) {
            keks.remove(&version);
        }
        Ok(())
    }

    /// Single-flight lock for one version's root calls.
    pub(crate) fn flight(&self, version: u32) -> Result<Arc<Mutex<()>>, KeyError> {
        let mut flights = lock(&self.flights)?;
        Ok(Arc::clone(flights.entry(version).or_default()))
    }

    /// Drops entries past their hard lifetime (their keys are wiped on drop). A slot whose
    /// refreshes were failing becomes `KeyUnavailable` once its key expires.
    pub(crate) fn sweep(&self, now: Timestamp) -> Result<usize, KeyError> {
        let mut expired_mode = None;
        let mut removed = 0usize;
        lock(&self.keks)?.retain(|_, entry| {
            let keep = now < entry.expires_at;
            if !keep {
                expired_mode = Some(entry.record.mode);
                removed = removed.saturating_add(1);
            }
            keep
        });
        if let Some(mode) = expired_mode {
            let mut state = lock(&self.state)?;
            if let OrgKeyState::Degraded { since, failure } = *state {
                *state = OrgKeyState::KeyUnavailable {
                    since,
                    failure,
                    mode,
                };
            }
        }
        Ok(removed)
    }

    /// Records whose soft lifetime has passed.
    pub(crate) fn due(&self, now: Timestamp) -> Result<Vec<KekVersionRecord>, KeyError> {
        Ok(lock(&self.keks)?
            .values()
            .filter(|e| now >= e.refresh_at)
            .map(|e| e.record.clone())
            .collect())
    }

    /// `(last_used, version)` of every cached key, for the size bound.
    pub(crate) fn usage(&self) -> Result<Vec<(Timestamp, u32)>, KeyError> {
        Ok(lock(&self.keks)?
            .values()
            .map(|e| (e.last_used, e.record.version))
            .collect())
    }
}

fn same_source(cached: &KekVersionRecord, asked: &KekVersionRecord) -> bool {
    cached.mode == asked.mode && cached.wrapped == asked.wrapped
}

fn since_of(state: OrgKeyState, now: Timestamp) -> Timestamp {
    match state {
        OrgKeyState::Available => now,
        OrgKeyState::Degraded { since, .. } | OrgKeyState::KeyUnavailable { since, .. } => since,
    }
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>, KeyError> {
    m.lock()
        .map_err(|_| KeyError::unavailable("Key cache lock was poisoned.", "Restart the server."))
}
