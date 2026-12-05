// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Per-organisation KEK cache with soft and hard lifetimes and the `key-unavailable` state.
//! One unwrap per organisation runs at a time.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

use jiff::{SignedDuration, Timestamp};
use zeroize::Zeroizing;

use grdr_crypto::{AeadKey, domain_sha256_digest};
use grdr_ports::{Clock, KeyError, KeyFailure, KeyPort, OrgId};
use grdr_schema::limits::{RetryPolicy, ServerKeysLimits};

use crate::kek::{
    KEY_LEN, KekVersionRecord, KekWrappedSecret, KeyMode, generate_secret, kek_aad,
    unwrap_under_kek, wrap_under_kek,
};
use crate::retry::with_retry;

const JITTER_DOMAIN: &str = "grdr.keys.kek.refresh.v1";
const SECS_PER_DAY: i64 = 86_400;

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
    KeyUnavailable {
        since: Timestamp,
        failure: KeyFailure,
    },
}

pub struct KeyRing {
    operator: Arc<dyn KeyPort>,
    customer: Mutex<HashMap<OrgId, Arc<dyn KeyPort>>>,
    slots: Mutex<HashMap<OrgId, Arc<Mutex<OrgSlot>>>>,
    limits: ServerKeysLimits,
    retry: RetryPolicy,
    clock: Arc<dyn Clock>,
}

struct OrgSlot {
    state: OrgKeyState,
    keks: BTreeMap<u32, CachedKek>,
}

struct CachedKek {
    key: AeadKey,
    refresh_at: Timestamp,
    expires_at: Timestamp,
}

impl KeyRing {
    pub fn new(
        operator: Arc<dyn KeyPort>,
        limits: ServerKeysLimits,
        retry: RetryPolicy,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            operator,
            customer: Mutex::new(HashMap::new()),
            slots: Mutex::new(HashMap::new()),
            limits,
            retry,
            clock,
        }
    }

    /// Routes an organisation's customer-managed KEK versions to its own key.
    pub fn set_customer_key(&self, org: OrgId, port: Arc<dyn KeyPort>) -> Result<(), KeyError> {
        lock(&self.customer)?.insert(org, port);
        Ok(())
    }

    /// Mints and root-wraps a new KEK version; the caller persists the record.
    pub fn create_kek_version(
        &self,
        org: &OrgId,
        version: u32,
        mode: KeyMode,
    ) -> Result<KekVersionRecord, KeyError> {
        let port = self.port_for(org, mode)?;
        let secret = generate_secret()?;
        let wrapped = port.root_wrap(&kek_aad(org, version), secret.as_slice())?;
        let now = self.clock.now_timestamp();
        let slot = self.slot(org)?;
        let mut slot = lock(&slot)?;
        slot.keks
            .insert(version, self.cached(org, version, mode, &secret, now));
        slot.state = OrgKeyState::Available;
        Ok(KekVersionRecord {
            organisation_id: org.clone(),
            version,
            mode,
            wrapped,
            created_at: now,
        })
    }

    /// Wraps a data key, content key or other organisation secret under a KEK version.
    pub fn wrap_secret(
        &self,
        record: &KekVersionRecord,
        purpose: &str,
        secret: &[u8],
    ) -> Result<KekWrappedSecret, KeyError> {
        let kek = self.kek(record)?;
        wrap_under_kek(
            &kek,
            &record.organisation_id,
            record.version,
            purpose,
            secret,
        )
    }

    pub fn unwrap_secret(
        &self,
        record: &KekVersionRecord,
        wrapped: &KekWrappedSecret,
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        if wrapped.kek_version != record.version {
            return Err(KeyError::invalid(
                "Secret was wrapped under a different KEK version.",
                "Pass the KEK version record named by the wrapped secret.",
            ));
        }
        let kek = self.kek(record)?;
        unwrap_under_kek(&kek, &record.organisation_id, wrapped)
    }

    /// The unwrapped KEK for a version, from cache or through the root back end.
    pub fn kek(&self, record: &KekVersionRecord) -> Result<AeadKey, KeyError> {
        let org = &record.organisation_id;
        let slot = self.slot(org)?;
        let mut slot = lock(&slot)?;
        let now = self.clock.now_timestamp();
        if let Some(hit) = self.cached_or_refreshed(&mut slot, record, now) {
            return Ok(hit);
        }
        slot.keks.remove(&record.version);
        let port = self.port_for(org, record.mode)?;
        let aad = kek_aad(org, record.version);
        match with_retry(&self.retry, || port.root_unwrap(&aad, &record.wrapped)) {
            Ok(secret) => {
                let bytes = to_key_bytes(secret.expose())?;
                let entry = self.cached(org, record.version, record.mode, &bytes, now);
                let key = entry.key.clone();
                slot.keks.insert(record.version, entry);
                slot.state = OrgKeyState::Available;
                Ok(key)
            }
            Err(err) => {
                if affects_availability(err.failure) {
                    slot.state = OrgKeyState::KeyUnavailable {
                        since: since_of(slot.state, now),
                        failure: err.failure,
                    };
                }
                Err(err)
            }
        }
    }

    /// Drops cached KEKs at once (`kek.revoked`, `organisation.shredded`).
    pub fn evict(&self, org: &OrgId) -> Result<(), KeyError> {
        if let Some(slot) = lock(&self.slots)?.get(org) {
            lock(slot)?.keks.clear();
        }
        Ok(())
    }

    pub fn state(&self, org: &OrgId) -> Result<OrgKeyState, KeyError> {
        match lock(&self.slots)?.get(org) {
            Some(slot) => Ok(lock(slot)?.state),
            None => Ok(OrgKeyState::Available),
        }
    }

    /// True once a customer key has refused access for `revoked_to_deleting_days`, when the
    /// organisation moves to `deleting`.
    pub fn revocation_expired(&self, org: &OrgId) -> Result<bool, KeyError> {
        let OrgKeyState::KeyUnavailable {
            since,
            failure: KeyFailure::Denied,
        } = self.state(org)?
        else {
            return Ok(false);
        };
        let days = i64::from(self.limits.revoked_to_deleting_days);
        let deadline = add_secs(since, days.saturating_mul(SECS_PER_DAY));
        Ok(self.clock.now_timestamp() >= deadline)
    }

    fn cached_or_refreshed(
        &self,
        slot: &mut OrgSlot,
        record: &KekVersionRecord,
        now: Timestamp,
    ) -> Option<AeadKey> {
        let cached = slot.keks.get(&record.version)?;
        if now < cached.refresh_at {
            return Some(cached.key.clone());
        }
        if now >= cached.expires_at {
            return None;
        }
        let org = &record.organisation_id;
        let refreshed = self.port_for(org, record.mode).and_then(|port| {
            port.root_unwrap(&kek_aad(org, record.version), &record.wrapped)
                .and_then(|s| to_key_bytes(s.expose()))
        });
        match refreshed {
            Ok(bytes) => {
                let entry = self.cached(org, record.version, record.mode, &bytes, now);
                let key = entry.key.clone();
                slot.keks.insert(record.version, entry);
                slot.state = OrgKeyState::Available;
                Some(key)
            }
            Err(err) => {
                slot.state = OrgKeyState::Degraded {
                    since: since_of(slot.state, now),
                    failure: err.failure,
                };
                let backoff = i64::try_from(self.retry.max_backoff_ms / 1_000).unwrap_or(1);
                let entry = slot.keks.get_mut(&record.version)?;
                entry.refresh_at = add_secs(now, backoff.max(1)).min(entry.expires_at);
                Some(entry.key.clone())
            }
        }
    }

    fn cached(
        &self,
        org: &OrgId,
        version: u32,
        mode: KeyMode,
        bytes: &[u8; KEY_LEN],
        now: Timestamp,
    ) -> CachedKek {
        let (soft, hard) = self.lifetimes(org, version, mode);
        CachedKek {
            key: AeadKey::from_bytes(*bytes),
            refresh_at: add_secs(now, soft),
            expires_at: add_secs(now, hard),
        }
    }

    /// Soft and hard lifetimes in seconds; customer-managed refreshes spread over the
    /// configured window by a hash of organisation and version.
    fn lifetimes(&self, org: &OrgId, version: u32, mode: KeyMode) -> (i64, i64) {
        let l = &self.limits;
        let (soft, hard) = match mode {
            KeyMode::OperatorKms => (l.operator_soft_ttl_s, l.operator_hard_ttl_s),
            KeyMode::CustomerManaged => {
                let span = l
                    .customer_soft_ttl_max_s
                    .saturating_sub(l.customer_soft_ttl_min_s)
                    .saturating_add(1);
                let seed = format!("{}\0{version}", org.as_str());
                let digest = domain_sha256_digest(JITTER_DOMAIN, seed.as_bytes());
                let mut head = [0u8; 8];
                head.copy_from_slice(digest.get(..8).unwrap_or(&[0u8; 8]));
                let offset = u64::from_be_bytes(head).checked_rem(span).unwrap_or(0);
                (
                    l.customer_soft_ttl_min_s.saturating_add(offset),
                    l.customer_hard_ttl_s,
                )
            }
        };
        let to_i64 = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        (to_i64(soft), to_i64(hard))
    }

    fn port_for(&self, org: &OrgId, mode: KeyMode) -> Result<Arc<dyn KeyPort>, KeyError> {
        match mode {
            KeyMode::OperatorKms => Ok(Arc::clone(&self.operator)),
            KeyMode::CustomerManaged => lock(&self.customer)?.get(org).cloned().ok_or_else(|| {
                KeyError::invalid(
                    format!(
                        "Organisation {} has no customer-managed key configured.",
                        org.as_str()
                    ),
                    "Configure the organisation's key before using customer-managed mode.",
                )
            }),
        }
    }

    fn slot(&self, org: &OrgId) -> Result<Arc<Mutex<OrgSlot>>, KeyError> {
        let mut slots = lock(&self.slots)?;
        Ok(Arc::clone(slots.entry(org.clone()).or_insert_with(|| {
            Arc::new(Mutex::new(OrgSlot {
                state: OrgKeyState::Available,
                keks: BTreeMap::new(),
            }))
        })))
    }
}

fn affects_availability(failure: KeyFailure) -> bool {
    matches!(failure, KeyFailure::Unavailable | KeyFailure::Denied)
}

/// Keeps the start of an ongoing outage so `since` measures the whole outage.
fn since_of(state: OrgKeyState, now: Timestamp) -> Timestamp {
    match state {
        OrgKeyState::Available => now,
        OrgKeyState::Degraded { since, .. } | OrgKeyState::KeyUnavailable { since, .. } => since,
    }
}

fn to_key_bytes(secret: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, KeyError> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    if secret.len() != KEY_LEN {
        return Err(KeyError::integrity(
            "Unwrapped KEK has the wrong length.",
            "Check that the record holds a KEK version.",
        ));
    }
    out.copy_from_slice(secret);
    Ok(out)
}

fn add_secs(ts: Timestamp, secs: i64) -> Timestamp {
    ts.checked_add(SignedDuration::from_secs(secs))
        .unwrap_or(Timestamp::MAX)
}

fn lock<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>, KeyError> {
    m.lock()
        .map_err(|_| KeyError::unavailable("Key cache lock was poisoned.", "Restart the server."))
}
