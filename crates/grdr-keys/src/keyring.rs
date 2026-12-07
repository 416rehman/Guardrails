// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Per-organisation KEK cache with soft and hard lifetimes and the `key-unavailable` state.
//!
//! `KeyRing` blocks on root back end calls (network, retry back-off, the KMS call budget).
//! From async code call it through `tokio::task::spawn_blocking`. It serves the console
//! realm only: every call names the organisation context it acts for, and the Operator Plane
//! never constructs a `KeyRing` over tenant records (D-70).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use zeroize::Zeroizing;

use grdr_crypto::domain_sha256_digest;
use grdr_ports::{Clock, KeyError, KeyFailure, KeyPort, OrgId, SingleCtx};
use grdr_schema::limits::{RetryPolicy, ServerKeysLimits};

use crate::bucket::TokenBucket;
use crate::cipher::{AesKey, KEY_LEN};
use crate::kek::{
    KekVersionRecord, KekWrappedSecret, KeyMode, generate_kek, kek_binding, unwrap_under_kek,
    wrap_under_kek,
};
use crate::retry::with_retry;
use crate::slot::{CachedKek, OrgKeyState, OrgSlot, lock};

const JITTER_DOMAIN: &str = "grdr.keys.kek.refresh.v1";
const SECS_PER_DAY: i64 = 86_400;

/// Whether a root call still has to take a token from the KMS call budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Budget {
    Wait,
    Taken,
}

pub struct KeyRing {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    operator: Arc<dyn KeyPort>,
    customer: RwLock<HashMap<OrgId, Arc<dyn KeyPort>>>,
    slots: Mutex<HashMap<OrgId, Arc<OrgSlot>>>,
    pub(crate) limits: ServerKeysLimits,
    retry: RetryPolicy,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) bucket: TokenBucket,
}

impl KeyRing {
    pub fn new(
        operator: Arc<dyn KeyPort>,
        limits: ServerKeysLimits,
        retry: RetryPolicy,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let bucket = TokenBucket::new(limits.kms_calls_per_s, limits.kms_burst);
        Self {
            inner: Arc::new(Inner {
                operator,
                customer: RwLock::new(HashMap::new()),
                slots: Mutex::new(HashMap::new()),
                limits,
                retry,
                clock,
                bucket,
            }),
        }
    }

    /// Routes an organisation's customer-managed KEK versions to its own key. Keys unwrapped
    /// through a previous customer key are dropped at once.
    pub fn set_customer_key(&self, org: OrgId, port: Arc<dyn KeyPort>) -> Result<(), KeyError> {
        self.inner
            .customer
            .write()
            .map_err(|_| poisoned())?
            .insert(org.clone(), port);
        self.evict(&org)
    }

    /// Mints and root-wraps a new KEK version. Nothing is cached: the caller persists the
    /// record (`ON CONFLICT DO NOTHING`) and uses the row that won, so concurrent creators of
    /// one version never serve a key the database does not hold.
    pub fn create_kek_version(
        &self,
        ctx: &SingleCtx,
        version: u32,
        mode: KeyMode,
    ) -> Result<KekVersionRecord, KeyError> {
        let org = ctx.organisation_id();
        let port = self.inner.port_for(org, mode)?;
        let secret = generate_kek()?;
        self.inner.take_call_budget()?;
        let wrapped = port.root_wrap(&kek_binding(org, version), secret.expose())?;
        Ok(KekVersionRecord {
            organisation_id: org.clone(),
            version,
            mode,
            wrapped,
            created_at: self.inner.clock.now_timestamp(),
        })
    }

    /// Wraps a data key, content key or other organisation secret under a KEK version.
    pub fn wrap_secret(
        &self,
        ctx: &SingleCtx,
        record: &KekVersionRecord,
        purpose: &str,
        secret: &[u8],
    ) -> Result<KekWrappedSecret, KeyError> {
        let kek = self.inner.kek(ctx, record)?;
        wrap_under_kek(
            &kek,
            &record.organisation_id,
            record.version,
            purpose,
            secret,
        )
    }

    /// Opens a secret for the purpose the caller's slot holds; a blob wrapped for any other
    /// purpose fails with `Integrity`.
    pub fn unwrap_secret(
        &self,
        ctx: &SingleCtx,
        record: &KekVersionRecord,
        expected_purpose: &str,
        wrapped: &KekWrappedSecret,
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        if wrapped.kek_version != record.version {
            return Err(KeyError::invalid(
                "Secret was wrapped under a different KEK version.",
                "Pass the KEK version record named by the wrapped secret.",
            ));
        }
        let kek = self.inner.kek(ctx, record)?;
        unwrap_under_kek(&kek, &record.organisation_id, expected_purpose, wrapped)
    }

    /// Unwraps a KEK version into the cache ahead of use.
    pub fn load_kek(&self, ctx: &SingleCtx, record: &KekVersionRecord) -> Result<(), KeyError> {
        self.inner.kek(ctx, record).map(drop)
    }

    /// Drops cached KEKs at once (`kek.revoked`, `organisation.shredded`).
    pub fn evict(&self, org: &OrgId) -> Result<(), KeyError> {
        match self.inner.existing_slot(org)? {
            Some(slot) => slot.clear(),
            None => Ok(()),
        }
    }

    pub fn state(&self, org: &OrgId) -> Result<OrgKeyState, KeyError> {
        match self.inner.existing_slot(org)? {
            Some(slot) => slot.state(),
            None => Ok(OrgKeyState::Available),
        }
    }

    /// True once the organisation's customer-managed key has refused access for
    /// `revoked_to_deleting_days`, counted from `revoked_since`: the start of the refusal as
    /// the organisation lifecycle persisted it from the `since` of the first
    /// `KeyUnavailable { failure: Denied, mode: CustomerManaged }` it saw. Operator-side
    /// faults never count.
    pub fn revocation_expired(
        &self,
        org: &OrgId,
        revoked_since: Timestamp,
    ) -> Result<bool, KeyError> {
        let OrgKeyState::KeyUnavailable {
            failure: KeyFailure::Denied,
            mode: KeyMode::CustomerManaged,
            ..
        } = self.state(org)?
        else {
            return Ok(false);
        };
        let days = i64::from(self.inner.limits.revoked_to_deleting_days);
        let deadline = add_secs(revoked_since, days.saturating_mul(SECS_PER_DAY));
        Ok(self.inner.clock.now_timestamp() >= deadline)
    }
}

impl Inner {
    /// The unwrapped KEK for a version, from cache or through the root back end.
    pub(crate) fn kek(
        &self,
        ctx: &SingleCtx,
        record: &KekVersionRecord,
    ) -> Result<AesKey, KeyError> {
        let org = &record.organisation_id;
        if ctx.organisation_id() != org {
            return Err(KeyError::invalid(
                "KEK record belongs to another organisation than the request.",
                "Load the KEK record of the organisation being served.",
            ));
        }
        let slot = self.slot(org)?;
        if let Some(key) = slot.lookup(record, self.clock.now_timestamp())? {
            return Ok(key);
        }
        let flight = slot.flight(record.version)?;
        let _flight = lock(&flight)?;
        let now = self.clock.now_timestamp();
        if let Some(key) = slot.lookup(record, now)? {
            return Ok(key);
        }
        match self.unwrap_root(record, &self.retry, Budget::Wait) {
            Ok(key) => {
                slot.insert(self.cached(record, key.clone(), now))?;
                slot.mark_available()?;
                Ok(key)
            }
            Err(err) => {
                slot.remove_expired(record.version, now)?;
                if err.failure != KeyFailure::Integrity {
                    slot.mark_unavailable(now, err.failure, record.mode)?;
                }
                Err(err)
            }
        }
    }

    /// One background refresh: a single attempt, skipped when an on-demand unwrap of the
    /// same version is in flight or the call budget is spent; the next pass retries.
    pub(crate) fn refresh(
        &self,
        slot: &OrgSlot,
        record: &KekVersionRecord,
    ) -> Result<bool, KeyError> {
        let flight = slot.flight(record.version)?;
        let Ok(_flight) = flight.try_lock() else {
            return Ok(false);
        };
        if !self.bucket.try_take() {
            return Ok(false);
        }
        let once = RetryPolicy {
            max_attempts: 1,
            ..self.retry.clone()
        };
        let now = self.clock.now_timestamp();
        match self.unwrap_root(record, &once, Budget::Taken) {
            Ok(key) => {
                let replaced = slot.replace(self.cached(record, key, now))?;
                if replaced {
                    slot.mark_available()?;
                }
                Ok(replaced)
            }
            Err(err) => {
                slot.mark_degraded(now, err.failure)?;
                Ok(false)
            }
        }
    }

    fn unwrap_root(
        &self,
        record: &KekVersionRecord,
        retry: &RetryPolicy,
        budget: Budget,
    ) -> Result<AesKey, KeyError> {
        let org = &record.organisation_id;
        let port = self.port_for(org, record.mode)?;
        let binding = kek_binding(org, record.version);
        let mut budget = budget;
        let secret = with_retry(retry, || {
            match budget {
                Budget::Wait => self.take_call_budget()?,
                Budget::Taken => budget = Budget::Wait,
            }
            port.root_unwrap(&binding, &record.wrapped)
        })?;
        let bytes: &[u8; KEY_LEN] = secret.expose().try_into().map_err(|_| {
            KeyError::integrity(
                "Unwrapped KEK has the wrong length.",
                "Check that the record holds a KEK version.",
            )
        })?;
        Ok(AesKey::from_bytes(bytes))
    }

    pub(crate) fn take_call_budget(&self) -> Result<(), KeyError> {
        self.bucket
            .take(Duration::from_millis(self.limits.kms_request_timeout_ms))
    }

    fn cached(&self, record: &KekVersionRecord, key: AesKey, now: Timestamp) -> CachedKek {
        let (soft, hard) = self.lifetimes(&record.organisation_id, record.version, record.mode);
        CachedKek {
            key,
            record: record.clone(),
            refresh_at: add_secs(now, soft),
            expires_at: add_secs(now, hard),
            last_used: now,
        }
    }

    /// Soft and hard lifetimes in seconds. Both modes spread the soft lifetime over the
    /// configured window by a hash of organisation and version, so refreshes never align.
    fn lifetimes(&self, org: &OrgId, version: u32, mode: KeyMode) -> (i64, i64) {
        let l = &self.limits;
        let (min, max, hard) = match mode {
            KeyMode::OperatorKms => (
                l.operator_soft_ttl_min_s,
                l.operator_soft_ttl_max_s,
                l.operator_hard_ttl_s,
            ),
            KeyMode::CustomerManaged => (
                l.customer_soft_ttl_min_s,
                l.customer_soft_ttl_max_s,
                l.customer_hard_ttl_s,
            ),
        };
        let span = max.saturating_sub(min).saturating_add(1);
        let seed = format!("{}\0{version}", org.as_str());
        let digest = domain_sha256_digest(JITTER_DOMAIN, seed.as_bytes());
        let mut head = [0u8; 8];
        head.copy_from_slice(digest.get(..8).unwrap_or(&[0u8; 8]));
        let offset = u64::from_be_bytes(head).checked_rem(span).unwrap_or(0);
        let to_i64 = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        (to_i64(min.saturating_add(offset)), to_i64(hard))
    }

    fn port_for(&self, org: &OrgId, mode: KeyMode) -> Result<Arc<dyn KeyPort>, KeyError> {
        match mode {
            KeyMode::OperatorKms => Ok(Arc::clone(&self.operator)),
            KeyMode::CustomerManaged => self
                .customer
                .read()
                .map_err(|_| poisoned())?
                .get(org)
                .cloned()
                .ok_or_else(|| {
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

    fn slot(&self, org: &OrgId) -> Result<Arc<OrgSlot>, KeyError> {
        let mut slots = lock(&self.slots)?;
        Ok(Arc::clone(
            slots
                .entry(org.clone())
                .or_insert_with(|| Arc::new(OrgSlot::new())),
        ))
    }

    /// Clones the slot handle and releases the map lock before the caller touches the slot.
    fn existing_slot(&self, org: &OrgId) -> Result<Option<Arc<OrgSlot>>, KeyError> {
        Ok(lock(&self.slots)?.get(org).cloned())
    }

    pub(crate) fn all_slots(&self) -> Result<Vec<(OrgId, Arc<OrgSlot>)>, KeyError> {
        Ok(lock(&self.slots)?
            .iter()
            .map(|(org, slot)| (org.clone(), Arc::clone(slot)))
            .collect())
    }
}

pub(crate) fn add_secs(ts: Timestamp, secs: i64) -> Timestamp {
    ts.checked_add(SignedDuration::from_secs(secs))
        .unwrap_or(Timestamp::MAX)
}

fn poisoned() -> KeyError {
    KeyError::unavailable("Key ring lock was poisoned.", "Restart the server.")
}
