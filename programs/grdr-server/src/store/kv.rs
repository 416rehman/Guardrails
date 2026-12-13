// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Versioned, tenant-keyed records in the server's relational store (the same backend as
//! `StoreData`: SQLite embedded, Postgres in the HA and Distributed profiles).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use grdr_model::CodedError;
use grdr_model::error::{CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_ports::OperatorKvRepo;
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::persistence::EmbeddedStorage;

pub(crate) type ProcessMap = BTreeMap<(String, String), String>;
/// The records that decode, and how many did not.
pub type Decodable<T> = (Vec<(String, Versioned<T>)>, usize);

#[derive(Clone)]
enum KvBackend {
    Relational(Arc<EmbeddedStorage>),
    /// The operator realm's `operator_kv`, reached only through the operator's own store.
    Operator {
        repo: Arc<dyn OperatorKvRepo + Send + Sync>,
        jobs: Arc<grdr_jobs::SqliteJobJournal>,
    },
    Process {
        map: Arc<Mutex<ProcessMap>>,
        jobs: Arc<grdr_jobs::SqliteJobJournal>,
        token_uses: Arc<grdr_rel_sqlite::SqliteRelationalStore>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Versioned<T> {
    pub version: u64,
    pub value: T,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    Absent,
    Version(u64),
    Any,
}

#[derive(Debug)]
pub enum KvError {
    Storage(CodedError),
    Mismatch { current: Option<u64> },
}

#[derive(serde::Deserialize)]
struct VersionOnly {
    version: u64,
}

struct OperatorTokenUseRepo;

/// Handle to durable state. Every read goes to the shared store, so a replica never serves a
/// cached copy; `gate` serialises read-modify-write sequences inside one process.
#[derive(Clone)]
pub struct DurableKv {
    backend: KvBackend,
    gate: Arc<tokio::sync::Mutex<()>>,
    /// Makes writes in a namespace fail, to test what callers do when the store refuses a write.
    #[cfg(test)]
    failing: Arc<Mutex<Option<String>>>,
}

fn operator_token_use_unavailable() -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        "The one-time token ledger belongs to tenant storage and is unavailable on the operator realm.",
        "Call federation token endpoints through a console listener with tenant storage.",
    )
}

impl grdr_ports::TokenUseRepo for OperatorTokenUseRepo {
    fn consume_token_use(
        &self,
        _ctx: &grdr_ports::SingleCtx,
        _kind: grdr_ports::TokenUseKind,
        _jti: &str,
        _expires_at_secs: i64,
        _now_secs: i64,
    ) -> Result<grdr_ports::TokenConsumeOutcome, CodedError> {
        Err(operator_token_use_unavailable())
    }

    fn release_token_use(
        &self,
        _ctx: &grdr_ports::SingleCtx,
        _kind: grdr_ports::TokenUseKind,
        _jti: &str,
        _expires_at_secs: i64,
    ) -> Result<bool, CodedError> {
        Err(operator_token_use_unavailable())
    }

    fn record_token_revocations(
        &self,
        _ctx: &grdr_ports::SingleCtx,
        _revocations: &[(grdr_ports::TokenUseKind, &str, i64)],
    ) -> Result<(), CodedError> {
        Err(operator_token_use_unavailable())
    }

    fn is_token_use_active(
        &self,
        _ctx: &grdr_ports::SingleCtx,
        _kind: grdr_ports::TokenUseKind,
        _jti: &str,
        _now_secs: i64,
    ) -> Result<bool, CodedError> {
        Err(operator_token_use_unavailable())
    }

    fn prune_expired_token_uses(&self, _now_secs: i64) -> Result<u64, CodedError> {
        Err(operator_token_use_unavailable())
    }
}

impl DurableKv {
    /// The memory storage backend keeps records in this process only, by design.
    pub(crate) fn new(storage: Option<Arc<EmbeddedStorage>>) -> Result<Self, CodedError> {
        let backend = match storage {
            Some(store) => KvBackend::Relational(store),
            None => KvBackend::Process {
                map: Arc::new(Mutex::new(BTreeMap::new())),
                jobs: Arc::new(grdr_jobs::SqliteJobJournal::open_in_memory()?),
                token_uses: Arc::new(grdr_rel_sqlite::SqliteRelationalStore::open_in_memory()?),
            },
        };
        Ok(Self {
            backend,
            gate: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            failing: Arc::new(Mutex::new(None)),
        })
    }

    /// Operator-realm records in `repo`, which no tenant store can reach.
    pub(crate) fn new_operator(
        repo: Arc<dyn OperatorKvRepo + Send + Sync>,
        jobs: Arc<grdr_jobs::SqliteJobJournal>,
    ) -> Self {
        Self {
            backend: KvBackend::Operator { repo, jobs },
            gate: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            failing: Arc::new(Mutex::new(None)),
        }
    }

    /// An operator store beside a directory held in memory.
    #[cfg(test)]
    pub(crate) fn operator_in_memory() -> Result<Self, CodedError> {
        let directory = super::organisation::OrganisationDirectory::open_embedded(None)?;
        Ok(Self::new_operator(
            Arc::new(directory),
            Arc::new(grdr_jobs::SqliteJobJournal::open_in_memory()?),
        ))
    }

    #[cfg(test)]
    pub(crate) fn fail_writes_in(&self, namespace: Option<&str>) {
        if let Ok(mut failing) = self.failing.lock() {
            *failing = namespace.map(str::to_owned);
        }
    }

    #[cfg(test)]
    fn reject_failing_write(&self, namespace: &str) -> Result<(), KvError> {
        if self
            .failing
            .lock()
            .is_ok_and(|failing| failing.as_deref() == Some(namespace))
        {
            return Err(io_err(format!(
                "test store refuses writes to `{namespace}`"
            )));
        }
        Ok(())
    }

    pub(crate) fn jobs_journal(&self) -> &(dyn grdr_ports::JobPort + Send + Sync) {
        match &self.backend {
            KvBackend::Relational(store) => store.jobs(),
            KvBackend::Operator { jobs, .. } | KvBackend::Process { jobs, .. } => jobs.as_ref(),
        }
    }

    pub(crate) fn token_use_repo(&self) -> Arc<dyn grdr_ports::TokenUseRepo + Send + Sync> {
        match &self.backend {
            KvBackend::Relational(store) => store.token_use_repo(),
            KvBackend::Operator { .. } => Arc::new(OperatorTokenUseRepo),
            KvBackend::Process { token_uses, .. } => {
                Arc::clone(token_uses) as Arc<dyn grdr_ports::TokenUseRepo + Send + Sync>
            }
        }
    }

    pub(crate) fn jobs_port(&self) -> Arc<dyn grdr_ports::JobPort + Send + Sync> {
        match &self.backend {
            KvBackend::Relational(store) => store.jobs_port(),
            KvBackend::Operator { jobs, .. } | KvBackend::Process { jobs, .. } => {
                Arc::clone(jobs) as Arc<dyn grdr_ports::JobPort + Send + Sync>
            }
        }
    }

    pub async fn lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.gate.lock().await
    }

    pub(crate) fn process_map_weak(&self) -> Option<std::sync::Weak<Mutex<ProcessMap>>> {
        match &self.backend {
            KvBackend::Process { map, .. } => Some(Arc::downgrade(map)),
            _ => None,
        }
    }

    pub fn get<T: DeserializeOwned>(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Option<Versioned<T>>, KvError> {
        self.get_raw(namespace, key)?
            .map(|raw| decode(namespace, key, &raw))
            .transpose()
    }

    pub fn list<T: DeserializeOwned>(
        &self,
        namespace: &str,
        key_prefix: &str,
    ) -> Result<Vec<(String, Versioned<T>)>, KvError> {
        self.list_raw(namespace, key_prefix)?
            .into_iter()
            .map(|(key, raw)| decode(namespace, &key, &raw).map(|v| (key, v)))
            .collect()
    }

    /// Like `list`, but skips records that no longer decode and returns how many it skipped.
    pub fn list_decodable<T: DeserializeOwned>(
        &self,
        namespace: &str,
        key_prefix: &str,
    ) -> Result<Decodable<T>, KvError> {
        let rows = self.list_raw(namespace, key_prefix)?;
        let total = rows.len();
        let decoded: Vec<_> = rows
            .into_iter()
            .filter_map(|(key, raw)| decode(namespace, &key, &raw).ok().map(|v| (key, v)))
            .collect();
        let skipped = total.saturating_sub(decoded.len());
        Ok((decoded, skipped))
    }

    fn list_raw(
        &self,
        namespace: &str,
        key_prefix: &str,
    ) -> Result<Vec<(String, String)>, KvError> {
        let rows = match &self.backend {
            KvBackend::Relational(store) => store.kv_list(namespace).map_err(KvError::Storage)?,
            KvBackend::Operator { repo, .. } => {
                repo.list_operator_kv(namespace).map_err(KvError::Storage)?
            }
            KvBackend::Process { map, .. } => {
                let guard = lock_process(map)?;
                guard
                    .iter()
                    .filter(|((ns, _), _)| ns == namespace)
                    .map(|((_, k), v)| (k.clone(), v.clone()))
                    .collect()
            }
        };
        Ok(rows
            .into_iter()
            .filter(|(key, _)| key.starts_with(key_prefix))
            .collect())
    }

    /// Writes `value` when `expect` still holds. The write itself is conditional in the store, so
    /// two writers on any replica cannot both win: the loser gets `Mismatch`, or, for
    /// `Expect::Any`, re-reads and tries again.
    pub fn put<T: Serialize>(
        &self,
        namespace: &str,
        key: &str,
        expect: Expect,
        value: &T,
    ) -> Result<u64, KvError> {
        loop {
            let previous = self.get_raw(namespace, key)?;
            let current = previous
                .as_deref()
                .map(|raw| decode_version(namespace, key, raw))
                .transpose()?;
            match (expect, current) {
                (Expect::Any, _) | (Expect::Absent, None) => {}
                (Expect::Version(want), Some(have)) if want == have => {}
                (_, current) => return Err(KvError::Mismatch { current }),
            }
            let next = current.map_or(1, |v| v.saturating_add(1));
            let raw = serde_json::to_string(&Versioned {
                version: next,
                value,
            })
            .map_err(|e| io_err(format!("encode `{namespace}/{key}`: {e}")))?;
            if self.put_raw_if(namespace, key, previous.as_deref(), &raw)? {
                return Ok(next);
            }
            if expect != Expect::Any {
                let now = self
                    .get_raw(namespace, key)?
                    .map(|raw| decode_version(namespace, key, &raw))
                    .transpose()?;
                return Err(KvError::Mismatch { current: now });
            }
        }
    }

    /// Applies `change` to the stored value (or `T::default()`), retrying until its conditional
    /// write wins, and returns the stored result. Use it for counters shared across replicas.
    pub fn update<T, F>(&self, namespace: &str, key: &str, change: F) -> Result<T, KvError>
    where
        T: Serialize + DeserializeOwned + Default + Clone,
        F: Fn(T) -> T,
    {
        loop {
            let found = self.get::<T>(namespace, key)?;
            let (expect, base) = match found {
                Some(v) => (Expect::Version(v.version), v.value),
                None => (Expect::Absent, T::default()),
            };
            let next = change(base);
            match self.put(namespace, key, expect, &next) {
                Ok(_) => return Ok(next),
                Err(KvError::Mismatch { .. }) => {}
                Err(other) => return Err(other),
            }
        }
    }

    /// Writes an append-only record under a fresh key from any replica, leader or standby; the
    /// key must not exist yet.
    pub(crate) fn append<T: Serialize>(
        &self,
        namespace: &str,
        key: &str,
        value: &T,
    ) -> Result<(), KvError> {
        #[cfg(test)]
        self.reject_failing_write(namespace)?;
        let raw = serde_json::to_string(&Versioned { version: 1, value })
            .map_err(|e| io_err(format!("encode `{namespace}/{key}`: {e}")))?;
        let inserted = match &self.backend {
            KvBackend::Relational(store) => store
                .kv_insert(namespace, key, &raw)
                .map_err(KvError::Storage)?,
            KvBackend::Operator { repo, .. } => repo
                .put_operator_kv_if_unchanged(namespace, key, None, &raw)
                .map_err(KvError::Storage)?,
            KvBackend::Process { map, .. } => {
                let mut guard = lock_process(map)?;
                let slot = (namespace.to_owned(), key.to_owned());
                match guard.entry(slot) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(raw);
                        true
                    }
                    std::collections::btree_map::Entry::Occupied(_) => false,
                }
            }
        };
        if inserted {
            Ok(())
        } else {
            Err(KvError::Mismatch { current: Some(1) })
        }
    }

    pub fn delete(&self, namespace: &str, key: &str) -> Result<(), KvError> {
        #[cfg(test)]
        self.reject_failing_write(namespace)?;
        match &self.backend {
            KvBackend::Relational(store) => {
                store.kv_delete(namespace, key).map_err(KvError::Storage)
            }
            KvBackend::Operator { repo, .. } => repo
                .delete_operator_kv(namespace, key)
                .map_err(KvError::Storage),
            KvBackend::Process { map, .. } => {
                lock_process(map)?.remove(&(namespace.to_owned(), key.to_owned()));
                Ok(())
            }
        }
    }

    /// Deletes an operator-realm record only while its version still equals `expected_version`.
    pub(crate) fn delete_if_version(
        &self,
        namespace: &str,
        key: &str,
        expected_version: u64,
    ) -> Result<bool, KvError> {
        #[cfg(test)]
        self.reject_failing_write(namespace)?;
        let Some(raw) = self.get_raw(namespace, key)? else {
            return Ok(false);
        };
        if decode_version(namespace, key, &raw)? != expected_version {
            return Ok(false);
        }
        self.delete_raw_if(namespace, key, &raw)
    }

    pub(crate) fn replace_if_unchanged<T: Serialize + DeserializeOwned + PartialEq>(
        &self,
        namespace: &str,
        key: &str,
        previous: &Versioned<T>,
        value: T,
    ) -> Result<bool, KvError> {
        let Some(raw) = self.get_raw(namespace, key)? else {
            return Ok(false);
        };
        if &decode(namespace, key, &raw)? != previous {
            return Ok(false);
        }
        let next = serde_json::to_string(&Versioned {
            version: previous.version.saturating_add(1),
            value,
        })
        .map_err(|e| io_err(format!("encode `{namespace}/{key}`: {e}")))?;
        self.put_raw_if(namespace, key, Some(&raw), &next)
    }

    fn get_raw(&self, namespace: &str, key: &str) -> Result<Option<String>, KvError> {
        match &self.backend {
            KvBackend::Relational(store) => store.kv_get(namespace, key).map_err(KvError::Storage),
            KvBackend::Operator { repo, .. } => repo
                .get_operator_kv(namespace, key)
                .map_err(KvError::Storage),
            KvBackend::Process { map, .. } => Ok(lock_process(map)?
                .get(&(namespace.to_owned(), key.to_owned()))
                .cloned()),
        }
    }

    fn put_raw_if(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        raw: &str,
    ) -> Result<bool, KvError> {
        #[cfg(test)]
        self.reject_failing_write(namespace)?;
        match &self.backend {
            KvBackend::Relational(store) => store
                .kv_put_if_unchanged(namespace, key, expected, raw)
                .map_err(KvError::Storage),
            KvBackend::Operator { repo, .. } => repo
                .put_operator_kv_if_unchanged(namespace, key, expected, raw)
                .map_err(KvError::Storage),
            KvBackend::Process { map, .. } => {
                let mut guard = lock_process(map)?;
                let slot = (namespace.to_owned(), key.to_owned());
                if guard.get(&slot).map(String::as_str) != expected {
                    return Ok(false);
                }
                guard.insert(slot, raw.to_owned());
                Ok(true)
            }
        }
    }

    fn delete_raw_if(&self, namespace: &str, key: &str, expected: &str) -> Result<bool, KvError> {
        #[cfg(test)]
        self.reject_failing_write(namespace)?;
        match &self.backend {
            KvBackend::Operator { repo, .. } => repo
                .delete_operator_kv_if_unchanged(namespace, key, expected)
                .map_err(KvError::Storage),
            KvBackend::Relational(_) => Err(io_err(format!(
                "delete_if_version is only supported for operator KV (`{namespace}/{key}`)"
            ))),
            KvBackend::Process { map, .. } => {
                let mut guard = lock_process(map)?;
                let slot = (namespace.to_owned(), key.to_owned());
                if guard.get(&slot).map(String::as_str) != Some(expected) {
                    return Ok(false);
                }
                guard.remove(&slot);
                Ok(true)
            }
        }
    }
}

impl From<KvError> for crate::connect_error::ApiError {
    fn from(err: KvError) -> Self {
        match err {
            KvError::Storage(coded) => Self::from_coded(coded),
            KvError::Mismatch { current } => etag_mismatch(&format!(
                "The resource changed since it was read (current version {}).",
                current.map_or_else(|| "none".to_owned(), |v| v.to_string())
            )),
        }
    }
}

/// AIP-154 `ETAG_MISMATCH`: the caller's precondition no longer holds.
pub(crate) fn etag_mismatch(message: &str) -> crate::connect_error::ApiError {
    use crate::connect_error::{ApiError, ApiErrorInner, ConnectCode};
    ApiError::new(ApiErrorInner {
        code: ConnectCode::Aborted,
        grdr_code: grdr_model::error::CODE_CONFLICT.into(),
        reason: "ETAG_MISMATCH".into(),
        class: grdr_proto::common::ErrorClass::Conflict,
        message: message.into(),
        fix: "Re-read the resource and retry with its current etag.".into(),
        metadata: BTreeMap::new(),
    })
}

fn lock_process(map: &Mutex<ProcessMap>) -> Result<std::sync::MutexGuard<'_, ProcessMap>, KvError> {
    map.lock()
        .map_err(|_| io_err("process KV mutex poisoned".into()))
}

fn io_err(message: String) -> KvError {
    KvError::Storage(CodedError::new(
        CODE_STORE_IO,
        message,
        "Inspect the relational store and restart the server.",
    ))
}

fn decode<T: DeserializeOwned>(
    namespace: &str,
    key: &str,
    raw: &str,
) -> Result<Versioned<T>, KvError> {
    serde_json::from_str(raw).map_err(|e| {
        KvError::Storage(CodedError::new(
            CODE_STORE_CORRUPT,
            format!("Corrupt durable record `{namespace}/{key}`: {e}"),
            "Inspect relational database state.",
        ))
    })
}

fn decode_version(namespace: &str, key: &str, raw: &str) -> Result<u64, KvError> {
    serde_json::from_str::<VersionOnly>(raw)
        .map(|v| v.version)
        .map_err(|e| {
            KvError::Storage(CodedError::new(
                CODE_STORE_CORRUPT,
                format!("Corrupt durable record `{namespace}/{key}`: {e}"),
                "Inspect relational database state.",
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_updates_on_the_process_backend_never_lose_a_count() {
        let kv = DurableKv::new(None).unwrap();
        count_in_parallel(&kv);
    }

    #[test]
    fn concurrent_updates_on_the_relational_backend_never_lose_a_count() {
        let dir =
            std::env::temp_dir().join(format!("grdr-kv-race-{}", uuid::Uuid::now_v7().simple()));
        let state =
            crate::store::AppState::init(crate::store::StorageBackend::Disk(dir.clone()), false)
                .unwrap();
        count_in_parallel(&state.kv);
        drop(state);
        std::fs::remove_dir_all(dir).ok();
    }

    fn count_in_parallel(kv: &DurableKv) {
        const WRITERS: u64 = 4;
        const BUMPS: u64 = 40;
        let handles: Vec<_> = (0..WRITERS)
            .map(|_| {
                let kv = kv.clone();
                std::thread::spawn(move || {
                    for _ in 0..BUMPS {
                        kv.update::<u64, _>("race", "counter", |n| n + 1).unwrap();
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        let total: Versioned<u64> = kv.get("race", "counter").unwrap().unwrap();
        assert_eq!(total.value, WRITERS * BUMPS);
        assert_eq!(total.version, WRITERS * BUMPS);
    }

    #[test]
    fn versions_guard_writes_and_lists_are_prefix_scoped() {
        let kv = DurableKv::new(None).unwrap();
        assert_eq!(kv.put("ns", "t1/a", Expect::Absent, &"x").unwrap(), 1);
        assert!(matches!(
            kv.put("ns", "t1/a", Expect::Absent, &"y"),
            Err(KvError::Mismatch { current: Some(1) })
        ));
        assert_eq!(kv.put("ns", "t1/a", Expect::Version(1), &"y").unwrap(), 2);
        assert!(matches!(
            kv.put("ns", "t1/a", Expect::Version(1), &"z"),
            Err(KvError::Mismatch { current: Some(2) })
        ));
        kv.put("ns", "t2/a", Expect::Any, &"other").unwrap();
        let t1: Vec<(String, Versioned<String>)> = kv.list("ns", "t1/").unwrap();
        assert_eq!(t1.len(), 1);
        assert_eq!(t1[0].1.value, "y");
        kv.delete("ns", "t1/a").unwrap();
        assert!(kv.get::<String>("ns", "t1/a").unwrap().is_none());
    }
}
