// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Versioned, tenant-keyed records in the server's relational store (the same backend as
//! `StoreData`: SQLite embedded, Postgres in the HA and Distributed profiles).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use grdr_model::CodedError;
use grdr_model::error::{CODE_POLICY_DENIED, CODE_STORE_CORRUPT, CODE_STORE_IO};
use grdr_ports::OperatorKvRepo;
use grdr_ports::OrgId;
use grdr_ports::operator_namespaces::is_operator_only_namespace;
use serde::Serialize;
use serde::de::DeserializeOwned;

#[path = "kv_operator_tokens.rs"]
mod operator_tokens;

use super::persistence::EmbeddedStorage;
use operator_tokens::OperatorTokenUseRepo;

pub(crate) type ProcessMap = BTreeMap<(String, String, String), String>;
/// The records that decode, and how many did not.
pub type Decodable<T> = (Vec<(String, Versioned<T>)>, usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KvRealm {
    Tenant,
    Operator,
}

#[derive(Clone, Copy)]
enum KvScope<'a> {
    Default,
    Org(&'a OrgId),
}

/// Org-scoped view over tenant KV rows isolated by `organisation_id`.
#[derive(Clone, Copy)]
pub struct TenantKvView<'a> {
    kv: &'a DurableKv,
    org: &'a OrgId,
}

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
        #[cfg(test)]
        clock: Arc<Mutex<Option<jiff::Timestamp>>>,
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

/// A record as stored, before it is decoded.
pub struct RawRecord {
    pub key: String,
    raw: String,
}

#[derive(serde::Deserialize)]
struct VersionOnly {
    version: u64,
}

/// Handle to durable state. Every read goes to the shared store, so a replica never serves a
/// cached copy; `gate` serialises read-modify-write sequences inside one process.
#[derive(Clone)]
pub struct DurableKv {
    backend: KvBackend,
    realm: KvRealm,
    gate: Arc<tokio::sync::Mutex<()>>,
    /// Makes writes in a namespace fail, to test what callers do when the store refuses a write.
    #[cfg(test)]
    failing: Arc<Mutex<Option<String>>>,
}

impl DurableKv {
    /// The memory storage backend keeps records in this process only, by design.
    pub(crate) fn new(storage: Option<Arc<EmbeddedStorage>>) -> Result<Self, CodedError> {
        Self::with_realm(storage, KvRealm::Tenant)
    }

    #[cfg(test)]
    pub(crate) fn new_operator(storage: Option<Arc<EmbeddedStorage>>) -> Result<Self, CodedError> {
        Self::with_realm(storage, KvRealm::Operator)
    }

    /// Operator-realm records in `repo`, which no tenant store can reach.
    pub(crate) fn for_operator_directory(
        repo: Arc<dyn OperatorKvRepo + Send + Sync>,
        jobs: Arc<grdr_jobs::SqliteJobJournal>,
    ) -> Self {
        Self {
            backend: KvBackend::Operator { repo, jobs },
            realm: KvRealm::Operator,
            gate: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            failing: Arc::new(Mutex::new(None)),
        }
    }

    /// An operator store beside a directory held in memory.
    #[cfg(test)]
    pub(crate) fn operator_in_memory() -> Result<Self, CodedError> {
        let directory = super::organisation::OrganisationDirectory::open_embedded(None)?;
        Ok(Self::for_operator_directory(
            Arc::new(directory),
            Arc::new(grdr_jobs::SqliteJobJournal::open_in_memory()?),
        ))
    }

    fn with_realm(
        storage: Option<Arc<EmbeddedStorage>>,
        realm: KvRealm,
    ) -> Result<Self, CodedError> {
        let backend = match storage {
            Some(store) => KvBackend::Relational(store),
            None => KvBackend::Process {
                map: Arc::new(Mutex::new(BTreeMap::new())),
                jobs: Arc::new(grdr_jobs::SqliteJobJournal::open_in_memory()?),
                #[cfg(test)]
                clock: Arc::new(Mutex::new(None)),
                token_uses: Arc::new(grdr_rel_sqlite::SqliteRelationalStore::open_in_memory()?),
            },
        };
        Ok(Self {
            backend,
            realm,
            gate: Arc::new(tokio::sync::Mutex::new(())),
            #[cfg(test)]
            failing: Arc::new(Mutex::new(None)),
        })
    }

    /// The tenant realm never reaches an operator-only namespace (`D-70`), whatever the caller
    /// asks for; the operator realm keeps its own table.
    fn admit(&self, namespace: &str) -> Result<(), KvError> {
        if self.realm == KvRealm::Tenant && is_operator_only_namespace(namespace) {
            tracing::error!(
                namespace,
                "tenant KV access to an operator-only namespace refused"
            );
            return Err(KvError::Storage(CodedError::new(
                CODE_POLICY_DENIED,
                format!("Namespace `{namespace}` belongs to the operator realm."),
                "Read and write operator state through the operator plane.",
            )));
        }
        Ok(())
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

    /// Current UTC time from a shared relational database clock, or `None` when the store is
    /// local and shares this process's clock.
    pub(crate) fn trusted_clock(&self) -> Result<Option<jiff::Timestamp>, KvError> {
        match &self.backend {
            KvBackend::Relational(store) => {
                let Some(ms) = store.trusted_clock_ms().map_err(KvError::Storage)? else {
                    return Ok(None);
                };
                jiff::Timestamp::from_millisecond(ms)
                    .map(Some)
                    .map_err(|err| io_err(format!("invalid relational clock timestamp: {err}")))
            }
            KvBackend::Operator { .. } => Ok(None),
            KvBackend::Process {
                #[cfg(test)]
                clock,
                ..
            } => {
                #[cfg(test)]
                {
                    Ok(*clock
                        .lock()
                        .map_err(|_| io_err("process clock mutex poisoned".into()))?)
                }
                #[cfg(not(test))]
                Ok(None)
            }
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

    #[cfg(test)]
    pub(crate) fn set_trusted_clock_for_test(&self, now: Option<jiff::Timestamp>) {
        if let KvBackend::Process { clock, .. } = &self.backend
            && let Ok(mut guard) = clock.lock()
        {
            *guard = now;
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

    pub(crate) fn for_org<'a>(&'a self, org: &'a OrgId) -> Result<TenantKvView<'a>, KvError> {
        if self.realm != KvRealm::Tenant {
            return Err(KvError::Storage(CodedError::new(
                CODE_POLICY_DENIED,
                "Operator KV cannot be scoped to a tenant organisation.",
                "Access tenant-scoped state through the Console tenant KV store.",
            )));
        }
        Ok(TenantKvView { kv: self, org })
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
        self.get_in(KvScope::Default, namespace, key)
    }

    fn get_in<T: DeserializeOwned>(
        &self,
        scope: KvScope<'_>,
        namespace: &str,
        key: &str,
    ) -> Result<Option<Versioned<T>>, KvError> {
        self.get_raw_in(scope, namespace, key)?
            .map(|raw| decode(namespace, key, &raw))
            .transpose()
    }

    pub fn list<T: DeserializeOwned>(
        &self,
        namespace: &str,
        key_prefix: &str,
    ) -> Result<Vec<(String, Versioned<T>)>, KvError> {
        self.list_in(KvScope::Default, namespace, key_prefix)
    }

    fn list_in<T: DeserializeOwned>(
        &self,
        scope: KvScope<'_>,
        namespace: &str,
        key_prefix: &str,
    ) -> Result<Vec<(String, Versioned<T>)>, KvError> {
        self.list_raw_in(scope, namespace, key_prefix)?
            .into_iter()
            .map(|(key, raw)| decode(namespace, &key, &raw).map(|v| (key, v)))
            .collect()
    }

    /// Every record under `key_prefix` as stored, so a caller can compare a record's fingerprint
    /// with one it already decoded before paying for decoding it again.
    pub fn list_records(
        &self,
        namespace: &str,
        key_prefix: &str,
    ) -> Result<Vec<RawRecord>, KvError> {
        Ok(self
            .list_raw(namespace, key_prefix)?
            .into_iter()
            .map(|(key, raw)| RawRecord { key, raw })
            .collect())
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

    fn list_raw_in(
        &self,
        scope: KvScope<'_>,
        namespace: &str,
        key_prefix: &str,
    ) -> Result<Vec<(String, String)>, KvError> {
        self.admit(namespace)?;
        let rows = match (&self.backend, self.realm, scope) {
            (KvBackend::Relational(store), KvRealm::Tenant, KvScope::Default) => {
                store.kv_list(namespace).map_err(KvError::Storage)?
            }
            (KvBackend::Relational(store), KvRealm::Tenant, KvScope::Org(org)) => store
                .kv_list_for_org(org, namespace)
                .map_err(KvError::Storage)?,
            (KvBackend::Relational(store), KvRealm::Operator, _) => store
                .operator_kv_list(namespace)
                .map_err(KvError::Storage)?,
            (KvBackend::Operator { repo, .. }, _, _) => {
                repo.list_operator_kv(namespace).map_err(KvError::Storage)?
            }
            (KvBackend::Process { map, .. }, _, _) => {
                let target_org = scope.process_org();
                let guard = lock_process(map)?;
                guard
                    .iter()
                    .filter(|((org, ns, _), _)| org == target_org && ns == namespace)
                    .map(|((_, _, k), v)| (k.clone(), v.clone()))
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
        self.put_in(KvScope::Default, namespace, key, expect, value)
    }

    fn put_in<T: Serialize>(
        &self,
        scope: KvScope<'_>,
        namespace: &str,
        key: &str,
        expect: Expect,
        value: &T,
    ) -> Result<u64, KvError> {
        loop {
            let previous = self.get_raw_in(scope, namespace, key)?;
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
            if self.put_raw_if_in(scope, namespace, key, previous.as_deref(), &raw)? {
                return Ok(next);
            }
            if expect != Expect::Any {
                let now = self
                    .get_raw_in(scope, namespace, key)?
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
        self.admit(namespace)?;
        #[cfg(test)]
        self.reject_failing_write(namespace)?;
        let raw = serde_json::to_string(&Versioned { version: 1, value })
            .map_err(|e| io_err(format!("encode `{namespace}/{key}`: {e}")))?;
        let inserted = match (&self.backend, self.realm) {
            (KvBackend::Relational(store), KvRealm::Tenant) => store
                .kv_insert(namespace, key, &raw)
                .map_err(KvError::Storage)?,
            (KvBackend::Relational(store), KvRealm::Operator) => store
                .operator_kv_put_if_unchanged(namespace, key, None, &raw)
                .map_err(KvError::Storage)?,
            (KvBackend::Operator { repo, .. }, _) => repo
                .put_operator_kv_if_unchanged(namespace, key, None, &raw)
                .map_err(KvError::Storage)?,
            (KvBackend::Process { map, .. }, _) => {
                let mut guard = lock_process(map)?;
                let slot = (String::new(), namespace.to_owned(), key.to_owned());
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
        self.delete_in(KvScope::Default, namespace, key)
    }

    fn delete_in(&self, scope: KvScope<'_>, namespace: &str, key: &str) -> Result<(), KvError> {
        self.admit(namespace)?;
        #[cfg(test)]
        self.reject_failing_write(namespace)?;
        match (&self.backend, self.realm, scope) {
            (KvBackend::Relational(store), KvRealm::Tenant, KvScope::Default) => {
                store.kv_delete(namespace, key).map_err(KvError::Storage)
            }
            (KvBackend::Relational(store), KvRealm::Tenant, KvScope::Org(org)) => store
                .kv_delete_for_org(org, namespace, key)
                .map_err(KvError::Storage),
            (KvBackend::Relational(store), KvRealm::Operator, _) => store
                .operator_kv_delete(namespace, key)
                .map_err(KvError::Storage),
            (KvBackend::Operator { repo, .. }, _, _) => repo
                .delete_operator_kv(namespace, key)
                .map_err(KvError::Storage),
            (KvBackend::Process { map, .. }, _, _) => {
                lock_process(map)?.remove(&(
                    scope.process_org().to_owned(),
                    namespace.to_owned(),
                    key.to_owned(),
                ));
                Ok(())
            }
        }
    }

    /// Deletes the entry only while it is still at `version`. Returns whether it was deleted, so
    /// a record another writer changed since it was read is left in place.
    pub fn delete_if_version(
        &self,
        namespace: &str,
        key: &str,
        version: u64,
    ) -> Result<bool, KvError> {
        #[cfg(test)]
        self.reject_failing_write(namespace)?;
        let Some(raw) = self.get_raw(namespace, key)? else {
            return Ok(false);
        };
        if decode_version(namespace, key, &raw)? != version {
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

    fn list_raw(
        &self,
        namespace: &str,
        key_prefix: &str,
    ) -> Result<Vec<(String, String)>, KvError> {
        self.list_raw_in(KvScope::Default, namespace, key_prefix)
    }

    fn get_raw(&self, namespace: &str, key: &str) -> Result<Option<String>, KvError> {
        self.get_raw_in(KvScope::Default, namespace, key)
    }

    fn get_raw_in(
        &self,
        scope: KvScope<'_>,
        namespace: &str,
        key: &str,
    ) -> Result<Option<String>, KvError> {
        self.admit(namespace)?;
        match (&self.backend, self.realm, scope) {
            (KvBackend::Relational(store), KvRealm::Tenant, KvScope::Default) => {
                store.kv_get(namespace, key).map_err(KvError::Storage)
            }
            (KvBackend::Relational(store), KvRealm::Tenant, KvScope::Org(org)) => store
                .kv_get_for_org(org, namespace, key)
                .map_err(KvError::Storage),
            (KvBackend::Relational(store), KvRealm::Operator, _) => store
                .operator_kv_get(namespace, key)
                .map_err(KvError::Storage),
            (KvBackend::Operator { repo, .. }, _, _) => repo
                .get_operator_kv(namespace, key)
                .map_err(KvError::Storage),
            (KvBackend::Process { map, .. }, _, _) => Ok(lock_process(map)?
                .get(&(
                    scope.process_org().to_owned(),
                    namespace.to_owned(),
                    key.to_owned(),
                ))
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
        self.put_raw_if_in(KvScope::Default, namespace, key, expected, raw)
    }

    fn put_raw_if_in(
        &self,
        scope: KvScope<'_>,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        raw: &str,
    ) -> Result<bool, KvError> {
        self.admit(namespace)?;
        #[cfg(test)]
        self.reject_failing_write(namespace)?;
        match (&self.backend, self.realm, scope) {
            (KvBackend::Relational(store), KvRealm::Tenant, KvScope::Default) => store
                .kv_put_if_unchanged(namespace, key, expected, raw)
                .map_err(KvError::Storage),
            (KvBackend::Relational(store), KvRealm::Tenant, KvScope::Org(org)) => store
                .kv_put_if_unchanged_for_org(org, namespace, key, expected, raw)
                .map_err(KvError::Storage),
            (KvBackend::Relational(store), KvRealm::Operator, _) => store
                .operator_kv_put_if_unchanged(namespace, key, expected, raw)
                .map_err(KvError::Storage),
            (KvBackend::Operator { repo, .. }, _, _) => repo
                .put_operator_kv_if_unchanged(namespace, key, expected, raw)
                .map_err(KvError::Storage),
            (KvBackend::Process { map, .. }, _, _) => {
                let mut guard = lock_process(map)?;
                let slot = (
                    scope.process_org().to_owned(),
                    namespace.to_owned(),
                    key.to_owned(),
                );
                if guard.get(&slot).map(String::as_str) != expected {
                    return Ok(false);
                }
                guard.insert(slot, raw.to_owned());
                Ok(true)
            }
        }
    }

    fn delete_raw_if(&self, namespace: &str, key: &str, expected: &str) -> Result<bool, KvError> {
        match (&self.backend, self.realm) {
            (KvBackend::Relational(store), KvRealm::Operator) => store
                .operator_kv_delete_if_unchanged(namespace, key, expected)
                .map_err(KvError::Storage),
            (KvBackend::Operator { repo, .. }, _) => repo
                .delete_operator_kv_if_unchanged(namespace, key, expected)
                .map_err(KvError::Storage),
            (KvBackend::Relational(_), KvRealm::Tenant) => Err(io_err(format!(
                "conditional delete of `{namespace}/{key}` is not offered in the tenant realm"
            ))),
            (KvBackend::Process { map, .. }, _) => {
                let mut guard = lock_process(map)?;
                let slot = (String::new(), namespace.to_owned(), key.to_owned());
                if guard.get(&slot).map(String::as_str) != Some(expected) {
                    return Ok(false);
                }
                guard.remove(&slot);
                Ok(true)
            }
        }
    }
}

impl TenantKvView<'_> {
    pub fn get<T: DeserializeOwned>(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Option<Versioned<T>>, KvError> {
        self.kv.get_in(KvScope::Org(self.org), namespace, key)
    }

    pub fn list<T: DeserializeOwned>(
        &self,
        namespace: &str,
        key_prefix: &str,
    ) -> Result<Vec<(String, Versioned<T>)>, KvError> {
        self.kv
            .list_in(KvScope::Org(self.org), namespace, key_prefix)
    }

    pub fn put<T: Serialize>(
        &self,
        namespace: &str,
        key: &str,
        expect: Expect,
        value: &T,
    ) -> Result<u64, KvError> {
        self.kv
            .put_in(KvScope::Org(self.org), namespace, key, expect, value)
    }

    pub fn delete(&self, namespace: &str, key: &str) -> Result<(), KvError> {
        self.kv.delete_in(KvScope::Org(self.org), namespace, key)
    }
}

impl KvScope<'_> {
    fn process_org(&self) -> &str {
        match self {
            Self::Default => "",
            Self::Org(org) => org.as_str(),
        }
    }
}

impl RawRecord {
    /// SHA-256 of the stored bytes, version included: any rewrite of the record changes it.
    pub fn fingerprint(&self) -> String {
        grdr_crypto::sha256_hex(self.raw.as_bytes())
    }

    pub fn decode<T: DeserializeOwned>(&self, namespace: &str) -> Result<Versioned<T>, KvError> {
        decode(namespace, &self.key, &self.raw)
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

/// Prefix scoping KV keys to one organisation. The length prefix ensures one organisation's key
/// range never contains another's regardless of delimiters inside its id.
pub(crate) fn tenant_prefix(tenant_id: &str) -> String {
    format!("{}:{tenant_id}/", tenant_id.len())
}

/// Length-prefixed KV key scoped to `tenant_id`.
pub(crate) fn tenant_key(tenant_id: &str, id: &str) -> String {
    format!("{}{id}", tenant_prefix(tenant_id))
}

/// Splits a key built by `tenant_key` back into `(tenant_id, id)`.
pub(crate) fn parse_tenant_key(key: &str) -> Option<(&str, &str)> {
    let (len_text, rest) = key.split_once(':')?;
    let len = len_text.parse::<usize>().ok()?;
    let tenant = rest.get(..len)?;
    let id = rest.get(len..)?.strip_prefix('/')?;
    Some((tenant, id))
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
    fn tenant_realm_refuses_every_operator_only_namespace() {
        let tenant = DurableKv::new(None).unwrap();
        let operator = DurableKv::new_operator(None).unwrap();
        for ns in grdr_ports::operator_namespaces::OPERATOR_ONLY_NAMESPACES {
            assert!(matches!(
                tenant.put(ns, "k", Expect::Any, &"x"),
                Err(KvError::Storage(ref e)) if e.code == CODE_POLICY_DENIED
            ));
            assert!(tenant.get::<String>(ns, "k").is_err());
            assert!(tenant.list::<String>(ns, "").is_err());
            assert!(tenant.delete(ns, "k").is_err());
            assert!(matches!(
                tenant.append(ns, "k", &"x"),
                Err(KvError::Storage(ref e)) if e.code == CODE_POLICY_DENIED
            ));
            operator.put(ns, "k", Expect::Any, &"x").unwrap();
            assert!(operator.get::<String>(ns, "k").unwrap().is_some());
        }
        tenant
            .put("gitops.changes", "k", Expect::Any, &"x")
            .unwrap();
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
