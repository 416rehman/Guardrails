// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The replica's copy of the organisation directory (design 21 `TenancyTable`). Per-request
//! admission reads the copy instead of the database. The copy is trusted for
//! `server.tenancy.directory_copy_life_ms` (design 21 `tenancy.copy-life`, SR-58), so a change
//! made on another replica applies here within that time; a change made on this replica drops
//! the copy at once.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use grdr_model::CodedError;
use grdr_ports::{CODE_TENANT_INVALID_ID, OrgId};
use grdr_rel_postgres::InsertIdempotentOutcome;
use jiff::{SignedDuration, Timestamp};
use rusqlite::{OptionalExtension, TransactionBehavior, params};

use super::organisation::{
    DirectoryBackend, Organisation, OrganisationDirectory, TenancyCopy, decode, decode_record,
    lock, single_organisation_storage, storage_error,
};

#[derive(Debug, Clone)]
pub(crate) enum CreateOutcome {
    Created(Organisation),
    Existing(Organisation),
}

impl OrganisationDirectory {
    pub(super) fn with_backend(backend: DirectoryBackend) -> Result<Self, CodedError> {
        let limits = grdr_schema::limits::load_embedded_limits().map_err(|e| {
            CodedError::new(
                grdr_model::error::CODE_STORE_IO,
                format!("Embedded operational limits failed to load: {e}"),
                "Restore contracts/limits.toml.",
            )
        })?;
        let tenancy = &limits.server.tenancy;
        Ok(Self {
            backend,
            copy: std::sync::RwLock::new(None),
            generation: AtomicU64::new(0),
            copy_life: Duration::from_millis(tenancy.directory_copy_life_ms.max(1)),
            confirm_interval: Duration::from_secs(tenancy.confirm_interval_s.max(1)),
            name_max_bytes: tenancy.organisation_name_max_bytes,
            clock_offset_ms: AtomicI64::new(0),
            #[cfg(test)]
            holds_many_override: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Refuses a name that is empty, longer than `server.tenancy.organisation_name_max_bytes`
    /// or holds control characters, before it reaches the directory or the audit ledger.
    pub(crate) fn check_name(&self, name: &str) -> Result<(), CodedError> {
        let name = name.trim();
        if name.is_empty() || name.len() > self.name_max_bytes || name.chars().any(char::is_control)
        {
            return Err(CodedError::new(
                CODE_TENANT_INVALID_ID,
                format!(
                    "Organisation name must have 1 to {} bytes and contain no control characters.",
                    self.name_max_bytes
                ),
                "Supply the organisation name and retry.",
            ));
        }
        Ok(())
    }

    /// The database clock, read now. Decisions every replica must take at the same instant
    /// (the end of the cancel window, the shred) use it rather than the replica's clock.
    pub(crate) fn database_now(&self) -> Result<Timestamp, CodedError> {
        let DirectoryBackend::Postgres(store) = &self.backend else {
            return Ok(Timestamp::now());
        };
        let database_ms = store.now_ms()?;
        let local_ms = Timestamp::now().as_millisecond();
        self.clock_offset_ms
            .store(database_ms.saturating_sub(local_ms), Ordering::SeqCst);
        Timestamp::from_millisecond(database_ms).map_err(storage_error)
    }

    /// The database clock as of the last confirm, for per-request checks such as the write
    /// fence that must not query the database.
    pub(crate) fn now(&self) -> Timestamp {
        let offset = SignedDuration::from_millis(self.clock_offset_ms.load(Ordering::SeqCst));
        let local = Timestamp::now();
        local.checked_add(offset).unwrap_or(local)
    }

    /// The organisation as this replica's copy holds it. An identifier the fresh copy does not
    /// hold is unknown, without a database read, so guessed identifiers cost nothing.
    pub(crate) fn current(&self, org: &OrgId) -> Result<Option<Organisation>, CodedError> {
        if let Some(found) = self.fresh(|records| records.get(org).cloned()) {
            return Ok(found);
        }
        Ok(self.confirm()?.into_iter().find(|record| &record.id == org))
    }

    /// Returns the in-memory copy's entry without querying the database, or `None` when the copy
    /// is missing or expired.
    pub(crate) fn cached_current(&self, org: &OrgId) -> Option<Option<Organisation>> {
        self.fresh(|records| records.get(org).cloned())
    }

    /// Reads the whole directory and makes it this replica's confirmed copy, unless a change on
    /// this replica dropped the copy while the read was running.
    pub(crate) fn confirm(&self) -> Result<Vec<Organisation>, CodedError> {
        let generation = self.generation.load(Ordering::SeqCst);
        let records = self.list()?;
        self.database_now()?;
        self.install(generation, &records);
        Ok(records)
    }

    fn install(&self, generation: u64, records: &[Organisation]) {
        if let Ok(mut copy) = self.copy.write()
            && self.generation.load(Ordering::SeqCst) == generation
        {
            *copy = Some(TenancyCopy {
                confirmed_at: Instant::now(),
                records: records
                    .iter()
                    .map(|record| (record.id.clone(), record.clone()))
                    .collect::<BTreeMap<_, _>>(),
            });
        }
    }

    /// Drops the copy after a change on this replica, so the next read confirms it again.
    pub(super) fn forget(&self) {
        if let Ok(mut copy) = self.copy.write() {
            self.generation.fetch_add(1, Ordering::SeqCst);
            *copy = None;
        }
    }

    pub(crate) fn confirm_interval(&self) -> Duration {
        self.confirm_interval
    }

    fn fresh<T>(&self, read: impl FnOnce(&BTreeMap<OrgId, Organisation>) -> T) -> Option<T> {
        let copy = self.copy.read().ok()?;
        let copy = copy.as_ref()?;
        (copy.confirmed_at.elapsed() < self.copy_life).then(|| read(&copy.records))
    }

    pub(crate) fn find_by_request_id(
        &self,
        created_by: &str,
        request_id: &str,
    ) -> Result<Option<Organisation>, CodedError> {
        let trimmed = request_id.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let record: Option<String> = match &self.backend {
            DirectoryBackend::Embedded(conn) => lock(conn)?
                .query_row(
                    "SELECT record FROM organisation WHERE created_by = ?1 AND request_id = ?2",
                    params![created_by, trimmed],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage_error)?,
            DirectoryBackend::Postgres(store) => store.find_by_request_id(created_by, trimmed)?,
        };
        decode(record)
    }

    pub(crate) fn has_live_embedded_organisation(&self) -> Result<bool, CodedError> {
        let DirectoryBackend::Embedded(conn) = &self.backend else {
            return Ok(false);
        };
        let conn = lock(conn)?;
        let mut stmt = conn
            .prepare("SELECT record FROM organisation")
            .map_err(storage_error)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(storage_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(storage_error)?;
        for raw in rows {
            if decode_record(&raw)?.has_tenant_data() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Inserts an organisation idempotently by `(created_by, request_id)`. In embedded single-org
    /// mode, allows creating a replacement initial organisation when only Deleted tombstones
    /// remain.
    pub(crate) fn create_idempotent(
        &self,
        org: &Organisation,
    ) -> Result<CreateOutcome, CodedError> {
        let record = serde_json::to_string(org).map_err(storage_error)?;
        let req_id = org
            .request_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty());
        match &self.backend {
            DirectoryBackend::Postgres(store) => {
                match store.insert_idempotent(&org.id, &org.created_by, req_id, &record)? {
                    InsertIdempotentOutcome::Inserted => {
                        self.forget();
                        Ok(CreateOutcome::Created(org.clone()))
                    }
                    InsertIdempotentOutcome::Existing(raw) => {
                        Ok(CreateOutcome::Existing(decode_record(&raw)?))
                    }
                }
            }
            DirectoryBackend::Embedded(conn) => {
                let mut conn = lock(conn)?;
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(storage_error)?;
                if let Some(id) = req_id
                    && let Some(existing) = tx
                        .query_row(
                            "SELECT record FROM organisation WHERE created_by = ?1 AND request_id = ?2",
                            params![org.created_by.as_str(), id],
                            |row| row.get::<_, String>(0),
                        )
                        .optional()
                        .map_err(storage_error)?
                {
                    return Ok(CreateOutcome::Existing(decode_record(&existing)?));
                }
                let mut stmt = tx
                    .prepare("SELECT record FROM organisation")
                    .map_err(storage_error)?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(storage_error)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(storage_error)?;
                drop(stmt);
                for raw in rows {
                    if decode_record(&raw)?.has_tenant_data() {
                        return Err(single_organisation_storage());
                    }
                }
                tx.execute(
                    "UPDATE organisation SET initial = NULL WHERE initial = 1",
                    [],
                )
                .map_err(storage_error)?;
                tx.execute(
                    "INSERT INTO organisation (organisation_id, initial, created_by, request_id, record)
                     VALUES (?1, 1, ?2, ?3, ?4)",
                    params![org.id.as_str(), org.created_by.as_str(), req_id, record],
                )
                .map_err(storage_error)?;
                tx.commit().map_err(storage_error)?;
                self.forget();
                Ok(CreateOutcome::Created(org.clone()))
            }
        }
    }

    pub(crate) fn list_page(
        &self,
        after: Option<&OrgId>,
        limit: usize,
    ) -> Result<Vec<Organisation>, CodedError> {
        let fetch = limit.saturating_add(1);
        match &self.backend {
            DirectoryBackend::Embedded(conn) => {
                let conn = lock(conn)?;
                let limit_sql = i64::try_from(fetch).unwrap_or(i64::MAX);
                let records = match after {
                    Some(last) => {
                        let mut stmt = conn
                            .prepare(
                                "SELECT record FROM organisation WHERE organisation_id > ?1 ORDER BY organisation_id ASC LIMIT ?2",
                            )
                            .map_err(storage_error)?;
                        stmt.query_map(params![last.as_str(), limit_sql], |row| {
                            row.get::<_, String>(0)
                        })
                        .map_err(storage_error)?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(storage_error)?
                    }
                    None => {
                        let mut stmt = conn
                            .prepare("SELECT record FROM organisation ORDER BY organisation_id ASC LIMIT ?1")
                            .map_err(storage_error)?;
                        stmt.query_map(params![limit_sql], |row| row.get::<_, String>(0))
                            .map_err(storage_error)?
                            .collect::<Result<Vec<_>, _>>()
                            .map_err(storage_error)?
                    }
                };
                records.iter().map(|record| decode_record(record)).collect()
            }
            DirectoryBackend::Postgres(store) => store
                .list_page(after, limit)?
                .iter()
                .map(|record| decode_record(record))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::super::organisation::{
        LifecycleChange, Organisation, OrganisationDirectory, OrganisationState, OwnerOfRecord,
    };

    fn directory_with(record: &Organisation) -> Arc<OrganisationDirectory> {
        let directory = OrganisationDirectory::open_embedded(None).unwrap();
        directory.insert_initial(record).unwrap();
        Arc::new(directory)
    }

    #[test]
    fn a_copy_older_than_its_life_is_read_again() {
        let record = Organisation::new("Copy Co", OwnerOfRecord::Customer, "opr".into()).unwrap();
        let directory = directory_with(&record);
        assert!(directory.copy_life <= std::time::Duration::from_secs(5));
        assert_eq!(
            directory.current(&record.id).unwrap().unwrap().state,
            OrganisationState::Active
        );
        let mut suspended = record.clone();
        suspended.state = OrganisationState::Suspended;
        directory.overwrite_behind_copy(&suspended);
        assert_eq!(
            directory.current(&record.id).unwrap().unwrap().state,
            OrganisationState::Active,
            "a fresh copy is trusted"
        );
        directory.age_copy();
        assert_eq!(
            directory.current(&record.id).unwrap().unwrap().state,
            OrganisationState::Suspended,
            "another replica's change applies once the copy's life ends"
        );
    }

    #[test]
    fn a_read_that_started_before_a_change_does_not_reinstate_the_old_state() {
        let record = Organisation::new("Race Co", OwnerOfRecord::Customer, "opr".into()).unwrap();
        let directory = directory_with(&record);
        let generation = directory
            .generation
            .load(std::sync::atomic::Ordering::SeqCst);
        let stale = directory.list().unwrap();
        directory
            .change(&record.id, LifecycleChange::Suspend, "opr")
            .unwrap();
        directory.install(generation, &stale);
        assert_eq!(
            directory.current(&record.id).unwrap().unwrap().state,
            OrganisationState::Suspended
        );
    }

    #[test]
    fn an_unknown_identifier_is_answered_from_a_fresh_copy() {
        let record = Organisation::new("Known Co", OwnerOfRecord::Customer, "opr".into()).unwrap();
        let directory = directory_with(&record);
        directory.confirm().unwrap();
        let other = Organisation::new("Hidden Co", OwnerOfRecord::Customer, "opr".into()).unwrap();
        directory.overwrite_behind_copy(&other);
        assert!(directory.current(&other.id).unwrap().is_none());
    }

    impl OrganisationDirectory {
        /// Writes a record without dropping the copy, as a change on another replica would.
        fn overwrite_behind_copy(&self, record: &Organisation) {
            let super::super::organisation::DirectoryBackend::Embedded(conn) = &self.backend else {
                panic!("embedded directory expected");
            };
            conn.lock()
                .unwrap()
                .execute(
                    "INSERT INTO organisation (organisation_id, initial, record) VALUES (?1, NULL, ?2)
                     ON CONFLICT (organisation_id) DO UPDATE SET record = excluded.record",
                    rusqlite::params![
                        record.id.as_str(),
                        serde_json::to_string(record).unwrap()
                    ],
                )
                .unwrap();
        }

        fn age_copy(&self) {
            let mut copy = self.copy.write().unwrap();
            if let Some(copy) = copy.as_mut() {
                copy.confirmed_at = copy
                    .confirmed_at
                    .checked_sub(self.copy_life)
                    .unwrap_or(copy.confirmed_at);
            }
        }
    }
}
