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
use jiff::{SignedDuration, Timestamp};

use super::organisation::{
    DirectoryBackend, Organisation, OrganisationDirectory, TenancyCopy, storage_error,
};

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
