// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::sync::{Arc, Mutex};

use grdr_crypto::{AeadKey, SigningKeypair};
use grdr_egress::OrgEgressSettings;
use grdr_jobs::SqliteJobJournal;
use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{OrgId, SingleCtx};
use grdr_rel_postgres::{OutboxMetadata, OutboxMetadataKind, PostgresRelationalStore};
use rusqlite::{Connection, params};

use super::bootstrap::resolve_org_id;
use super::dispatch::{DeadLetterEntry, OutboxDestinationSpec, StoredJobEnvelope, StoredOutboxJob};
use super::tuning::tuning;
use crate::store::StorageBackend;

#[path = "outbox_store_scope.rs"]
mod scope;
#[path = "outbox_store_shared.rs"]
mod shared;
pub(crate) use shared::{OrganisationSource, SharedMetadata};
#[path = "outbox_store_stats.rs"]
mod stats;

const OUTBOX_SCHEMA_SQL: &str = include_str!("outbox_sqlite.sql");

struct LocalOutbox {
    conn: Mutex<Connection>,
    journal: Arc<SqliteJobJournal>,
}

enum OutboxStorage {
    Ephemeral(LocalOutbox),
    Embedded(LocalOutbox),
    Shared(Box<shared::SharedOutbox>),
}

pub struct OutboxStore {
    storage: OutboxStorage,
    #[cfg(test)]
    pub(crate) fail_dead_letter_writes: std::sync::atomic::AtomicBool,
}

pub(super) fn sql_err(err: impl std::fmt::Display) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Outbox SQLite store error: {err}"),
        "Verify SQLite storage path and permissions.",
    )
}

impl OutboxStore {
    pub fn open_for_backend(
        backend: &StorageBackend,
        journal: Arc<SqliteJobJournal>,
    ) -> Result<Self, CodedError> {
        let (conn, storage): (_, fn(LocalOutbox) -> OutboxStorage) = match backend {
            StorageBackend::Memory => (
                Connection::open_in_memory().map_err(sql_err)?,
                OutboxStorage::Ephemeral,
            ),
            StorageBackend::Disk(dir) => {
                fs::create_dir_all(dir).map_err(sql_err)?;
                let path = dir.join(grdr_server_config::state_layout::OUTBOX_JOBS_FILE);
                let conn = Connection::open(&path).map_err(sql_err)?;
                conn.execute_batch(&format!(
                    "PRAGMA journal_mode = WAL;
                     PRAGMA synchronous = NORMAL;
                     PRAGMA busy_timeout = {};",
                    tuning()?.outbox.store_busy_timeout_ms
                ))
                .map_err(sql_err)?;
                (conn, OutboxStorage::Embedded)
            }
            StorageBackend::Ha { .. } | StorageBackend::Distributed { .. } => {
                return Err(super::bootstrap::missing_postgres());
            }
        };
        conn.execute_batch(OUTBOX_SCHEMA_SQL).map_err(sql_err)?;
        if matches!(backend, StorageBackend::Disk(_)) {
            scope::existing_organisation(&conn)?;
        }
        Ok(Self::from_storage(storage(LocalOutbox {
            conn: Mutex::new(conn),
            journal,
        })))
    }

    #[cfg(test)]
    pub fn shared(
        postgres: Arc<PostgresRelationalStore>,
        organisations: shared::OrganisationSource,
        key: AeadKey,
    ) -> Result<Self, CodedError> {
        let metadata: Arc<dyn SharedMetadata> = postgres.clone();
        Self::shared_with_metadata(postgres, metadata, organisations, key)
    }

    pub(crate) fn shared_with_metadata(
        postgres: Arc<PostgresRelationalStore>,
        metadata: Arc<dyn SharedMetadata>,
        organisations: shared::OrganisationSource,
        key: AeadKey,
    ) -> Result<Self, CodedError> {
        Ok(Self::from_storage(OutboxStorage::Shared(Box::new(
            shared::SharedOutbox::open_with_metadata(postgres, metadata, organisations, key)?,
        ))))
    }

    fn from_storage(storage: OutboxStorage) -> Self {
        Self {
            storage,
            #[cfg(test)]
            fail_dead_letter_writes: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub(super) fn shared_signer(&self) -> Option<&SigningKeypair> {
        match &self.storage {
            OutboxStorage::Shared(shared) => Some(&shared.signer),
            OutboxStorage::Ephemeral(_) | OutboxStorage::Embedded(_) => None,
        }
    }

    pub(super) fn postgres(&self) -> Option<&PostgresRelationalStore> {
        match &self.storage {
            OutboxStorage::Shared(shared) => Some(&shared.postgres),
            OutboxStorage::Ephemeral(_) | OutboxStorage::Embedded(_) => None,
        }
    }

    pub(super) fn bind_organisation(&self, org: &OrgId) -> Result<(), CodedError> {
        if matches!(self.storage, OutboxStorage::Embedded(_)) {
            let conn = self.lock()?;
            scope::bind_local_organisation(&conn, org)?;
        }
        Ok(())
    }

    pub(super) fn bind_existing_organisation(&self) -> Result<(), CodedError> {
        if matches!(self.storage, OutboxStorage::Embedded(_)) {
            let conn = self.lock()?;
            if let Some(org) = scope::existing_organisation(&conn)? {
                scope::bind_local_organisation(&conn, &org)?;
            }
        }
        Ok(())
    }

    /// Refuses, before anything is saved, declared organisations an embedded queue cannot serve.
    pub(super) fn check_serves<'a>(
        &self,
        declared: impl IntoIterator<Item = &'a OrgId>,
    ) -> Result<(), CodedError> {
        if matches!(self.storage, OutboxStorage::Embedded(_)) {
            let conn = self.lock()?;
            scope::check_declared_organisations(&conn, declared)?;
        }
        Ok(())
    }

    pub(super) fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, CodedError> {
        let local = match &self.storage {
            OutboxStorage::Ephemeral(local) | OutboxStorage::Embedded(local) => local,
            OutboxStorage::Shared(_) => {
                return Err(sql_err("SQLite operation requested for a shared outbox"));
            }
        };
        local
            .conn
            .lock()
            .map_err(|_| sql_err("outbox SQLite mutex poisoned"))
    }

    pub fn save_destination(
        &self,
        org_id: &OrgId,
        spec: &OutboxDestinationSpec,
    ) -> Result<(), CodedError> {
        if let OutboxStorage::Shared(shared) = &self.storage {
            return shared.save_destination(&SingleCtx::new(org_id.clone()), spec);
        }
        let json = serde_json::to_string(spec).map_err(sql_err)?;
        self.bind_organisation(org_id)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO outbox_destination (organisation_id, destination_id, spec_json)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(organisation_id, destination_id) DO UPDATE SET spec_json = excluded.spec_json",
            params![org_id.as_str(), spec.destination_id, json],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    /// One organisation's stored destinations, served or not.
    pub(crate) fn organisation_destinations(
        &self,
        org: &OrgId,
    ) -> Result<Vec<OutboxDestinationSpec>, CodedError> {
        if let OutboxStorage::Shared(shared) = &self.storage {
            return shared.organisation_destinations(org);
        }
        Ok(self
            .load_destinations()?
            .into_iter()
            .filter(|(owner, _)| owner == org)
            .map(|(_, spec)| spec)
            .collect())
    }

    pub fn load_destinations(&self) -> Result<Vec<(OrgId, OutboxDestinationSpec)>, CodedError> {
        if let OutboxStorage::Shared(shared) = &self.storage {
            return shared.load_destinations();
        }
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT organisation_id, spec_json FROM outbox_destination")
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                let org_raw: String = row.get(0)?;
                let spec_json: String = row.get(1)?;
                Ok((org_raw, spec_json))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for item in rows {
            let (org_raw, spec_json) = item.map_err(sql_err)?;
            let org_id = resolve_org_id(&org_raw)?;
            match serde_json::from_str::<OutboxDestinationSpec>(&spec_json) {
                Ok(spec) => out.push((org_id, spec)),
                Err(err) => quarantine("destination", &org_raw, &err),
            }
        }
        Ok(out)
    }

    pub fn save_org_egress(
        &self,
        org_id: &OrgId,
        settings: &OrgEgressSettings,
    ) -> Result<(), CodedError> {
        let json = serde_json::to_string(settings).map_err(sql_err)?;
        if let Some(pg) = self.postgres() {
            return pg.save_outbox_metadata(
                &SingleCtx::new(org_id.clone()),
                OutboxMetadata::OrganisationEgress { json: &json },
            );
        }
        self.bind_organisation(org_id)?;
        self.lock()?
            .execute(
                "INSERT INTO outbox_org_egress (organisation_id, settings_json) VALUES (?1, ?2)
                 ON CONFLICT(organisation_id) DO UPDATE SET settings_json = excluded.settings_json",
                params![org_id.as_str(), json],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    pub fn load_org_egress(&self) -> Result<Vec<(OrgId, OrgEgressSettings)>, CodedError> {
        if let OutboxStorage::Shared(shared) = &self.storage {
            return shared.load_pairs(OutboxMetadataKind::OrganisationEgress);
        }
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT organisation_id, settings_json FROM outbox_org_egress")
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (org_raw, settings_json) = row.map_err(sql_err)?;
            let org_id = resolve_org_id(&org_raw)?;
            match serde_json::from_str::<OrgEgressSettings>(&settings_json) {
                Ok(settings) => out.push((org_id, settings)),
                Err(err) => quarantine("organisation egress settings", &org_raw, &err),
            }
        }
        Ok(out)
    }

    pub fn load_pending_jobs(&self) -> Result<Vec<(OrgId, StoredOutboxJob)>, CodedError> {
        if !matches!(self.storage, OutboxStorage::Embedded(_)) {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT organisation_id, id, payload_json, attempts
                 FROM job
                 WHERE kind LIKE 'outbox.deliver.%' AND status_tag IN ('queued', 'running')
                 ORDER BY not_before_ms ASC, id ASC",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (org_raw, item_id, payload_json, attempts_i64) = row.map_err(sql_err)?;
            let org_id = resolve_org_id(&org_raw)?;
            let env = match serde_json::from_str::<StoredJobEnvelope>(&payload_json) {
                Ok(env) => env,
                Err(err) => {
                    quarantine("job", &item_id, &err);
                    continue;
                }
            };
            let attempts = env
                .attempt_count
                .max(u32::try_from(attempts_i64.max(0)).unwrap_or(0));
            out.push((
                org_id.clone(),
                StoredOutboxJob {
                    item_id,
                    destination_id: env.destination_id,
                    dedup_key: env.dedup_key,
                    route_fingerprint: env.route_fingerprint,
                    organisation_id: org_id.as_str().to_owned(),
                    dispatch: env.dispatch,
                    attempts,
                },
            ));
        }
        Ok(out)
    }

    pub fn load_dead_letters(
        &self,
        cutoff_secs: i64,
    ) -> Result<Vec<(OrgId, DeadLetterEntry)>, CodedError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT organisation_id, entry_json FROM outbox_dlq
                 WHERE dead_lettered_at_secs >= ?1",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map(params![cutoff_secs], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (org_raw, entry_json) = row.map_err(sql_err)?;
            let org_id = resolve_org_id(&org_raw)?;
            match serde_json::from_str::<DeadLetterEntry>(&entry_json) {
                Ok(entry) => out.push((org_id, entry)),
                Err(err) => quarantine("dead letter", &org_raw, &err),
            }
        }
        Ok(out)
    }

    pub fn save_dead_letter(
        &self,
        org_id: &OrgId,
        entry: &DeadLetterEntry,
    ) -> Result<(), CodedError> {
        #[cfg(test)]
        if self
            .fail_dead_letter_writes
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(sql_err("injected dead-letter write failure"));
        }
        let entry_json = serde_json::to_string(entry).map_err(sql_err)?;
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO outbox_dlq (organisation_id, item_id, entry_json, dead_lettered_at_secs)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(organisation_id, item_id) DO UPDATE SET
               entry_json = excluded.entry_json,
               dead_lettered_at_secs = excluded.dead_lettered_at_secs",
            params![
                org_id.as_str(),
                entry.item_id,
                entry_json,
                entry.dead_lettered_at_secs
            ],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    #[cfg(test)]
    pub fn dead_letter_for_replay(
        &self,
        org_id: &OrgId,
        item_id: &str,
    ) -> Result<Option<DeadLetterEntry>, CodedError> {
        if let Some(pg) = self.postgres() {
            return pg
                .outbox_dead_letter(&SingleCtx::new(org_id.clone()), item_id)?
                .map(|json| {
                    let entry = self.decode_shared_dead_letter(org_id, &json)?;
                    if entry.item_id != item_id {
                        return Err(CodedError::new(
                            CODE_STORE_IO,
                            "The dead letter does not match its stored identifier.",
                            "Check the outbox relational store.",
                        ));
                    }
                    Ok(entry)
                })
                .transpose();
        }
        use rusqlite::OptionalExtension as _;
        let conn = self.lock()?;
        let existing: Option<String> = conn
            .query_row(
                "SELECT entry_json FROM outbox_dlq WHERE organisation_id = ?1 AND item_id = ?2",
                params![org_id.as_str(), item_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        let Some(entry_json) = existing else {
            return Ok(None);
        };
        serde_json::from_str(&entry_json).map(Some).map_err(sql_err)
    }

    pub fn remove_local_dead_letter(
        &self,
        org_id: &OrgId,
        item_id: &str,
    ) -> Result<(), CodedError> {
        self.lock()?
            .execute(
                "DELETE FROM outbox_dlq WHERE organisation_id = ?1 AND item_id = ?2",
                params![org_id.as_str(), item_id],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    pub fn compact_finished_jobs(&self, now: jiff::Timestamp) -> Result<(), CodedError> {
        if let OutboxStorage::Ephemeral(local) | OutboxStorage::Embedded(local) = &self.storage {
            local.journal.compact_finished(
                super::OUTBOX_JOB_KIND,
                now.as_millisecond(),
                tuning()?.queue_limits().dedup_ttl_ms,
            )?;
        }
        Ok(())
    }

    pub fn prune_dead_letters(
        &self,
        now: jiff::Timestamp,
        retention_secs: i64,
    ) -> Result<(), CodedError> {
        if let OutboxStorage::Shared(shared) = &self.storage {
            for org in (shared.organisations)()? {
                shared
                    .postgres
                    .prune_outbox(&SingleCtx::new(org), retention_secs)?;
            }
            return Ok(());
        }
        self.prune_local_dead_letters(now.as_second().saturating_sub(retention_secs))
    }

    pub(super) fn prune_local_dead_letters(&self, cutoff_secs: i64) -> Result<(), CodedError> {
        if self.postgres().is_some() {
            return Ok(());
        }
        let conn = self.lock()?;
        warn_expiring_dead_letters(&conn, cutoff_secs)?;
        conn.execute(
            "DELETE FROM outbox_dlq WHERE dead_lettered_at_secs < ?1",
            params![cutoff_secs],
        )
        .map_err(sql_err)?;
        Ok(())
    }
}

fn quarantine(kind: &str, row_ref: &str, err: &serde_json::Error) {
    tracing::error!(
        kind,
        row_ref,
        error = %err,
        "outbox row could not be read and was left in place for repair"
    );
}

fn warn_expiring_dead_letters(conn: &Connection, cutoff_secs: i64) -> Result<(), CodedError> {
    let mut stmt = conn
        .prepare("SELECT organisation_id, item_id FROM outbox_dlq WHERE dead_lettered_at_secs < ?1")
        .map_err(sql_err)?;
    let rows = stmt
        .query_map(params![cutoff_secs], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(sql_err)?;
    for row in rows {
        let (org, item) = row.map_err(sql_err)?;
        tracing::warn!(
            organisation = %org,
            item = %item,
            "expiring an undelivered dead-lettered outbox item that was never replayed"
        );
    }
    Ok(())
}
