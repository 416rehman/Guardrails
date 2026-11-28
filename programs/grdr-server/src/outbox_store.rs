// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs;
use std::sync::Mutex;

use grdr_model::CodedError;
use grdr_model::error::CODE_STORE_IO;
use grdr_ports::{JobState, OrgId};
use rusqlite::{Connection, params};

use super::dispatch::{
    DeadLetterEntry, OutboxDestinationSpec, StoredJobEnvelope, StoredOutboxJob, resolve_org_id,
};
use crate::store::StorageBackend;

const OUTBOX_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS outbox_destination (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    PRIMARY KEY (organisation_id, destination_id)
);

CREATE TABLE IF NOT EXISTS outbox_dlq (
    organisation_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    entry_json TEXT NOT NULL,
    dead_lettered_at_secs INTEGER NOT NULL,
    PRIMARY KEY (organisation_id, item_id)
);

CREATE TABLE IF NOT EXISTS outbox_delivery_stats (
    organisation_id TEXT NOT NULL,
    destination_id TEXT NOT NULL,
    delivered_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    PRIMARY KEY (organisation_id, destination_id)
);
"#;

pub(crate) type DeliveryStatRow = (OrgId, String, u64, Option<String>);

pub struct OutboxStore {
    conn: Mutex<Connection>,
    is_persistent: bool,
}

fn sql_err(err: impl std::fmt::Display) -> CodedError {
    CodedError::new(
        CODE_STORE_IO,
        format!("Outbox SQLite store error: {err}"),
        "Verify SQLite storage path and permissions.",
    )
}

impl OutboxStore {
    pub fn open_for_backend(backend: &StorageBackend) -> Result<Self, CodedError> {
        let (conn, is_persistent) = match backend {
            StorageBackend::Memory => (Connection::open_in_memory().map_err(sql_err)?, false),
            StorageBackend::Disk(dir)
            | StorageBackend::Ha { state_dir: dir, .. }
            | StorageBackend::Distributed { state_dir: dir, .. } => {
                fs::create_dir_all(dir).map_err(sql_err)?;
                let path = dir.join("outbox-jobs.sqlite3");
                let conn = Connection::open(&path).map_err(sql_err)?;
                conn.execute_batch(
                    "PRAGMA journal_mode = WAL;
                     PRAGMA synchronous = NORMAL;
                     PRAGMA busy_timeout = 5000;",
                )
                .map_err(sql_err)?;
                (conn, true)
            }
        };
        conn.execute_batch(OUTBOX_SCHEMA_SQL).map_err(sql_err)?;
        Ok(Self {
            conn: Mutex::new(conn),
            is_persistent,
        })
    }

    #[must_use]
    pub fn is_persistent(&self) -> bool {
        self.is_persistent
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, CodedError> {
        self.conn
            .lock()
            .map_err(|_| sql_err("outbox SQLite mutex poisoned"))
    }

    pub fn save_destination(
        &self,
        org_id: &OrgId,
        spec: &OutboxDestinationSpec,
    ) -> Result<(), CodedError> {
        let json = serde_json::to_string(spec).map_err(sql_err)?;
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

    pub fn load_destinations(&self) -> Result<Vec<(OrgId, OutboxDestinationSpec)>, CodedError> {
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
            let spec: OutboxDestinationSpec = serde_json::from_str(&spec_json).map_err(sql_err)?;
            out.push((org_id, spec));
        }
        Ok(out)
    }

    pub fn load_pending_jobs(&self) -> Result<Vec<(OrgId, StoredOutboxJob)>, CodedError> {
        if !self.is_persistent {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT organisation_id, id, payload_json, attempts, not_before_ms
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
                    row.get::<_, i64>(4)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (org_raw, item_id, payload_json, attempts_i64, not_before_ms) =
                row.map_err(sql_err)?;
            let org_id = resolve_org_id(&org_raw)?;
            let env: StoredJobEnvelope = serde_json::from_str(&payload_json).map_err(sql_err)?;
            let attempts = env
                .attempt_count
                .max(u32::try_from(attempts_i64.max(0)).unwrap_or(0));
            out.push((
                org_id.clone(),
                StoredOutboxJob {
                    item_id,
                    destination_id: env.destination_id,
                    dedup_key: env.dedup_key,
                    organisation_id: org_id.as_str().to_owned(),
                    dispatch: env.dispatch,
                    attempts,
                    next_attempt_at_secs: not_before_ms / 1_000,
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
        conn.execute(
            "DELETE FROM outbox_dlq WHERE dead_lettered_at_secs < ?1",
            params![cutoff_secs],
        )
        .map_err(sql_err)?;
        let mut stmt = conn
            .prepare("SELECT organisation_id, entry_json FROM outbox_dlq")
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (org_raw, entry_json) = row.map_err(sql_err)?;
            let org_id = resolve_org_id(&org_raw)?;
            let entry: DeadLetterEntry = serde_json::from_str(&entry_json).map_err(sql_err)?;
            out.push((org_id, entry));
        }
        Ok(out)
    }

    pub fn save_dead_letter(
        &self,
        org_id: &OrgId,
        entry: &DeadLetterEntry,
    ) -> Result<(), CodedError> {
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
    pub fn remove_dead_letter(
        &self,
        org_id: &OrgId,
        item_id: &str,
    ) -> Result<Option<DeadLetterEntry>, CodedError> {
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
        conn.execute(
            "DELETE FROM outbox_dlq WHERE organisation_id = ?1 AND item_id = ?2",
            params![org_id.as_str(), item_id],
        )
        .map_err(sql_err)?;
        let entry: DeadLetterEntry = serde_json::from_str(&entry_json).map_err(sql_err)?;
        Ok(Some(entry))
    }

    pub fn prune_dead_letters(&self, cutoff_secs: i64) -> Result<(), CodedError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM outbox_dlq WHERE dead_lettered_at_secs < ?1",
            params![cutoff_secs],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    pub fn record_delivery_success(&self, org_id: &OrgId, dest_id: &str) -> Result<(), CodedError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO outbox_delivery_stats (organisation_id, destination_id, delivered_count, last_error)
             VALUES (?1, ?2, 1, NULL)
             ON CONFLICT(organisation_id, destination_id) DO UPDATE SET
               delivered_count = delivered_count + 1,
               last_error = NULL",
            params![org_id.as_str(), dest_id],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    pub fn record_last_error(
        &self,
        org_id: &OrgId,
        dest_id: &str,
        err: &str,
    ) -> Result<(), CodedError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO outbox_delivery_stats (organisation_id, destination_id, delivered_count, last_error)
             VALUES (?1, ?2, 0, ?3)
             ON CONFLICT(organisation_id, destination_id) DO UPDATE SET last_error = excluded.last_error",
            params![org_id.as_str(), dest_id, err],
        )
        .map_err(sql_err)?;
        Ok(())
    }

    pub fn load_delivery_stats(&self) -> Result<Vec<DeliveryStatRow>, CodedError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT organisation_id, destination_id, delivered_count, last_error
                 FROM outbox_delivery_stats",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            })
            .map_err(sql_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (org_raw, dest_id, count_i64, last_error) = row.map_err(sql_err)?;
            let org_id = resolve_org_id(&org_raw)?;
            let count = u64::try_from(count_i64.max(0)).unwrap_or(0);
            out.push((org_id, dest_id, count, last_error));
        }
        Ok(out)
    }

    pub fn reschedule_job(
        &self,
        org_id: &OrgId,
        job_id: &str,
        next_not_before_ms: i64,
        updated_payload_json: &str,
    ) -> Result<(), CodedError> {
        if !self.is_persistent {
            return Ok(());
        }
        let queued_json = serde_json::to_string(&JobState::Queued).map_err(sql_err)?;
        let conn = self.lock()?;
        conn.execute(
            "UPDATE job
             SET status_tag = 'queued',
                 state_json = ?1,
                 not_before_ms = ?2,
                 lease_expires_at_ms = NULL,
                 payload_json = ?3
             WHERE organisation_id = ?4 AND id = ?5",
            params![
                queued_json,
                next_not_before_ms,
                updated_payload_json,
                org_id.as_str(),
                job_id
            ],
        )
        .map_err(sql_err)?;
        Ok(())
    }
}
