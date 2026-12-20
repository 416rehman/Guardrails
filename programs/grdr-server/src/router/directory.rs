// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fs::File;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use grdr_model::CodedError;
use grdr_server_config::BootFileKind;
use rusqlite::{Connection, InterruptHandle, params};

use super::declaration::{DirectoryDeclaration, ShardState};
use super::{CODE_ROUTER_DIRECTORY, CODE_ROUTER_STORE};

const SCHEMA: &str = include_str!("directory.sql");
#[cfg(test)]
const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_secs(2);

/// One directory shard: a SQLite file holding cells, organisation shards and provider
/// membership. A router serves one shard per region it answers for.
pub(crate) struct Directory {
    name: String,
    connection: Mutex<Connection>,
    interrupt: InterruptHandle,
}

/// Where an organisation's home shard lives, read at one directory revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OrganisationRoute {
    pub(crate) organisation_id: String,
    pub(crate) cell_id: String,
    pub(crate) cell_origin: String,
    pub(crate) region: String,
    pub(crate) directory_rev: u64,
    pub(crate) state: ShardState,
}

const ROUTE_COLUMNS: &str = "s.organisation_id, s.cell_id, c.origin, c.region, s.state, \
     (SELECT revision FROM directory_meta WHERE id = 1)";
const HOME_SHARD: &str = "s.bucket_lo = (SELECT bucket_lo FROM organisation_shard \
     WHERE organisation_id = s.organisation_id \
     ORDER BY CASE state WHEN 'active' THEN 0 ELSE 1 END, bucket_lo ASC LIMIT 1)";

impl Directory {
    #[cfg(test)]
    pub(crate) fn open(path: &Path) -> Result<Self, CodedError> {
        Self::open_with_timeout(path, DEFAULT_BUSY_TIMEOUT)
    }

    pub(crate) fn open_with_timeout(
        path: &Path,
        busy_timeout: Duration,
    ) -> Result<Self, CodedError> {
        let checked = if path.exists() {
            let file = File::open(path).map_err(|err| {
                CodedError::new(
                    CODE_ROUTER_STORE,
                    format!("The router directory could not be opened: {err}."),
                    "Check that the directory file is readable and owned by the service user.",
                )
            })?;
            crate::boot_config::verify_boot_file_trust(&file, path, BootFileKind::BootConfig)?;
            Some(file)
        } else {
            None
        };
        let connection = Connection::open(path).map_err(store_error)?;
        if let Some(file) = checked {
            let linked = grdr_peer_os::verify_open_lock_file_linked(&file, path)
                .map_err(|err| store_error_text(err.to_string()))?;
            if !linked {
                return Err(store_error_text(
                    "the router directory file changed while opening".to_owned(),
                ));
            }
        }
        connection.busy_timeout(busy_timeout).map_err(store_error)?;
        connection
            .execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(store_error)?;
        connection.execute_batch(SCHEMA).map_err(store_error)?;
        let interrupt = connection.get_interrupt_handle();
        let name = path.file_stem().map_or_else(
            || "directory".to_owned(),
            |stem| stem.to_string_lossy().into_owned(),
        );
        Ok(Self {
            name,
            connection: Mutex::new(connection),
            interrupt,
        })
    }

    /// Cancels any active SQLite read or busy-wait on this shard.
    pub(crate) fn interrupt(&self) {
        self.interrupt.interrupt();
    }

    /// The name a provider read reports when this shard does not answer in time.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Replaces the whole directory with `declaration` and returns the new revision.
    pub(crate) fn replace(&self, declaration: &DirectoryDeclaration) -> Result<u64, CodedError> {
        let mut connection = self.connection();
        let tx = connection.transaction().map_err(store_error)?;
        tx.execute_batch(
            "DELETE FROM provider_member; DELETE FROM organisation_shard; DELETE FROM cell;",
        )
        .map_err(store_error)?;
        for cell in &declaration.cell {
            tx.execute(
                "INSERT INTO cell (cell_id, origin, region) VALUES (?1, ?2, ?3)",
                params![cell.id, cell.origin, cell.region],
            )
            .map_err(store_error)?;
        }
        for organisation in &declaration.organisation {
            for shard in &organisation.shard {
                let [lo, hi] = shard.buckets;
                tx.execute(
                    "INSERT INTO organisation_shard (organisation_id, bucket_lo, bucket_hi, cell_id, state) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![organisation.id, lo, hi, shard.cell, shard.state.as_str()],
                )
                .map_err(store_error)?;
            }
            for provider in &organisation.providers {
                tx.execute(
                    "INSERT OR IGNORE INTO provider_member (provider_id, organisation_id) VALUES (?1, ?2)",
                    params![provider, organisation.id],
                )
                .map_err(store_error)?;
            }
        }
        tx.execute(
            "UPDATE directory_meta SET revision = revision + 1 WHERE id = 1",
            [],
        )
        .map_err(store_error)?;
        let revision: i64 = tx
            .query_row(
                "SELECT revision FROM directory_meta WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .map_err(store_error)?;
        tx.commit().map_err(store_error)?;
        u64::try_from(revision).map_err(|_| corrupt("the directory revision is negative"))
    }

    pub(crate) fn home_route(
        &self,
        organisation_id: &str,
    ) -> Result<Option<OrganisationRoute>, CodedError> {
        let sql = format!(
            "SELECT {ROUTE_COLUMNS} FROM organisation_shard s JOIN cell c ON c.cell_id = s.cell_id \
             WHERE s.organisation_id = ?1 AND {HOME_SHARD}"
        );
        let mut routes = self.routes(&sql, params![organisation_id])?;
        Ok(routes.pop())
    }

    /// The home route of up to `limit` organisations of `provider_id`, ordered by organisation id.
    /// Fetches `limit + 1` rows so callers can reject truncated results explicitly.
    pub(crate) fn provider_routes(
        &self,
        provider_id: &str,
        limit: usize,
    ) -> Result<Vec<OrganisationRoute>, CodedError> {
        let sql = format!(
            "SELECT {ROUTE_COLUMNS} FROM provider_member p \
             JOIN organisation_shard s ON s.organisation_id = p.organisation_id \
             JOIN cell c ON c.cell_id = s.cell_id \
             WHERE p.provider_id = ?1 AND {HOME_SHARD} \
             ORDER BY s.organisation_id \
             LIMIT ?2"
        );
        let fetch_cap = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        self.routes(&sql, params![provider_id, fetch_cap])
    }

    fn routes<P>(&self, sql: &str, query_params: P) -> Result<Vec<OrganisationRoute>, CodedError>
    where
        P: rusqlite::Params,
    {
        let connection = self.connection();
        let mut statement = connection.prepare(sql).map_err(store_error)?;
        let rows = statement
            .query_map(query_params, |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })
            .map_err(store_error)?;
        let mut routes = Vec::new();
        for row in rows {
            let (organisation_id, cell_id, cell_origin, region, state, revision) =
                row.map_err(store_error)?;
            routes.push(OrganisationRoute {
                organisation_id,
                cell_id,
                cell_origin,
                region,
                directory_rev: u64::try_from(revision)
                    .map_err(|_| corrupt("the directory revision is negative"))?,
                state: parse_state(&state)?,
            });
        }
        Ok(routes)
    }

    fn connection(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

fn parse_state(text: &str) -> Result<ShardState, CodedError> {
    match text {
        "active" => Ok(ShardState::Active),
        "draining" => Ok(ShardState::Draining),
        other => Err(corrupt(&format!("shard state `{other}` is not known"))),
    }
}

fn store_error(err: rusqlite::Error) -> CodedError {
    store_error_text(err.to_string())
}

fn store_error_text(detail: String) -> CodedError {
    CodedError::new(
        CODE_ROUTER_STORE,
        format!("The router directory could not be read or written: {detail}."),
        "Check that the directory file is writable by the router and not corrupt.",
    )
}

fn corrupt(detail: &str) -> CodedError {
    CodedError::new(
        CODE_ROUTER_DIRECTORY,
        format!("The router directory holds an invalid row: {detail}."),
        "Import the directory declaration again.",
    )
}
