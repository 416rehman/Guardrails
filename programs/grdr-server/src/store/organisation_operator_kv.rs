// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The operator realm's `operator_kv` lives beside the organisation directory and is reached
//! through the same store: the embedded directory file, or the operator database role in a
//! cluster. No tenant store can read or write it (`D-70`).

use grdr_model::CodedError;
use grdr_ports::OperatorKvRepo;
use jiff::Timestamp;
use rusqlite::{OptionalExtension as _, params};

use super::organisation::{DirectoryBackend, OrganisationDirectory, lock, storage_error};

impl OperatorKvRepo for OrganisationDirectory {
    fn put_operator_kv(
        &self,
        namespace: &str,
        key: &str,
        value_json: &str,
    ) -> Result<(), CodedError> {
        match &self.backend {
            DirectoryBackend::Embedded(conn) => {
                lock(conn)?
                    .execute(
                        "INSERT INTO operator_kv (namespace, entry_key, value_json, updated_at)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT (namespace, entry_key) DO UPDATE SET
                           value_json = excluded.value_json, updated_at = excluded.updated_at",
                        params![namespace, key, value_json, Timestamp::now().to_string()],
                    )
                    .map_err(storage_error)?;
                Ok(())
            }
            DirectoryBackend::Postgres(store) => store.put_operator_kv(namespace, key, value_json),
        }
    }

    fn put_operator_kv_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: Option<&str>,
        value_json: &str,
    ) -> Result<bool, CodedError> {
        let conn = match &self.backend {
            DirectoryBackend::Embedded(conn) => conn,
            DirectoryBackend::Postgres(store) => {
                return store.put_operator_kv_if_unchanged(namespace, key, expected, value_json);
            }
        };
        let now = Timestamp::now().to_string();
        let guard = lock(conn)?;
        let changed = match expected {
            None => guard.execute(
                "INSERT INTO operator_kv (namespace, entry_key, value_json, updated_at)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT (namespace, entry_key) DO NOTHING",
                params![namespace, key, value_json, now],
            ),
            Some(previous) => guard.execute(
                "UPDATE operator_kv SET value_json = ?3, updated_at = ?4
                 WHERE namespace = ?1 AND entry_key = ?2 AND value_json = ?5",
                params![namespace, key, value_json, now, previous],
            ),
        }
        .map_err(storage_error)?;
        Ok(changed == 1)
    }

    fn get_operator_kv(&self, namespace: &str, key: &str) -> Result<Option<String>, CodedError> {
        match &self.backend {
            DirectoryBackend::Embedded(conn) => lock(conn)?
                .query_row(
                    "SELECT value_json FROM operator_kv WHERE namespace = ?1 AND entry_key = ?2",
                    params![namespace, key],
                    |row| row.get(0),
                )
                .optional()
                .map_err(storage_error),
            DirectoryBackend::Postgres(store) => store.get_operator_kv(namespace, key),
        }
    }

    fn list_operator_kv(&self, namespace: &str) -> Result<Vec<(String, String)>, CodedError> {
        match &self.backend {
            DirectoryBackend::Embedded(conn) => {
                let guard = lock(conn)?;
                let mut stmt = guard
                    .prepare(
                        "SELECT entry_key, value_json FROM operator_kv WHERE namespace = ?1
                         ORDER BY entry_key ASC",
                    )
                    .map_err(storage_error)?;
                let rows = stmt
                    .query_map(params![namespace], |row| Ok((row.get(0)?, row.get(1)?)))
                    .map_err(storage_error)?;
                rows.collect::<Result<Vec<_>, _>>().map_err(storage_error)
            }
            DirectoryBackend::Postgres(store) => store.list_operator_kv(namespace),
        }
    }

    fn delete_operator_kv(&self, namespace: &str, key: &str) -> Result<(), CodedError> {
        match &self.backend {
            DirectoryBackend::Embedded(conn) => {
                lock(conn)?
                    .execute(
                        "DELETE FROM operator_kv WHERE namespace = ?1 AND entry_key = ?2",
                        params![namespace, key],
                    )
                    .map_err(storage_error)?;
                Ok(())
            }
            DirectoryBackend::Postgres(store) => store.delete_operator_kv(namespace, key),
        }
    }

    fn delete_operator_kv_if_unchanged(
        &self,
        namespace: &str,
        key: &str,
        expected: &str,
    ) -> Result<bool, CodedError> {
        match &self.backend {
            DirectoryBackend::Embedded(conn) => {
                let deleted = lock(conn)?
                    .execute(
                        "DELETE FROM operator_kv
                         WHERE namespace = ?1 AND entry_key = ?2 AND value_json = ?3",
                        params![namespace, key, expected],
                    )
                    .map_err(storage_error)?;
                Ok(deleted == 1)
            }
            DirectoryBackend::Postgres(store) => {
                store.delete_operator_kv_if_unchanged(namespace, key, expected)
            }
        }
    }
}
