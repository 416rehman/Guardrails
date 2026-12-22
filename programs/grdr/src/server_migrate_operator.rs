// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Moves the operator realm (`D-70`): the embedded server keeps `operator_kv` beside its
//! organisation directory, and a cluster reads it through the same operator role as the
//! directory, so it is copied there, outside every tenant.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use grdr_model::CodedError;
use grdr_ports::operator_namespaces::OPERATOR_ONLY_NAMESPACES;

use crate::server_migrate::CODE_MIGRATE_TARGET_NOT_EMPTY;
use crate::server_migrate::copy::{RowLedger, kv_digests};
use crate::server_migrate::organisations::DirectoryTarget;
use crate::server_migrate::source::{migrate_sql_err, open_sqlite_readonly, table_exists};

const OPERATOR_KV_TABLE: &str = "operator_kv";

/// The embedded operator realm: namespace to `(key, value)` rows.
pub(super) type OperatorRows = BTreeMap<String, Vec<(String, String)>>;

/// Reads `operator_kv` from the embedded directory file, or nothing when there is none.
pub(super) fn read_source(path: Option<&Path>) -> Result<OperatorRows, CodedError> {
    let Some(path) = path else {
        return Ok(OperatorRows::new());
    };
    let conn = open_sqlite_readonly(path)?;
    if !table_exists(&conn, OPERATOR_KV_TABLE)? {
        return Ok(OperatorRows::new());
    }
    let mut stmt = conn
        .prepare("SELECT namespace, entry_key, value_json FROM operator_kv ORDER BY namespace, entry_key")
        .map_err(migrate_sql_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })
        .map_err(migrate_sql_err)?;
    let mut out = OperatorRows::new();
    for row in rows {
        let (ns, key, value) = row.map_err(migrate_sql_err)?;
        out.entry(ns).or_default().push((key, value));
    }
    Ok(out)
}

/// Fails when the target's operator realm already holds rows: a cluster that has started seeds
/// its own governance and audit chain, and an import must never replace them.
pub(super) fn ensure_target_empty(
    dst: &dyn DirectoryTarget,
    source: &OperatorRows,
) -> Result<(), CodedError> {
    let mut namespaces: BTreeSet<&str> = source.keys().map(String::as_str).collect();
    namespaces.extend(OPERATOR_ONLY_NAMESPACES.iter().copied());
    let mut occupied = Vec::new();
    for ns in namespaces {
        if !dst.list_operator_kv(ns)?.is_empty() {
            occupied.push(ns);
        }
    }
    if occupied.is_empty() {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_MIGRATE_TARGET_NOT_EMPTY,
        format!(
            "The target database already holds operator realm state ({}).",
            occupied.join(", ")
        ),
        "Migrate into a database no cluster server has started against, or pass --resume to finish a run this tool started.",
    ))
}

/// Copies the operator rows through the directory role, then reads them back.
pub(super) fn copy(
    source: &OperatorRows,
    dst: Option<&dyn DirectoryTarget>,
    ledger: &mut RowLedger,
) -> Result<(), CodedError> {
    for (ns, entries) in source {
        let target = match dst {
            Some(dst) => {
                for (key, value) in entries {
                    dst.put_operator_kv(ns, key, value)?;
                }
                kv_digests(&dst.list_operator_kv(ns)?)
            }
            None => Vec::new(),
        };
        ledger.add(&format!("operator_kv:{ns}"), kv_digests(entries), target);
    }
    Ok(())
}
