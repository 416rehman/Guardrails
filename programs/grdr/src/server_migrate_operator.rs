// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! Copies the operator realm (`D-70`) on its own path: `operator_kv` rows go to the destination's
//! `operator_kv`, never through a tenant context, and every copied row is read back and compared.

use std::path::Path;

use grdr_model::CodedError;
use grdr_ports::OperatorKvRepo;

use super::MigrationReport;
use super::lake;

pub const CODE_MIGRATE_OPERATOR_VERIFY: &str = "GRDR-MIGRATE-0006";

pub(super) fn copy_operator_kv(
    rel_path: &Path,
    src: &impl OperatorKvRepo,
    dst: Option<&impl OperatorKvRepo>,
    report: &mut MigrationReport,
) -> Result<(), CodedError> {
    for namespace in operator_namespaces(rel_path)? {
        for (key, value) in src.list_operator_kv(&namespace)? {
            if let Some(target) = dst {
                target.put_operator_kv(&namespace, &key, &value)?;
                verify_copied(target, &namespace, &key, &value)?;
            }
            report.operator_kv_entries_copied = report.operator_kv_entries_copied.saturating_add(1);
        }
    }
    Ok(())
}

fn operator_namespaces(rel_path: &Path) -> Result<Vec<String>, CodedError> {
    let conn = lake::open_sqlite_readonly(rel_path)?;
    let mut stmt = conn
        .prepare("SELECT DISTINCT namespace FROM operator_kv ORDER BY namespace")
        .map_err(lake::migrate_sql_err)?;
    stmt.query_map([], |r| r.get::<_, String>(0))
        .map_err(lake::migrate_sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(lake::migrate_sql_err)
}

/// The destination may store JSON in a canonical form, so the comparison is on parsed values.
fn verify_copied(
    target: &impl OperatorKvRepo,
    namespace: &str,
    key: &str,
    expected: &str,
) -> Result<(), CodedError> {
    let stored = target.get_operator_kv(namespace, key)?;
    let matches = stored.as_deref().is_some_and(|stored| {
        match (
            serde_json::from_str::<serde_json::Value>(stored),
            serde_json::from_str::<serde_json::Value>(expected),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => stored == expected,
        }
    });
    if matches {
        Ok(())
    } else {
        Err(CodedError::new(
            CODE_MIGRATE_OPERATOR_VERIFY,
            format!("Operator record `{namespace}/{key}` did not read back as copied."),
            "Check the destination database, drop the partial copy and run the migration again.",
        ))
    }
}
