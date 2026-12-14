// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use grdr_crypto::{Sha256Hasher, sha256_hex};
use grdr_model::CodedError;
use grdr_ports::operator_namespaces::{OPERATOR_ONLY_NAMESPACES, is_operator_only_namespace};
use grdr_ports::{
    DeviceRepo, FindingRepo, KvSnapshotRepo, OperatorKvRepo, OrgId, PolicyRepo,
    SQLITE_CORE_TABLES_SQL, SessionSummaryRepo, SingleCtx, TenantCtx, UserRepo,
};
use grdr_rel_postgres::PostgresRelationalStore;
use grdr_rel_sqlite::SqliteRelationalStore;
use serde::Serialize;

use crate::server_migrate::source::{migrate_sql_err, open_sqlite_readonly, table_exists};
use crate::server_migrate::state::{DigestAlgorithm, ParityRecord};
use crate::server_migrate::{CODE_MIGRATE_SOURCE_INVALID, CODE_MIGRATE_TARGET_NOT_EMPTY};

/// The schema ledger; the target keeps its own.
const SCHEMA_LEDGER_TABLE: &str = "schema_migrations";
const KV_TABLE: &str = "tenant_kv";
/// The operator realm (`D-70`) has no organisation, so it is copied once, outside every tenant.
const OPERATOR_KV_TABLE: &str = "operator_kv";

/// Per-row sha256 digests of a stage's source and target, so parity ignores row order and
/// memory grows by one digest per row rather than by the row itself.
#[derive(Default)]
pub(super) struct RowLedger {
    tables: BTreeMap<String, (Vec<String>, Vec<String>)>,
}

impl RowLedger {
    pub(super) fn records(self, wrote: bool) -> Vec<ParityRecord> {
        self.tables
            .into_iter()
            .map(|(item, (mut src, mut dst))| {
                src.sort();
                dst.sort();
                ParityRecord {
                    item,
                    digest_algorithm: DigestAlgorithm::Sha256,
                    source_count: len_u64(&src),
                    target_count: len_u64(&dst),
                    source_digest: digest(&src),
                    target_digest: if wrote { digest(&dst) } else { String::new() },
                }
            })
            .collect()
    }

    fn add(&mut self, item: &str, source: Vec<String>, target: Vec<String>) {
        let entry = self.tables.entry(item.to_string()).or_default();
        entry.0.extend(source);
        entry.1.extend(target);
    }
}

/// The tables `grdr_ports::SQLITE_CORE_TABLES_SQL` declares, in declaration order.
pub(super) fn core_tables() -> Vec<&'static str> {
    SQLITE_CORE_TABLES_SQL
        .split("CREATE TABLE IF NOT EXISTS ")
        .skip(1)
        .filter_map(|rest| rest.split(|c: char| c.is_whitespace() || c == '(').next())
        .filter(|name| !name.is_empty())
        .collect()
}

/// Whether this release copies `table` through the repository ports.
pub(super) fn copies_table(table: &str) -> bool {
    matches!(
        table,
        "device" | "session_summary" | "finding" | "policy_pack" | "user_profile" | KV_TABLE
    )
}

/// Refuses a relational store holding rows in a table the migration would not move. The
/// schema ledger and full-text indexes (virtual tables and their shadow tables) are rebuilt
/// by the target, so they are not data.
pub(super) fn check_source_tables(rel_path: &Path) -> Result<(), CodedError> {
    let conn = open_sqlite_readonly(rel_path)?;
    let mut stmt = conn
        .prepare("SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .map_err(migrate_sql_err)?;
    let tables: Vec<(String, String)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(migrate_sql_err)?
        .collect::<Result<_, _>>()
        .map_err(migrate_sql_err)?;
    let virtual_tables: Vec<&str> = tables
        .iter()
        .filter(|(_, sql)| sql.to_ascii_uppercase().starts_with("CREATE VIRTUAL TABLE"))
        .map(|(name, _)| name.as_str())
        .collect();
    let core = core_tables();
    let mut stranded = Vec::new();
    for (name, _) in &tables {
        let is_index = virtual_tables
            .iter()
            .any(|vt| name == vt || name.starts_with(&format!("{vt}_")));
        let moved =
            (core.contains(&name.as_str()) && copies_table(name)) || name == OPERATOR_KV_TABLE;
        if is_index || moved || name == SCHEMA_LEDGER_TABLE {
            continue;
        }
        let rows: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM \"{}\"", name.replace('"', "\"\"")),
                [],
                |r| r.get(0),
            )
            .map_err(migrate_sql_err)?;
        if rows > 0 {
            stranded.push(format!("{name} ({rows} rows)"));
        }
    }
    if stranded.is_empty() {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_MIGRATE_SOURCE_INVALID,
        format!(
            "The relational store holds tables this release cannot migrate: {}.",
            stranded.join(", ")
        ),
        "Upgrade grdr to the release that wrote this data directory, then migrate.",
    ))
}

/// Organisations that own any relational row in the embedded store.
pub(super) fn discover_organisations(rel_path: &Path) -> Result<Vec<OrgId>, CodedError> {
    let conn = open_sqlite_readonly(rel_path)?;
    let mut orgs = BTreeSet::new();
    for table in core_tables() {
        if !table_exists(&conn, table)? {
            continue;
        }
        let mut stmt = conn
            .prepare(&format!("SELECT DISTINCT organisation_id FROM \"{table}\""))
            .map_err(migrate_sql_err)?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(migrate_sql_err)?;
        for item in rows {
            orgs.insert(OrgId::new(item.map_err(migrate_sql_err)?)?);
        }
    }
    Ok(orgs.into_iter().collect())
}

/// Fails when the target already holds rows for this organisation.
pub(super) fn ensure_target_org_empty(
    dst: &PostgresRelationalStore,
    rel_path: &Path,
    org: &SingleCtx,
) -> Result<(), CodedError> {
    let occupied: Vec<String> = read_rows(dst, rel_path, org)?
        .into_iter()
        .filter(|(_, rows)| !rows.is_empty())
        .map(|(name, _)| name)
        .collect();
    if occupied.is_empty() {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_MIGRATE_TARGET_NOT_EMPTY,
        format!(
            "The target database already holds data for organisation `{}` ({}).",
            org.organisation_id().as_str(),
            occupied.join(", ")
        ),
        "Migrate into an empty database, or pass --resume to finish a run this tool started.",
    ))
}

/// Fails when the target's operator realm already holds rows: a cluster that has started seeds
/// its own governance and audit chain, and an import must never replace them.
pub(super) fn ensure_target_operator_empty(
    dst: &PostgresRelationalStore,
    rel_path: &Path,
) -> Result<(), CodedError> {
    let mut namespaces: BTreeSet<String> = operator_namespaces(rel_path)?.into_iter().collect();
    namespaces.extend(OPERATOR_ONLY_NAMESPACES.iter().map(|ns| (*ns).to_string()));
    let mut occupied = Vec::new();
    for ns in namespaces {
        if !dst.list_operator_kv(&ns)?.is_empty() {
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

/// Copies one organisation's relational rows and key-value entries, then reads them back.
pub(super) fn copy_org(
    src: &SqliteRelationalStore,
    dst: Option<&PostgresRelationalStore>,
    rel_path: &Path,
    org: &SingleCtx,
    ledger: &mut RowLedger,
) -> Result<(), CodedError> {
    let read = TenantCtx::Single(org.clone());
    if let Some(dst) = dst {
        for table in core_tables() {
            match table {
                "device" => {
                    for row in src.list_devices(&read)? {
                        dst.upsert_device(org, &row)?;
                    }
                }
                "session_summary" => {
                    for row in src.list_session_summaries(&read)? {
                        dst.upsert_session_summary(org, &row)?;
                    }
                }
                "finding" => {
                    for row in src.list_findings(&read)? {
                        dst.upsert_finding(org, &row)?;
                    }
                }
                "policy_pack" => {
                    for row in src.list_packs(&read)? {
                        dst.upsert_pack(org, &row)?;
                    }
                }
                "user_profile" => {
                    for row in src.list_users(&read)? {
                        dst.upsert_user(org, &row)?;
                    }
                }
                KV_TABLE => {
                    for ns in kv_namespaces(rel_path, org)? {
                        for (key, value) in src.list_kv(&read, &ns)? {
                            dst.put_kv(org, &ns, &key, &value)?;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let source = read_rows(src, rel_path, org)?;
    let mut target: BTreeMap<String, Vec<String>> = match dst {
        Some(dst) => read_rows(dst, rel_path, org)?.into_iter().collect(),
        None => BTreeMap::new(),
    };
    for (item, rows) in source {
        let target_rows = target.remove(&item).unwrap_or_default();
        ledger.add(&item, rows, target_rows);
    }
    Ok(())
}

/// Copies the operator realm's key-value rows into the target's `operator_kv`, never through a
/// tenant context, then reads them back.
pub(super) fn copy_operator(
    src: &SqliteRelationalStore,
    dst: Option<&PostgresRelationalStore>,
    rel_path: &Path,
    ledger: &mut RowLedger,
) -> Result<(), CodedError> {
    for ns in operator_namespaces(rel_path)? {
        let entries = src.list_operator_kv(&ns)?;
        let target = match dst {
            Some(dst) => {
                for (key, value) in &entries {
                    dst.put_operator_kv(&ns, key, value)?;
                }
                kv_digests(&dst.list_operator_kv(&ns)?)
            }
            None => Vec::new(),
        };
        ledger.add(&format!("operator_kv:{ns}"), kv_digests(&entries), target);
    }
    Ok(())
}

/// Row digests per parity item: one item per table, and one per key-value namespace.
fn read_rows<S>(
    store: &S,
    rel_path: &Path,
    org: &SingleCtx,
) -> Result<Vec<(String, Vec<String>)>, CodedError>
where
    S: DeviceRepo + SessionSummaryRepo + FindingRepo + PolicyRepo + UserRepo + KvSnapshotRepo,
{
    let read = TenantCtx::Single(org.clone());
    let mut out = Vec::new();
    for table in core_tables() {
        let rows = match table {
            "device" => json_digests(&store.list_devices(&read)?)?,
            "session_summary" => json_digests(&store.list_session_summaries(&read)?)?,
            "finding" => json_digests(&store.list_findings(&read)?)?,
            "policy_pack" => json_digests(&store.list_packs(&read)?)?,
            "user_profile" => json_digests(&store.list_users(&read)?)?,
            KV_TABLE => {
                for ns in kv_namespaces(rel_path, org)? {
                    let entries = store.list_kv(&read, &ns)?;
                    out.push((format!("kv:{ns}"), kv_digests(&entries)));
                }
                continue;
            }
            _ => continue,
        };
        out.push((table.to_string(), rows));
    }
    Ok(out)
}

fn kv_namespaces(rel_path: &Path, org: &SingleCtx) -> Result<Vec<String>, CodedError> {
    let conn = open_sqlite_readonly(rel_path)?;
    let mut stmt = conn
        .prepare(
            "SELECT DISTINCT namespace FROM tenant_kv WHERE organisation_id = ?1 ORDER BY namespace",
        )
        .map_err(migrate_sql_err)?;
    stmt.query_map(rusqlite::params![org.organisation_id().as_str()], |r| {
        r.get::<_, String>(0)
    })
    .map_err(migrate_sql_err)?
    .collect::<Result<Vec<String>, _>>()
    .map(|namespaces| {
        // Operator state an older release left in `tenant_kv` stays behind: the operator realm
        // never travels inside a tenant.
        namespaces
            .into_iter()
            .filter(|ns| !is_operator_only_namespace(ns))
            .collect()
    })
    .map_err(migrate_sql_err)
}

fn operator_namespaces(rel_path: &Path) -> Result<Vec<String>, CodedError> {
    let conn = open_sqlite_readonly(rel_path)?;
    if !table_exists(&conn, OPERATOR_KV_TABLE)? {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare("SELECT DISTINCT namespace FROM operator_kv ORDER BY namespace")
        .map_err(migrate_sql_err)?;
    stmt.query_map([], |r| r.get::<_, String>(0))
        .map_err(migrate_sql_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(migrate_sql_err)
}

fn json_digests<T: Serialize>(items: &[T]) -> Result<Vec<String>, CodedError> {
    items
        .iter()
        .map(|item| {
            serde_json::to_vec(item)
                .map(|bytes| sha256_hex(&bytes))
                .map_err(|e| {
                    CodedError::new(
                        CODE_MIGRATE_SOURCE_INVALID,
                        format!("Failed encoding a record for verification: {e}"),
                        "Inspect the source relational records.",
                    )
                })
        })
        .collect()
}

/// PostgreSQL keeps values as `JSONB`, which drops whitespace and reorders keys, so values are
/// digested in a canonical form. Numbers pass through `serde_json`'s `f64`/`u64` model, which
/// loses nothing for values the server itself serialised.
fn kv_digests(entries: &[(String, String)]) -> Vec<String> {
    entries
        .iter()
        .map(|(k, v)| sha256_hex(format!("{k}\u{1f}{}", canonical_json(v)).as_bytes()))
        .collect()
}

fn canonical_json(value: &str) -> String {
    serde_json::from_str::<serde_json::Value>(value)
        .map(|v| sorted_keys(v).to_string())
        .unwrap_or_else(|_| value.to_string())
}

/// `cedar-policy-core` turns on `serde_json/preserve_order` workspace-wide, so a parsed object
/// keeps its input key order and has to be sorted here.
pub(super) fn sorted_keys(value: serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut fields: Vec<_> = map.into_iter().map(|(k, v)| (k, sorted_keys(v))).collect();
            fields.sort_by(|a, b| a.0.cmp(&b.0));
            serde_json::Value::Object(fields.into_iter().collect())
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.into_iter().map(sorted_keys).collect())
        }
        other => other,
    }
}

fn digest(rows: &[String]) -> String {
    let mut hasher = Sha256Hasher::new();
    for row in rows {
        hasher.update(row.as_bytes());
        hasher.update(&[0x1e]);
    }
    hasher.finalize_hex()
}

fn len_u64<T>(items: &[T]) -> u64 {
    u64::try_from(items.len()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_declared_core_table_is_migrated() {
        let tables = core_tables();
        assert!(
            tables.contains(&"device") && tables.contains(&KV_TABLE),
            "{tables:?}"
        );
        for table in tables {
            assert!(
                copies_table(table),
                "core table `{table}` has no migration copier"
            );
        }
    }

    #[test]
    fn kv_parity_ignores_jsonb_key_order_and_whitespace_but_not_values() {
        let source = kv_digests(&[(
            "k".into(),
            r#"{ "b": [1, {"d":2,"c":3}], "a": "x" }"#.into(),
        )]);
        let jsonb = kv_digests(&[(
            "k".into(),
            r#"{"a": "x", "b": [1, {"c": 3, "d": 2}]}"#.into(),
        )]);
        assert_eq!(source, jsonb);
        let changed = kv_digests(&[(
            "k".into(),
            r#"{"a": "x", "b": [1, {"c": 3, "d": 4}]}"#.into(),
        )]);
        assert_ne!(source, changed);
        let big = kv_digests(&[("k".into(), u64::MAX.to_string())]);
        let near = kv_digests(&[("k".into(), (u64::MAX - 1).to_string())]);
        assert_ne!(big, near, "integers keep full u64 precision");
    }
}
