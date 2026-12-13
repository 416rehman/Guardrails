// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use rusqlite::{Connection, TransactionBehavior};

use grdr_model::CodedError;
use grdr_ports::{
    CODE_MIGRATION_LOCK_TIMEOUT, DialectMigration, MigrationPhase, MigrationRecord, MigrationStep,
    RelationalStorePort, STEP_CORE_TABLES, STEP_DEVICE_LAST_SEEN_INDEX, STEP_ENTITY_SEARCH,
    STEP_JOBS_AND_OUTBOX, SchemaApply, SchemaLedger, SchemaReport, SchemaStatus, run_schema,
};

use crate::config::{CODE_PG_CONFIG, CODE_PG_MIGRATION, CODE_PG_RLS};
use crate::migrations::{OFFLINE_MIGRATIONS, POSTGRES_MIGRATIONS};
use crate::store::{PostgresRelationalStore, StoreBackend, pg_sql_err};
use crate::wire::PgWireConnection;

// Mixed releases must contend on the same lock during an upgrade.
const SCHEMA_LOCK_KEY: i64 = 0x6772_6472_6d69_6772;
const PG_LEDGER_EXISTS_SQL: &str = "SELECT COALESCE(
    (SELECT CASE WHEN relnamespace = to_regnamespace(current_schema()) AND relkind = 'r'
                 THEN 'true' ELSE 'invalid' END
     FROM pg_class WHERE oid = to_regclass('schema_migrations')),
    'false'
)";

const PG_RUNTIME_ROLE_SQL: &str = "SELECT (
    NOT EXISTS (
        SELECT FROM pg_roles AS reachable
        WHERE pg_has_role(reachable.oid, 'MEMBER')
          AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolreplication
               OR EXISTS (
                   SELECT FROM pg_database AS db
                   WHERE db.datname = current_database()
                     AND (reachable.oid = db.datdba
                          OR has_database_privilege(reachable.oid, db.oid, 'CREATE'))
               )
               OR EXISTS (
                   SELECT FROM pg_namespace AS ns
                   WHERE (ns.nspname = ANY(current_schemas(false))
                          OR ns.oid = to_regnamespace(current_schema()))
                     AND (reachable.oid = ns.nspowner
                          OR has_schema_privilege(reachable.oid, ns.oid, 'CREATE'))
               )
               OR EXISTS (
                   SELECT FROM pg_class AS ledger
                   WHERE ledger.relnamespace = to_regnamespace(current_schema())
                     AND ledger.relkind = 'r'
                     AND ledger.relname = 'schema_migrations'
                     AND pg_table_is_visible(ledger.oid)
                     AND (has_table_privilege(reachable.oid, ledger.oid, 'INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES')
                          OR has_any_column_privilege(reachable.oid, ledger.oid, 'INSERT, UPDATE'))
               )
               OR EXISTS (
                   SELECT FROM pg_class AS key_tbl
                   WHERE key_tbl.relnamespace = to_regnamespace(current_schema())
                     AND key_tbl.relkind = 'r'
                     AND key_tbl.relname = 'grdr_delivery_key'
                     AND pg_table_is_visible(key_tbl.oid)
                     AND (has_table_privilege(reachable.oid, key_tbl.oid, 'UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES')
                          OR has_any_column_privilege(reachable.oid, key_tbl.oid, 'UPDATE'))
               )
               OR EXISTS (
                   SELECT FROM pg_class AS fence_seq
                   WHERE fence_seq.relnamespace = to_regnamespace(current_schema())
                     AND fence_seq.relkind = 'S'
                     AND fence_seq.relname = 'grdr_job_fence'
                     AND pg_table_is_visible(fence_seq.oid)
                     AND has_sequence_privilege(reachable.oid, fence_seq.oid, 'UPDATE')
               )
               OR EXISTS (
                   SELECT FROM pg_class AS tbl
                   WHERE (tbl.relnamespace = to_regnamespace(current_schema())
                          OR pg_table_is_visible(tbl.oid))
                     AND tbl.relkind IN ('r', 'p')
                     AND tbl.relnamespace IS DISTINCT FROM to_regnamespace('pg_catalog')
                     AND tbl.relnamespace IS DISTINCT FROM to_regnamespace('information_schema')
                     AND has_table_privilege(reachable.oid, tbl.oid, 'TRUNCATE, TRIGGER, REFERENCES')
               ))
    )
    AND EXISTS (
        SELECT FROM pg_class
        WHERE relnamespace = to_regnamespace(current_schema())
          AND relkind = 'r'
          AND pg_table_is_visible(oid)
          AND relname = 'grdr_delivery_key'
    )
    AND EXISTS (
        SELECT FROM pg_class
        WHERE relnamespace = to_regnamespace(current_schema())
          AND relkind = 'r'
          AND pg_table_is_visible(oid)
          AND relname = 'outbox_circuit'
    )
    AND EXISTS (
        SELECT FROM pg_class
        WHERE relnamespace = to_regnamespace(current_schema())
          AND relkind = 'r'
          AND pg_table_is_visible(oid)
          AND relname = 'outbox_destination'
    )
    AND EXISTS (
        SELECT FROM pg_class
        WHERE relnamespace = to_regnamespace(current_schema())
          AND relkind = 'S'
          AND pg_table_is_visible(oid)
          AND relname = 'grdr_job_fence'
    )
    AND EXISTS (
        SELECT FROM pg_class AS op_tbl
        JOIN pg_policy AS op_pol ON op_pol.polrelid = op_tbl.oid
        WHERE op_tbl.relnamespace = to_regnamespace(current_schema())
          AND op_tbl.relkind = 'r'
          AND pg_table_is_visible(op_tbl.oid)
          AND op_tbl.relname = 'operator_kv'
          AND op_tbl.relrowsecurity
          AND op_tbl.relforcerowsecurity
          AND op_pol.polname = 'operator_kv_realm_rls'
          AND op_pol.polcmd = '*'
          AND op_pol.polpermissive
          AND pg_get_expr(op_pol.polqual, op_tbl.oid) = '(current_setting(''grdr.realm''::text, true) = ''operator''::text)'
          AND pg_get_expr(op_pol.polwithcheck, op_tbl.oid) = '(current_setting(''grdr.realm''::text, true) = ''operator''::text)'
          AND NOT EXISTS (
              SELECT FROM pg_policy AS extra_pol
              WHERE extra_pol.polrelid = op_tbl.oid
                AND extra_pol.polname <> 'operator_kv_realm_rls'
          )
    )
    AND NOT EXISTS (
        SELECT FROM pg_class
        WHERE (relnamespace = to_regnamespace(current_schema()) OR pg_table_is_visible(oid))
          AND relkind IN ('r', 'p', 'S', 'v', 'm', 'f')
          AND pg_has_role(relowner, 'MEMBER')
    )
    AND NOT EXISTS (
        SELECT FROM pg_class AS tenant
        JOIN pg_attribute AS attr ON attr.attrelid = tenant.oid
        WHERE (tenant.relnamespace = to_regnamespace(current_schema())
               OR pg_table_is_visible(tenant.oid))
          AND tenant.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND attr.attname = 'organisation_id' AND NOT attr.attisdropped
          AND NOT (
              tenant.relname IN ('delegation_snapshot', 'outbox_schedule', 'token_use_schedule')
              AND tenant.relnamespace = to_regnamespace(current_schema())
              AND tenant.relkind = 'r'
              AND pg_table_is_visible(tenant.oid)
          )
          AND (NOT tenant.relrowsecurity OR NOT tenant.relforcerowsecurity
               OR NOT pg_table_is_visible(tenant.oid))
    )
)::text";

// Default grants for application tables must leave the ledger read-only.
const PG_LEDGER_SQL: &str = "DO $ledger$
DECLARE
    acl record;
    grantee_sql text;
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_class
        WHERE relnamespace = to_regnamespace(current_schema())
          AND relname = 'schema_migrations'
    ) THEN
        RETURN;
    END IF;
    CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        phase TEXT NOT NULL,
        release TEXT NOT NULL,
        requires INTEGER NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    FOR acl IN
        SELECT DISTINCT grants.grantee, grants.privilege_type
        FROM pg_class AS ledger CROSS JOIN LATERAL aclexplode(ledger.relacl) AS grants
        WHERE ledger.relnamespace = to_regnamespace(current_schema())
          AND ledger.relname = 'schema_migrations'
          AND grants.grantee <> ledger.relowner AND grants.privilege_type <> 'SELECT'
    LOOP
        grantee_sql := CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
                            ELSE quote_ident(pg_get_userbyid(acl.grantee)) END;
        EXECUTE format('REVOKE %s ON schema_migrations FROM %s', acl.privilege_type, grantee_sql);
    END LOOP;
END
$ledger$;";

pub(crate) const PG_LEDGER_SELECT_SQL: &str =
    "SELECT version::text, name, phase, to_jsonb(m)->>'release',
            to_jsonb(m)->>'requires', applied_at::text, (NOT (to_jsonb(m) ? 'requires'))::text
     FROM schema_migrations AS m ORDER BY version ASC";

const LEGACY_STEPS: &[(&str, MigrationPhase, &MigrationStep)] = &[
    (
        "0001_expand_core_tables_and_rls",
        MigrationPhase::Expand,
        &STEP_CORE_TABLES,
    ),
    (
        "0002_expand_entity_search_index",
        MigrationPhase::Expand,
        &STEP_ENTITY_SEARCH,
    ),
    (
        "0003_contract_active_device_index",
        MigrationPhase::Contract,
        &STEP_DEVICE_LAST_SEEN_INDEX,
    ),
    (
        "0004_expand_jobs_and_outbox",
        MigrationPhase::Expand,
        &STEP_JOBS_AND_OUTBOX,
    ),
];

const OFFLINE_LEDGER_SQL: &str = "CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    phase TEXT NOT NULL,
    release TEXT NOT NULL,
    requires INTEGER NOT NULL,
    applied_at TEXT NOT NULL
);";

struct PgLedger<'c> {
    conn: &'c mut PgWireConnection,
}

struct OfflineLedger<'t> {
    tx: &'t rusqlite::Transaction<'t>,
}

#[derive(Debug, Clone, Copy)]
struct LockTiming {
    wait: Duration,
    poll: Duration,
}

impl PgLedger<'_> {
    fn upgrade_legacy(&mut self, catalogue: &[DialectMigration]) -> Result<(), CodedError> {
        let rows = self.conn.simple_query(
            "SELECT (count(*) > 0 AND NOT bool_or(attname = 'requires'))::text
             FROM pg_attribute
             WHERE attrelid = (
                 SELECT oid FROM pg_class
                 WHERE relnamespace = to_regnamespace(current_schema())
                   AND relname = 'schema_migrations'
                   AND relkind = 'r'
             )
               AND attnum > 0 AND NOT attisdropped",
        )?;
        if first_cell(&rows) != Some("true") {
            return Ok(());
        }

        SchemaStatus::compute(catalogue, self.applied()?)?.ensure_runnable()?;
        let mut sql = String::from(
            "BEGIN;
             ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS release TEXT;
             ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS requires INTEGER;
             DO $ledger_acl$
             DECLARE
                 acl record;
                 grantee_sql text;
             BEGIN
                 FOR acl IN
                     SELECT DISTINCT grants.grantee, grants.privilege_type
                     FROM pg_class AS ledger CROSS JOIN LATERAL aclexplode(ledger.relacl) AS grants
                     WHERE ledger.relnamespace = to_regnamespace(current_schema())
                       AND ledger.relname = 'schema_migrations'
                       AND grants.grantee <> ledger.relowner AND grants.privilege_type <> 'SELECT'
                 LOOP
                     grantee_sql := CASE WHEN acl.grantee = 0 THEN 'PUBLIC'
                                         ELSE quote_ident(pg_get_userbyid(acl.grantee)) END;
                     EXECUTE format('REVOKE %s ON schema_migrations FROM %s', acl.privilege_type, grantee_sql);
                 END LOOP;
             END $ledger_acl$;",
        );
        for (old_name, _, step) in LEGACY_STEPS {
            let _ = write!(
                sql,
                "UPDATE schema_migrations SET name = '{}', phase = '{}', release = '{}', requires = {}
                 WHERE version = {} AND name = '{}';",
                sql_literal(step.name),
                step.phase.as_str(),
                sql_literal(step.release),
                step.requires,
                step.version,
                sql_literal(old_name),
            );
        }
        sql.push_str("COMMIT;");
        self.conn.simple_query(&sql)?;
        Ok(())
    }
}

impl SchemaLedger for PgLedger<'_> {
    fn applied(&mut self) -> Result<Vec<MigrationRecord>, CodedError> {
        read_pg_ledger(|sql| self.conn.simple_query(sql))
    }

    fn apply(&mut self, step: &MigrationStep, sql: &str) -> Result<(), CodedError> {
        let batch = format!(
            "BEGIN;\n{PG_LEDGER_SQL}\n{sql}\nINSERT INTO schema_migrations (version, name, phase, release, requires) VALUES ({}, '{}', '{}', '{}', {});\nCOMMIT;",
            step.version,
            sql_literal(step.name),
            step.phase.as_str(),
            sql_literal(step.release),
            step.requires,
        );
        self.conn.simple_query(&batch).map_err(|e| {
            CodedError::new(
                CODE_PG_MIGRATION,
                format!(
                    "Failed applying migration {} `{}`: {}",
                    step.version, step.name, e.message
                ),
                "Check the database error, then retry. The schema ledger records which steps committed.",
            )
        })?;
        Ok(())
    }
}

pub fn inspect_postgres_schema(
    query: impl FnMut(&str) -> Result<Vec<Vec<Option<String>>>, CodedError>,
) -> Result<SchemaStatus, CodedError> {
    SchemaStatus::compute(POSTGRES_MIGRATIONS, read_pg_ledger(query)?)
}

/// Checks schema readiness and runtime role least-privilege invariants without acquiring locks.
pub fn inspect_postgres_runtime_schema(
    mut query: impl FnMut(&str) -> Result<Vec<Vec<Option<String>>>, CodedError>,
) -> Result<SchemaStatus, CodedError> {
    let status = inspect_postgres_schema(&mut query)?;
    if status.ensure_ready().is_ok() {
        verify_runtime_role(&mut query)?;
    }
    Ok(status)
}

fn verify_runtime_role(
    mut query: impl FnMut(&str) -> Result<Vec<Vec<Option<String>>>, CodedError>,
) -> Result<(), CodedError> {
    if first_cell(&query(PG_RUNTIME_ROLE_SQL)?) == Some("true") {
        return Ok(());
    }
    Err(CodedError::new(
        CODE_PG_RLS,
        "The PostgreSQL runtime role or schema does not meet the storage isolation requirements.",
        "Use a separate migration owner, grant the runtime role least-privilege access, and verify that tenant tables have forced row security.",
    ))
}

fn read_pg_ledger(
    mut query: impl FnMut(&str) -> Result<Vec<Vec<Option<String>>>, CodedError>,
) -> Result<Vec<MigrationRecord>, CodedError> {
    match first_cell(&query(PG_LEDGER_EXISTS_SQL)?) {
        Some("true") => query(PG_LEDGER_SELECT_SQL)?
            .iter()
            .map(|cols| record_from_text(cols))
            .collect(),
        Some("false") => Ok(Vec::new()),
        _ => Err(CodedError::new(
            CODE_PG_MIGRATION,
            "PostgreSQL did not return the schema ledger status.",
            "Check PostgreSQL connectivity and database permissions.",
        )),
    }
}

impl SchemaLedger for OfflineLedger<'_> {
    fn applied(&mut self) -> Result<Vec<MigrationRecord>, CodedError> {
        read_offline_ledger(self.tx)
    }

    fn apply(&mut self, step: &MigrationStep, sql: &str) -> Result<(), CodedError> {
        self.tx
            .execute_batch(OFFLINE_LEDGER_SQL)
            .map_err(pg_sql_err)?;
        self.tx.execute_batch(sql).map_err(pg_sql_err)?;
        self.tx
            .execute(
                "INSERT INTO schema_migrations (version, name, phase, release, requires, applied_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    i64::from(step.version),
                    step.name,
                    step.phase.as_str(),
                    step.release,
                    i64::from(step.requires),
                    Timestamp::now().to_string()
                ],
            )
            .map_err(pg_sql_err)?;
        Ok(())
    }
}

impl PostgresRelationalStore {
    pub(crate) fn migration_schema_name(&self) -> Result<String, CodedError> {
        let rows = self
            .pool
            .as_ref()
            .map(|pool| {
                pool.execute_simple(
                    "SELECT current_schema()::text",
                    self.config.statement_timeout_ms,
                )
            })
            .transpose()?;
        rows.as_deref()
            .and_then(first_cell)
            .map(str::to_owned)
            .ok_or_else(|| {
                CodedError::new(
                    CODE_PG_CONFIG,
                    "PostgreSQL did not select an application schema.",
                    "Configure the same default schema for the migration and runtime roles.",
                )
            })
    }

    pub fn apply_schema(&self, apply: SchemaApply) -> Result<SchemaReport, CodedError> {
        self.apply_schema_catalogue(self.schema_catalogue(), apply)
    }

    pub fn schema_status(&self) -> Result<SchemaStatus, CodedError> {
        SchemaStatus::compute(self.schema_catalogue(), self.applied_migrations()?)
    }

    pub fn check_runtime_schema(&self) -> Result<(), CodedError> {
        let pool = self.pool.as_ref().ok_or_else(|| {
            CodedError::new(
                CODE_PG_CONFIG,
                "PostgreSQL startup requires a database connection.",
                "Provide the runtime postgres:// DSN.",
            )
        })?;
        let timing = LockTiming::from_limits()?;
        pool.with_session(self.config.statement_timeout_ms, |conn| {
            acquire_schema_lock(conn, timing)?;
            inspect_postgres_runtime_schema(|sql| conn.simple_query(sql))?.ensure_ready()
        })
    }

    /// Re-verifies ledger integrity and runtime role privileges for periodic health probes.
    pub fn check_runtime_schema_health(&self) -> Result<u32, CodedError> {
        let pool = self.pool.as_ref().ok_or_else(|| {
            CodedError::new(
                CODE_PG_CONFIG,
                "PostgreSQL health probe requires a database connection.",
                "Provide the runtime postgres:// DSN.",
            )
        })?;
        let timeout = self.config.statement_timeout_ms;
        let status = inspect_postgres_runtime_schema(|sql| pool.execute_simple(sql, timeout))?;
        status.ensure_ready()?;
        Ok(status.database_version)
    }

    pub fn apply_schema_catalogue(
        &self,
        catalogue: &[DialectMigration],
        apply: SchemaApply,
    ) -> Result<SchemaReport, CodedError> {
        match (&self.backend, &self.pool) {
            (StoreBackend::OfflineSqlite(_), _) => {
                let mut conn = self.lock_offline()?;
                migrate_offline(&mut conn, catalogue, apply)
            }
            (StoreBackend::WireTcp, Some(pool)) => {
                let timing = if apply == SchemaApply::Inspect {
                    None
                } else {
                    Some(LockTiming::from_limits()?)
                };
                pool.with_session(self.config.statement_timeout_ms, |conn| {
                    if let Some(timing) = timing {
                        acquire_schema_lock(conn, timing)?;
                    }
                    let mut ledger = PgLedger { conn };
                    if timing.is_some() {
                        ledger.upgrade_legacy(catalogue)?;
                    }
                    run_schema(&mut ledger, catalogue, apply)
                })
            }
            (StoreBackend::WireTcp, None) => Err(CodedError::new(
                CODE_PG_CONFIG,
                "PostgreSQL wire store has no connection pool.",
                "Connect with a postgres:// DSN.",
            )),
        }
    }

    fn schema_catalogue(&self) -> &'static [DialectMigration] {
        match self.backend {
            StoreBackend::OfflineSqlite(_) => OFFLINE_MIGRATIONS,
            StoreBackend::WireTcp => POSTGRES_MIGRATIONS,
        }
    }
}

impl LockTiming {
    fn from_limits() -> Result<Self, CodedError> {
        let limits = grdr_schema::limits::load_embedded_limits().map_err(|e| {
            CodedError::new(
                CODE_PG_CONFIG,
                format!("Failed loading contracts/limits.toml: {e}"),
                "Rebuild the program from a release with a valid limits file.",
            )
        })?;
        let relational = limits.server.relational;
        Ok(Self {
            wait: Duration::from_millis(relational.migration_lock_wait_ms),
            poll: Duration::from_millis(relational.migration_lock_poll_ms.max(1)),
        })
    }
}

pub(crate) fn migrate_offline(
    conn: &mut Connection,
    catalogue: &[DialectMigration],
    apply: SchemaApply,
) -> Result<SchemaReport, CodedError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Exclusive)
        .map_err(pg_sql_err)?;
    let report = run_schema(&mut OfflineLedger { tx: &tx }, catalogue, apply)?;
    tx.commit().map_err(pg_sql_err)?;
    Ok(report)
}

pub(crate) fn read_offline_ledger(conn: &Connection) -> Result<Vec<MigrationRecord>, CodedError> {
    let exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'",
            [],
            |row| row.get(0),
        )
        .map_err(pg_sql_err)?;
    if exists == 0 {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare(
            "SELECT CAST(version AS TEXT), name, phase, release, CAST(requires AS TEXT), applied_at
             FROM schema_migrations ORDER BY version ASC",
        )
        .map_err(pg_sql_err)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(vec![
                row.get::<_, Option<String>>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<String>>(5)?,
            ])
        })
        .map_err(pg_sql_err)?;
    let mut out = Vec::new();
    for item in rows {
        out.push(record_from_text(&item.map_err(pg_sql_err)?)?);
    }
    Ok(out)
}

pub(crate) fn record_from_text(cols: &[Option<String>]) -> Result<MigrationRecord, CodedError> {
    let text = |idx: usize| cols.get(idx).and_then(Option::as_deref).unwrap_or_default();
    let version = text(0).trim().parse::<u32>().map_err(|_| {
        CodedError::new(
            CODE_PG_MIGRATION,
            "schema_migrations holds a row without a valid version.",
            "Restore the database from a backup taken by this release.",
        )
    })?;
    let name = text(1);
    let phase = text(2);
    let release = text(3);
    let requires = text(4).trim().parse::<u32>().ok();
    let applied_at = text(5);
    if text(6) == "true"
        && let Some((_, _, step)) = LEGACY_STEPS.iter().find(|(old_name, old_phase, step)| {
            *old_name == name && old_phase.as_str() == phase && step.version == version
        })
    {
        return Ok(MigrationRecord {
            version,
            name: step.name.into(),
            phase: step.phase,
            release: step.release.into(),
            requires: step.requires,
            applied_at: applied_at.into(),
        });
    }
    Ok(MigrationRecord::from_stored(
        version,
        name.into(),
        phase,
        release.into(),
        requires,
        applied_at.into(),
    ))
}

fn acquire_schema_lock(conn: &mut PgWireConnection, timing: LockTiming) -> Result<(), CodedError> {
    let started = Instant::now();
    let probe = format!("SELECT pg_try_advisory_lock({SCHEMA_LOCK_KEY})::text;");
    loop {
        if first_cell(&conn.simple_query(&probe)?) == Some("true") {
            return Ok(());
        }
        if started.elapsed() >= timing.wait {
            return Err(CodedError::new(
                CODE_MIGRATION_LOCK_TIMEOUT,
                format!(
                    "Another server held the schema migration lock for more than {} ms.",
                    timing.wait.as_millis()
                ),
                "Wait for the other replica to finish migrating, then start this one again.",
            ));
        }
        std::thread::sleep(timing.poll);
    }
}

fn first_cell(rows: &[Vec<Option<String>>]) -> Option<&str> {
    rows.first()
        .and_then(|row| row.first())
        .and_then(|cell| cell.as_deref())
}

#[cfg(test)]
pub(crate) fn runtime_role_sql_for_test() -> &'static str {
    PG_RUNTIME_ROLE_SQL
}

#[cfg(test)]
pub(crate) fn ledger_sql_for_test() -> &'static str {
    PG_LEDGER_SQL
}

fn sql_literal(raw: &str) -> String {
    raw.replace('\'', "''")
}
