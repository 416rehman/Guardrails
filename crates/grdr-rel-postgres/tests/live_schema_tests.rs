// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
//! Run with `--ignored` against a disposable empty database. Set `GRDR_TEST_PG_DSN`
//! for a superuser, `GRDR_TEST_PG_RUNTIME_DSN` for the unprivileged `grdr_runtime` role and
//! `GRDR_TEST_PG_OPERATOR_DSN` for the `grdr_operator` login.

use std::thread;

use grdr_model::CodedError;
use grdr_ports::{
    CODE_MIGRATION_PENDING, CODE_MIGRATION_SCHEMA_TOO_NEW, DeviceRepo, DialectMigration,
    KvSnapshotRepo, MigrationPhase, MigrationStep, OperatorKvRepo, OrgId, RelationalStorePort,
    SchemaApply, SingleCtx, TenantCtx,
};
use grdr_rel_postgres::{
    CODE_PG_RLS, POSTGRES_MIGRATIONS, PgConnectionPool, PostgresConfig, PostgresOperatorStore,
    PostgresRelationalStore,
};

const DSN_VAR: &str = "GRDR_TEST_PG_DSN";

const NEXT_EXPAND: MigrationStep = MigrationStep {
    version: 10,
    name: "0010_expand_device_tag",
    phase: MigrationPhase::Expand,
    release: "0.2.0",
    requires: 0,
};
const NEXT_CONTRACT: MigrationStep = MigrationStep {
    version: 11,
    name: "0011_contract_device_tag",
    phase: MigrationPhase::Contract,
    release: "0.3.0",
    requires: 10,
};

fn next_release() -> Vec<DialectMigration> {
    let mut list = POSTGRES_MIGRATIONS.to_vec();
    list.push(DialectMigration {
        step: &NEXT_EXPAND,
        sql: "ALTER TABLE device ADD COLUMN tag TEXT;",
    });
    list.push(DialectMigration {
        step: &NEXT_CONTRACT,
        sql: "ALTER TABLE device DROP COLUMN hostname;",
    });
    list
}

fn dsn() -> Option<String> {
    std::env::var(DSN_VAR).ok().filter(|v| !v.is_empty())
}

fn connect(dsn: &str) -> Result<PostgresRelationalStore, CodedError> {
    PostgresRelationalStore::connect(
        PostgresConfig::parse_dsn(dsn)?
            .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault),
    )
}

fn versions(store: &PostgresRelationalStore) -> Result<Vec<u32>, CodedError> {
    Ok(store
        .applied_migrations()?
        .iter()
        .map(|r| r.version)
        .collect())
}

#[test]
#[ignore = "needs GRDR_TEST_PG_DSN; run with --ignored"]
fn live_postgres_start_upgrade_and_rollback() {
    let dsn = dsn().unwrap_or_else(|| panic!("{DSN_VAR} must name an empty PostgreSQL database"));
    let runtime_dsn = std::env::var("GRDR_TEST_PG_RUNTIME_DSN").unwrap();
    let runtime = connect(&runtime_dsn).unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_MIGRATION_PENDING
    );

    let old = connect(&dsn).unwrap();
    let owner = PgConnectionPool::new(old.config()).unwrap();
    let timeout = old.config().statement_timeout_ms;
    owner
        .execute_simple(
            "ALTER DEFAULT PRIVILEGES GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO grdr_runtime;
             ALTER DEFAULT PRIVILEGES GRANT USAGE, SELECT ON SEQUENCES TO grdr_runtime;",
            timeout,
        )
        .unwrap();

    let handles: Vec<_> = (0..2)
        .map(|_| {
            let dsn = dsn.clone();
            thread::spawn(move || {
                connect(&dsn)?
                    .apply_schema(SchemaApply::Additive)
                    .map(|report| report.applied_now.len())
            })
        })
        .collect();
    let applied: Vec<usize> = handles
        .into_iter()
        .map(|h| h.join().unwrap().unwrap())
        .collect();
    assert_eq!(applied.iter().sum::<usize>(), POSTGRES_MIGRATIONS.len());

    assert_eq!(old.check_runtime_schema().unwrap_err().code, CODE_PG_RLS);
    runtime.check_runtime_schema().unwrap();
    owner
        .execute_simple("ALTER ROLE grdr_runtime REPLICATION;", timeout)
        .unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS
    );
    owner
        .execute_simple("ALTER ROLE grdr_runtime NOREPLICATION;", timeout)
        .unwrap();
    owner
        .execute_simple(
            "GRANT UPDATE (requires) ON schema_migrations TO grdr_runtime;",
            timeout,
        )
        .unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS
    );
    owner
        .execute_simple(
            "REVOKE UPDATE (requires) ON schema_migrations FROM grdr_runtime;",
            timeout,
        )
        .unwrap();
    owner
        .execute_simple("GRANT TRUNCATE ON device TO grdr_runtime;", timeout)
        .unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS
    );
    owner
        .execute_simple("REVOKE TRUNCATE ON device FROM grdr_runtime;", timeout)
        .unwrap();
    owner
        .execute_simple("ALTER TABLE device NO FORCE ROW LEVEL SECURITY;", timeout)
        .unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS
    );
    owner
        .execute_simple("ALTER TABLE device FORCE ROW LEVEL SECURITY;", timeout)
        .unwrap();
    for (break_sql, repair_sql) in [
        (
            "ALTER TABLE operator_kv NO FORCE ROW LEVEL SECURITY;",
            "ALTER TABLE operator_kv FORCE ROW LEVEL SECURITY;",
        ),
        (
            "ALTER TABLE operator_kv DISABLE ROW LEVEL SECURITY;",
            "ALTER TABLE operator_kv ENABLE ROW LEVEL SECURITY;",
        ),
        (
            "DROP POLICY operator_kv_realm_rls ON operator_kv;",
            "CREATE POLICY operator_kv_realm_rls ON operator_kv FOR ALL
             USING (current_setting('grdr.realm', true) = 'operator')
             WITH CHECK (current_setting('grdr.realm', true) = 'operator');",
        ),
        (
            "CREATE POLICY rogue_operator_kv_rls ON operator_kv FOR ALL USING (true) WITH CHECK (true);",
            "DROP POLICY rogue_operator_kv_rls ON operator_kv;",
        ),
        (
            "ALTER POLICY operator_kv_realm_rls ON operator_kv USING (true);",
            "ALTER POLICY operator_kv_realm_rls ON operator_kv
             USING (current_setting('grdr.realm', true) = 'operator');",
        ),
        (
            "ALTER POLICY operator_kv_realm_rls ON operator_kv WITH CHECK (true);",
            "ALTER POLICY operator_kv_realm_rls ON operator_kv
             WITH CHECK (current_setting('grdr.realm', true) = 'operator');",
        ),
    ] {
        owner.execute_simple(break_sql, timeout).unwrap();
        assert_eq!(
            runtime.check_runtime_schema().unwrap_err().code,
            CODE_PG_RLS
        );
        assert_eq!(
            runtime.check_runtime_schema_health().unwrap_err().code,
            CODE_PG_RLS
        );
        owner.execute_simple(repair_sql, timeout).unwrap();
    }
    owner
        .execute_simple(
            "GRANT UPDATE ON grdr_delivery_key TO grdr_runtime;",
            timeout,
        )
        .unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS
    );
    owner
        .execute_simple(
            "REVOKE UPDATE ON grdr_delivery_key FROM grdr_runtime;",
            timeout,
        )
        .unwrap();
    owner
        .execute_simple(
            "GRANT UPDATE ON SEQUENCE grdr_job_fence TO grdr_runtime;",
            timeout,
        )
        .unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS
    );
    owner
        .execute_simple(
            "REVOKE UPDATE ON SEQUENCE grdr_job_fence FROM grdr_runtime;",
            timeout,
        )
        .unwrap();
    owner
        .execute_simple(
            "CREATE SCHEMA grdr_fallback;
             CREATE TABLE grdr_fallback.unprotected (organisation_id TEXT);
             GRANT USAGE ON SCHEMA grdr_fallback TO grdr_runtime;
             ALTER ROLE grdr_runtime SET search_path TO public, grdr_fallback;",
            timeout,
        )
        .unwrap();
    let fallback_runtime = connect(&runtime_dsn).unwrap();
    assert_eq!(
        fallback_runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS
    );
    owner
        .execute_simple(
            "ALTER ROLE grdr_runtime RESET search_path;
             DROP SCHEMA grdr_fallback CASCADE;",
            timeout,
        )
        .unwrap();

    owner
        .execute_simple("ALTER SCHEMA public OWNER TO grdr_runtime;", timeout)
        .unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS
    );
    owner
        .execute_simple("ALTER SCHEMA public OWNER TO CURRENT_USER;", timeout)
        .unwrap();

    owner
        .execute_simple(
            "DO $$ BEGIN EXECUTE format('GRANT CREATE ON DATABASE %I TO grdr_runtime', current_database()); END $$;",
            timeout,
        )
        .unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS
    );
    owner
        .execute_simple(
            "DO $$ BEGIN EXECUTE format('REVOKE CREATE ON DATABASE %I FROM grdr_runtime', current_database()); END $$;",
            timeout,
        )
        .unwrap();

    for (priv_name, table_name) in [
        ("TRIGGER", "delegation_snapshot"),
        ("TRUNCATE", "outbox_schedule"),
        ("REFERENCES", "grdr_job_lease"),
    ] {
        owner
            .execute_simple(
                &format!("GRANT {priv_name} ON {table_name} TO grdr_runtime;"),
                timeout,
            )
            .unwrap();
        assert_eq!(
            runtime.check_runtime_schema().unwrap_err().code,
            CODE_PG_RLS
        );
        owner
            .execute_simple(
                &format!("REVOKE {priv_name} ON {table_name} FROM grdr_runtime;"),
                timeout,
            )
            .unwrap();
    }

    owner
        .execute_simple(
            "CREATE VIEW grdr_runtime_owned_view AS SELECT 1 AS ok;
             ALTER VIEW grdr_runtime_owned_view OWNER TO grdr_runtime;",
            timeout,
        )
        .unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS
    );
    owner
        .execute_simple("DROP VIEW grdr_runtime_owned_view;", timeout)
        .unwrap();

    runtime.check_runtime_schema().unwrap();
    assert_eq!(runtime.check_runtime_schema_health().unwrap(), 9);

    owner
        .execute_simple("ALTER ROLE grdr_runtime BYPASSRLS;", timeout)
        .unwrap();
    let cred_err = PostgresRelationalStore::apply_schema_for_runtime(
        &runtime_dsn,
        &dsn,
        grdr_ports::transport::BackendTransportPolicy::RequireVerifiedTls,
        SchemaApply::Additive,
    )
    .unwrap_err();
    assert_eq!(cred_err.code, CODE_PG_RLS);
    owner
        .execute_simple("ALTER ROLE grdr_runtime NOBYPASSRLS;", timeout)
        .unwrap();

    assert_eq!(versions(&old).unwrap(), [1, 2, 3, 4, 5, 6, 7, 8, 9]);
    let org = SingleCtx::new(OrgId::new("org-live").unwrap());
    let ctx = TenantCtx::Single(org.clone());
    let other = TenantCtx::Single(SingleCtx::new(OrgId::new("org-other").unwrap()));
    assert!(runtime.list_devices(&ctx).unwrap().is_empty());
    runtime
        .put_kv_if_unchanged(&org, "schema-test", "key", None, "42")
        .unwrap();
    assert_eq!(
        runtime
            .get_kv(&ctx, "schema-test", "key")
            .unwrap()
            .as_deref(),
        Some("42")
    );
    assert!(
        runtime
            .put_kv_if_unchanged(&org, "schema-test", "json-key", None, "{\"a\":1,\"b\":2}")
            .unwrap()
    );
    assert!(
        !runtime
            .put_kv_if_unchanged(&org, "schema-test", "json-key", None, "{\"a\":9,\"b\":9}")
            .unwrap()
    );
    assert!(
        runtime
            .put_kv_if_unchanged(
                &org,
                "schema-test",
                "json-key",
                Some("{\"b\":2,\"a\":1}"),
                "{\"a\":2,\"b\":2}",
            )
            .unwrap()
    );
    assert!(
        !runtime
            .put_kv_if_unchanged(
                &org,
                "schema-test",
                "json-key",
                Some("{\"a\":1,\"b\":2}"),
                "{\"a\":3,\"b\":2}",
            )
            .unwrap()
    );
    assert_eq!(
        runtime
            .get_kv(&ctx, "schema-test", "json-key")
            .unwrap()
            .as_deref(),
        Some("{\"a\": 2, \"b\": 2}")
    );
    assert_eq!(runtime.get_kv(&other, "schema-test", "key").unwrap(), None);
    let unbound = PgConnectionPool::new(runtime.config()).unwrap();
    let rows = unbound
        .execute_simple(
            "SELECT entry_key FROM tenant_kv",
            runtime.config().statement_timeout_ms,
        )
        .unwrap();
    assert!(rows.is_empty());
    let cross_org = unbound
        .execute_simple(
            "BEGIN;
             SET LOCAL app.org_id = 'org-live';
             INSERT INTO tenant_kv (organisation_id, namespace, entry_key, value_json, updated_at)
             VALUES ('org-other', 'schema-test', 'key', '42', NOW());
             COMMIT;",
            runtime.config().statement_timeout_ms,
        )
        .unwrap_err();
    assert!(cross_org.message.contains("row-level security"));
    assert_eq!(runtime.get_kv(&other, "schema-test", "key").unwrap(), None);

    let operator_dsn = std::env::var("GRDR_TEST_PG_OPERATOR_DSN").unwrap();
    let operator = PostgresOperatorStore::connect(
        PostgresConfig::parse_dsn(&operator_dsn)
            .unwrap()
            .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault),
    )
    .unwrap();
    assert!(
        operator
            .put_operator_kv_if_unchanged("operator.test", "op-k1", None, "{\"rev\":1}")
            .unwrap()
    );
    assert!(
        !operator
            .put_operator_kv_if_unchanged("operator.test", "op-k1", None, "{\"rev\":9}")
            .unwrap()
    );
    assert!(
        operator
            .put_operator_kv_if_unchanged(
                "operator.test",
                "op-k1",
                Some("{\"rev\":1}"),
                "{\"rev\":2}",
            )
            .unwrap()
    );
    assert_eq!(
        operator.get_operator_kv("operator.test", "op-k1").unwrap(),
        Some("{\"rev\": 2}".into())
    );
    assert_eq!(operator.list_operator_kv("operator.test").unwrap().len(), 1);

    let tenant_session = PgConnectionPool::new(runtime.config()).unwrap();
    for statement in [
        "SELECT count(*)::text FROM operator_kv;",
        "SELECT set_config('grdr.realm', 'operator', false);
         SELECT count(*)::text FROM operator_kv;",
        "SELECT set_config('grdr.realm', 'operator', false);
         INSERT INTO operator_kv (namespace, entry_key, value_json, updated_at)
         VALUES ('operator.audit', 'forged', '{}'::jsonb, NOW());",
        "SELECT set_config('grdr.realm', 'operator', false);
         UPDATE operator_kv SET value_json = '{}'::jsonb;",
        "SELECT set_config('grdr.realm', 'operator', false);
         DELETE FROM operator_kv;",
    ] {
        let denied = tenant_session
            .execute_simple(statement, timeout)
            .unwrap_err();
        assert!(
            denied.message.contains("permission denied"),
            "a tenant session, even one that declares the operator realm, is refused: {}",
            denied.message
        );
    }
    assert!(
        runtime.get_operator_kv("operator.test", "op-k1").is_err(),
        "the tenant pool cannot read operator records through the port either"
    );
    assert!(
        runtime
            .get_kv(&ctx, "operator.test", "op-k1")
            .unwrap()
            .is_none()
    );
    let privileges = owner
        .execute_simple(
            "SELECT has_table_privilege('grdr_runtime', 'operator_kv', 'SELECT')::text,
                    has_any_column_privilege('grdr_runtime', 'operator_kv', 'SELECT')::text,
                    has_table_privilege('grdr_operator', 'operator_kv', 'SELECT, INSERT, UPDATE, DELETE')::text,
                    has_table_privilege('grdr_operator', 'device', 'SELECT')::text;",
            timeout,
        )
        .unwrap();
    assert_eq!(
        privileges.first().cloned().unwrap_or_default(),
        ["false", "false", "true", "false"].map(|v| Some(v.to_owned())),
        "only grdr_operator holds operator_kv, and it holds nothing else"
    );
    assert!(
        !operator
            .delete_operator_kv_if_unchanged("operator.test", "op-k1", "{\"rev\":1}")
            .unwrap(),
        "a conditional delete leaves a changed entry"
    );
    assert!(
        operator
            .delete_operator_kv_if_unchanged("operator.test", "op-k1", "{\"rev\": 2}")
            .unwrap()
    );
    assert_eq!(
        operator.get_operator_kv("operator.test", "op-k1").unwrap(),
        None
    );
    operator
        .delete_operator_kv("operator.test", "op-k1")
        .unwrap();

    operator.verify_paired_with(&runtime).unwrap();
    owner
        .execute_simple("GRANT SELECT ON operator_kv TO grdr_runtime;", timeout)
        .unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS,
        "a runtime role that regains operator_kv is refused at start-up"
    );
    owner
        .execute_simple("REVOKE SELECT ON operator_kv FROM grdr_runtime;", timeout)
        .unwrap();
    owner
        .execute_simple("GRANT MAINTAIN ON operator_kv TO grdr_runtime;", timeout)
        .unwrap();
    assert_eq!(
        runtime.check_runtime_schema().unwrap_err().code,
        CODE_PG_RLS
    );
    owner
        .execute_simple("REVOKE MAINTAIN ON operator_kv FROM grdr_runtime;", timeout)
        .unwrap();
    for (break_sql, repair_sql) in [
        (
            "GRANT SELECT ON device TO grdr_operator;",
            "REVOKE SELECT ON device FROM grdr_operator;",
        ),
        (
            "GRANT grdr_runtime TO grdr_operator WITH INHERIT FALSE;",
            "REVOKE grdr_runtime FROM grdr_operator;",
        ),
        (
            "GRANT CREATE ON SCHEMA public TO grdr_operator;",
            "REVOKE CREATE ON SCHEMA public FROM grdr_operator;",
        ),
        (
            "CREATE SCHEMA grdr_other;
             CREATE TABLE grdr_other.secret (id INT);
             GRANT SELECT ON grdr_other.secret TO grdr_operator;",
            "DROP SCHEMA grdr_other CASCADE;",
        ),
        (
            "GRANT TRUNCATE ON operator_kv TO grdr_operator;",
            "REVOKE TRUNCATE ON operator_kv FROM grdr_operator;",
        ),
        (
            "GRANT MAINTAIN ON operator_kv TO grdr_operator;",
            "REVOKE MAINTAIN ON operator_kv FROM grdr_operator;",
        ),
        (
            "ALTER ROLE grdr_operator CREATEDB;",
            "ALTER ROLE grdr_operator NOCREATEDB;",
        ),
        (
            "ALTER TABLE operator_kv NO FORCE ROW LEVEL SECURITY;",
            "ALTER TABLE operator_kv FORCE ROW LEVEL SECURITY;",
        ),
    ] {
        owner.execute_simple(break_sql, timeout).unwrap();
        assert_eq!(
            operator.check_role().unwrap_err().code,
            CODE_PG_RLS,
            "expected operator role refusal for: {break_sql}"
        );
        owner.execute_simple(repair_sql, timeout).unwrap();
    }
    operator.check_role().unwrap();
    operator.verify_paired_with(&runtime).unwrap();

    let mut failing = POSTGRES_MIGRATIONS.to_vec();
    failing.push(DialectMigration {
        step: &NEXT_EXPAND,
        sql: "ALTER TABLE device ADD COLUMN tag TEXT;
              ALTER TABLE device ADD COLUMN tag TEXT;",
    });
    let failed = connect(&dsn)
        .unwrap()
        .apply_schema_catalogue(&failing, SchemaApply::Additive)
        .unwrap_err();
    assert_eq!(failed.code, grdr_rel_postgres::CODE_PG_MIGRATION);
    assert_eq!(versions(&old).unwrap(), [1, 2, 3, 4, 5, 6, 7, 8, 9]);

    let next = next_release();
    let report = connect(&dsn)
        .unwrap()
        .apply_schema_catalogue(&next, SchemaApply::Additive)
        .unwrap();
    assert_eq!(report.status.database_version, 10);
    assert_eq!(report.status.pending[0].phase, MigrationPhase::Contract);
    let status = old.schema_status().unwrap();
    assert!(status.is_runnable());
    assert_eq!(status.unknown.len(), 1);
    runtime.check_runtime_schema().unwrap();
    assert!(runtime.list_devices(&ctx).unwrap().is_empty());

    connect(&dsn)
        .unwrap()
        .apply_schema_catalogue(&next, SchemaApply::Contract)
        .unwrap();
    let err = runtime.check_runtime_schema().unwrap_err();
    assert_eq!(err.code, CODE_MIGRATION_SCHEMA_TOO_NEW);
    assert_eq!(versions(&old).unwrap(), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
}
