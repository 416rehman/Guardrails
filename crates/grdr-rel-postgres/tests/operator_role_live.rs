// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! The Operator Plane's records belong to the `grdr_operator` login and no other (`D-70`).
//! `scripts/postgres-live.mjs` runs this on a database whose schema is applied. It needs
//! `GRDR_TEST_POSTGRES_DSN` (the application role) and `GRDR_TEST_POSTGRES_OPERATOR_DSN`.

use grdr_ports::{DeviceRepo, OperatorKvRepo, OrgId, SingleCtx, TenantCtx};
use grdr_rel_postgres::{PgConnectionPool, PostgresConfig, PostgresRelationalStore};

const NAMESPACE: &str = "operator.live-role";

fn login(variable: &str) -> Result<PostgresConfig, Box<dyn std::error::Error>> {
    Ok(PostgresConfig::parse_dsn(&std::env::var(variable)?)?
        .with_transport_policy(grdr_ports::transport::BackendTransportPolicy::AdapterDefault))
}

fn denied(pool: &PgConnectionPool, sql: &str) -> bool {
    pool.execute_simple(sql, 5_000)
        .is_err_and(|err| err.message.contains("permission denied"))
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN and GRDR_TEST_POSTGRES_OPERATOR_DSN on a schema-applied database"]
fn the_application_role_cannot_reach_operator_kv_whatever_realm_it_declares() {
    let application = login("GRDR_TEST_POSTGRES_DSN").unwrap();
    let cluster = PostgresRelationalStore::connect_with_operator(
        application.clone(),
        login("GRDR_TEST_POSTGRES_OPERATOR_DSN").unwrap(),
    )
    .unwrap();
    cluster.check_runtime_schema().unwrap();
    cluster
        .put_operator_kv(NAMESPACE, "entry", "{\"rev\":1}")
        .unwrap();

    let session = PgConnectionPool::new(&application).unwrap();
    for statement in [
        "SELECT count(*)::text FROM operator_kv",
        "SELECT value_json::text FROM operator_kv WHERE namespace = 'operator.live-role'",
        "UPDATE operator_kv SET value_json = '{}'::jsonb WHERE namespace = 'operator.live-role'",
        "DELETE FROM operator_kv WHERE namespace = 'operator.live-role'",
        "INSERT INTO operator_kv (namespace, entry_key, value_json, updated_at)
         VALUES ('operator.live-role', 'forged', '{}'::jsonb, NOW())",
    ] {
        assert!(denied(&session, statement), "undeclared: {statement}");
        let declared = format!("BEGIN; SET LOCAL grdr.realm = 'operator'; {statement}; COMMIT;");
        assert!(denied(&session, &declared), "declared: {statement}");
    }
    assert_eq!(
        cluster
            .get_operator_kv(NAMESPACE, "entry")
            .unwrap()
            .as_deref(),
        Some("{\"rev\": 1}"),
        "nothing the application role tried changed the operator realm"
    );
    assert_eq!(cluster.list_operator_kv(NAMESPACE).unwrap().len(), 1);
    cluster.delete_operator_kv(NAMESPACE, "entry").unwrap();
}

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN and GRDR_TEST_POSTGRES_OPERATOR_DSN on a schema-applied database"]
fn the_operator_role_cannot_reach_tenant_content() {
    let application =
        PostgresRelationalStore::connect(login("GRDR_TEST_POSTGRES_DSN").unwrap()).unwrap();
    let ctx = TenantCtx::Single(SingleCtx::new(OrgId::new("org-live-role").unwrap()));
    assert!(application.list_devices(&ctx).unwrap().is_empty());

    let operator =
        PgConnectionPool::new(&login("GRDR_TEST_POSTGRES_OPERATOR_DSN").unwrap()).unwrap();
    for statement in [
        "SELECT count(*)::text FROM device",
        "SELECT count(*)::text FROM tenant_kv",
        "SELECT count(*)::text FROM finding",
        "SELECT count(*)::text FROM schema_migrations",
        "INSERT INTO device (organisation_id) VALUES ('org-live-role')",
        "TRUNCATE operator_kv",
    ] {
        assert!(denied(&operator, statement), "{statement}");
    }
    operator
        .execute_simple("SELECT count(*)::text FROM operator_kv", 5_000)
        .unwrap();
}
