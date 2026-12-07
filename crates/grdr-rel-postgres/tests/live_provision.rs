// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

//! `scripts/postgres-live.mjs` runs this before each live suite: it applies this release's
//! schema the way `grdr server migrate --schema` does, which refuses a caller it cannot trace
//! to a person.

use grdr_ports::SchemaApply;
use grdr_ports::transport::BackendTransportPolicy;
use grdr_rel_postgres::PostgresRelationalStore;

#[test]
#[ignore = "requires GRDR_TEST_POSTGRES_DSN (runtime role) and GRDR_TEST_PG_DSN (owner) for one new database"]
fn apply_the_schema_for_a_live_suite() {
    let runtime = std::env::var("GRDR_TEST_POSTGRES_DSN").unwrap();
    let owner = std::env::var("GRDR_TEST_PG_DSN").unwrap();
    let policy = BackendTransportPolicy::for_schema_migration().unwrap();
    PostgresRelationalStore::apply_schema_for_runtime(
        &runtime,
        &owner,
        policy,
        SchemaApply::Additive,
    )
    .unwrap();
}
