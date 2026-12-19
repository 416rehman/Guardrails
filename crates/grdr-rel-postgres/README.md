# grdr-rel-postgres

The PostgreSQL back end for shared and highly available server installs: the relational store and a message bus kept in the same database.

## Who uses it

The server in the `ha` and `distributed` profiles. Operators set `GRDR_POSTGRES_DSN`; they never call this crate.

HA and Distributed servers use PostgreSQL for pending deliveries, delivery receipts, destination
settings and dead letters. A server leases each delivery and another server can reclaim it after the
lease expires. Per-destination cursors track acknowledged stream sequences.

## What it offers

- `PostgresRelationalStore`: implements `RelationalStorePort` from [`grdr-ports`](../grdr-ports/) (devices, session summaries, findings, packs, users, snapshots).
- `PostgresLogBus`: implements `BusPort` on PostgreSQL tables, used by the `ha` profile.
- Its own PostgreSQL wire client with SCRAM (password-safe login) authentication, TLS through rustls (`PostgresSslMode`), connection pooling and versioned migrations.
- Row-level security statements that keep one organisation's rows apart from another's.
- Row-level security on `operator_kv`: only a transaction that declares the operator realm sees or changes the Operator Plane's records, so an ordinary tenant query reads none of them. Tenant and operator queries still share one database role, which can declare the realm itself, so this check is defence in depth until the Operator Plane gets its own database role (#907).
- `GRDR-PG-NNNN` error codes.

## Use it

```sh
cargo test -p grdr-rel-postgres --locked
```

The startup migration step creates and upgrades the Guardrails tables before the server listens. Use an owner role for migrations and a separate runtime role with read access to the migration ledger. Set both roles to the same default schema and connect with `sslmode=verify-full`. Replicas sharing a database wait for the same migration lock.

Run `grdr server preflight` to see the database's migration status. Preview pending changes with `grdr server migrate --schema --dry-run`.

Operator realm records live in `operator_kv`, which only the `grdr_operator` role may read or write. `PostgresOperatorStore` is the connection that logs in as that role; it refuses a role that holds anything else. The schema step that creates the role also revokes every other role's grant on the table, and `check_runtime_schema` refuses a runtime role that holds one.

The default tests run without a live database. To run the migration integration test against a disposable empty database, set `GRDR_TEST_PG_DSN` to its owner DSN, `GRDR_TEST_PG_RUNTIME_DSN` to a login named `grdr_runtime` with database connect and schema usage and `GRDR_TEST_PG_OPERATOR_DSN` to a login named `grdr_operator`, then run `cargo test --locked -p grdr-rel-postgres --test live_schema_tests -- --ignored`. To check outbox fencing, tenant isolation, receipt retention, the sealed outbox import and its delivery signer, point `GRDR_TEST_POSTGRES_DSN` at a migrated disposable database no server has started on, using the restricted serving role, and run `cargo test --locked -p grdr-rel-postgres --test outbox_live -- --ignored`. CI runs the sealed import and delivery signer tests, each in a database of its own, with `node scripts/postgres-live.mjs` (`.github/workflows/verify.yml`, job `postgres-outbox-live`). The same variable runs the one-time token ledger checks (single acceptance across connections, a second replica, revoked targets, clock skew, tenant isolation and pruning under load) with `--test token_use_live`; with `GRDR_TEST_POSTGRES_OWNER_DSN` naming the same database as its owner, that test migrates an empty database first. CI runs it on every pull request against a disposable PostgreSQL (`.github/workflows/verify.yml`, job `postgres-live`). Tests that start a cluster server also read the `grdr_operator` login from `GRDR_TEST_POSTGRES_OPERATOR_DSN`.

## Limits

The PostgreSQL version tested is listed in [`contracts/support.toml`](../../contracts/support.toml).

## Related

- [`grdr-rel-sqlite`](../grdr-rel-sqlite/): the single-node equivalent.
- [Server profiles](../../docs/product/operate/server-profiles.md).
