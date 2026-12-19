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
- The Operator Plane's own database role: `operator_kv` is granted to the `grdr_operator` login alone (`OPERATOR_DATABASE_ROLE`, migration step 8) and revoked from the application role and PUBLIC. `PostgresRelationalStore::connect_with_operator` opens a second connection with that login and every `operator_kv` statement goes over it. The runtime role check fails when the application role can reach the table, and the operator role check fails when `grdr_operator` holds anything beyond it.
- Row-level security on `operator_kv`: only a transaction that declares the operator realm sees or changes the Operator Plane's records. The application role could declare the realm itself, so this is defence in depth behind the role boundary.
- `GRDR-PG-NNNN` error codes.

## Use it

```sh
cargo test -p grdr-rel-postgres --locked
```

The startup migration step creates and upgrades the Guardrails tables before the server listens. Use an owner role for migrations and a separate runtime role with read access to the migration ledger. Set both roles to the same default schema and connect with `sslmode=verify-full`. Replicas sharing a database wait for the same migration lock.

Run `grdr server preflight` to see the database's migration status. Preview pending changes with `grdr server migrate --schema --dry-run`.

The default tests run without a live database. To run the migration integration test against a disposable empty database, set `GRDR_TEST_PG_DSN` to its owner DSN and `GRDR_TEST_PG_RUNTIME_DSN` to a login named `grdr_runtime` with database connect and schema usage, then run `cargo test --locked -p grdr-rel-postgres --test live_schema_tests -- --ignored`. With `GRDR_TEST_PG_OPERATOR_DSN` naming a login `grdr_operator` that exists before the schema is applied, `live_schema_tests` also proves the application role cannot read or change `operator_kv`, even after it sets `grdr.realm = 'operator'`. Create that role first; the migration step stops without it. To check outbox fencing, tenant isolation, receipt retention, the sealed outbox import and its delivery signer, point `GRDR_TEST_POSTGRES_DSN` at a migrated disposable database no server has started on, using the restricted serving role, and run `cargo test --locked -p grdr-rel-postgres --test outbox_live -- --ignored`. CI runs the sealed import and delivery signer tests, each in a database of its own, with `node scripts/postgres-live.mjs` (`.github/workflows/verify.yml`, job `postgres-outbox-live`). The same variable runs the one-time token ledger checks (single acceptance across connections, a second replica, revoked targets, clock skew, tenant isolation and pruning under load) with `--test token_use_live`; with `GRDR_TEST_POSTGRES_OWNER_DSN` naming the same database as its owner, that test migrates an empty database first. CI runs it on every pull request against a disposable PostgreSQL (`.github/workflows/verify.yml`, job `postgres-live`).

## Limits

The PostgreSQL version tested is listed in [`contracts/support.toml`](../../contracts/support.toml).

## Related

- [`grdr-rel-sqlite`](../grdr-rel-sqlite/): the single-node equivalent.
- [Server profiles](../../docs/product/operate/server-profiles.md).
