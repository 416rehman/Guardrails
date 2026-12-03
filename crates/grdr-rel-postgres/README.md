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
- `GRDR-PG-NNNN` error codes.

## Use it

```sh
cargo test -p grdr-rel-postgres --locked
```

The default tests use a local stand-in server. To check outbox fencing, tenant isolation and receipt
retention, migrate a disposable PostgreSQL database using its owner role. Point
`GRDR_TEST_POSTGRES_DSN` at the database using a restricted serving role and run
`cargo test -p grdr-rel-postgres --locked --test outbox_live -- --ignored`.
To check your own database before starting a server, run `grdr server preflight` (see
[`programs/grdr`](../../programs/grdr/)).

## Limits

The PostgreSQL version tested is listed in [`contracts/support.toml`](../../contracts/support.toml).

## Related

- [`grdr-rel-sqlite`](../grdr-rel-sqlite/): the single-node equivalent.
- [Server profiles](../../docs/product/operate/server-profiles.md).
