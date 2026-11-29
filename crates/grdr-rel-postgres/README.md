# grdr-rel-postgres

The PostgreSQL back end for shared and highly available server installs: the relational store and a message bus kept in the same database.

## Who uses it

The server in the `ha` and `distributed` profiles. Operators set `GRDR_POSTGRES_DSN`; they never call this crate.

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

The tests use a local stand-in server, so they do not need a live PostgreSQL. To check a real database before starting a server, run `grdr server preflight` (see [`programs/grdr`](../../programs/grdr/)).

## Limits

The PostgreSQL version tested is listed in [`contracts/support.toml`](../../contracts/support.toml).

## Related

- [`grdr-rel-sqlite`](../grdr-rel-sqlite/): the single-node equivalent.
- [Server profiles](../../docs/product/operate/server-profiles.md).
