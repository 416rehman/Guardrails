# grdr-rel-sqlite

The relational database for the single-node `embedded` server, stored in one SQLite file.

## Who uses it

The server in the `embedded` profile. Operators never call it directly.

## What it offers

`SqliteRelationalStore` implements `RelationalStorePort` from [`grdr-ports`](../grdr-ports/): devices, session summaries, findings, policy packs, users and key-value snapshots, each scoped to an organisation. It creates and migrates its own tables in an exclusive transaction. A server refuses to start if the database requires a migration that the server does not know.

Run `grdr server migrate --schema --data-dir <dir> --dry-run` to see what a release would apply to an embedded data directory.

## Use it

```sh
cargo test -p grdr-rel-sqlite --locked
```

## Limits

One file, one machine, one organisation. The server binds the file to its organisation ID at startup. SQLite refuses requests for another organisation, provider workbench requests, and delegated access. For several replicas use [`grdr-rel-postgres`](../grdr-rel-postgres/). Moving from `embedded` to `ha` is done with `grdr server migrate` (see [`programs/grdr`](../../programs/grdr/)).

## Related

- [`grdr-bus-log`](../grdr-bus-log/) and [`grdr-jobs`](../grdr-jobs/): the other SQLite-based adapters.
- [`grdr-ports-testkit`](../grdr-ports-testkit/): the shared tests it passes.
