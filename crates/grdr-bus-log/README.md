# grdr-bus-log

A message bus that keeps its queue in a SQLite file. It is what the single-node `embedded` server uses to pass events between internal workers.

## Who uses it

The server, in the `embedded` profile. Operators never call it directly.

## What it offers

`SqliteLogBus` implements the `BusPort` trait from [`grdr-ports`](../grdr-ports/): publish events to a topic and read them back in order from a stored position. State survives a restart because it lives in the database file.

## Use it

```sh
cargo test -p grdr-bus-log --locked
```

## Limits

It is one process on one machine. For several server replicas use the PostgreSQL log bus in [`grdr-rel-postgres`](../grdr-rel-postgres/) (`ha` profile) or NATS JetStream (a message-queue system) in [`grdr-bus-nats`](../grdr-bus-nats/) (`distributed` profile).

## Related

- [`grdr-ports-testkit`](../grdr-ports-testkit/): the shared bus tests it passes.
- [Server profiles](../../resources/docs/content/guides/server-profiles.md): which profile uses which bus.
