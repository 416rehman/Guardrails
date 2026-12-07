# grdr-jobs

A durable to-do list for background work such as delivering an export or a notification, so a restart does not lose it.

## Who uses it

The server's outbox, which delivers exports, notifications and other outgoing messages, and its operations API, which shows and cancels long-running work.

## What it offers

`SqliteJobJournal` implements `JobPort` from [`grdr-ports`](../grdr-ports/): add a job, claim it for a worker with a time-limited lease, record each completed step, list an organisation's jobs newest first, and let another worker claim it once the lease expires. State lives in a SQLite file.

## Use it

```sh
cargo test -p grdr-jobs --locked
```

## Limits

Only a SQLite implementation exists today. The server opens it for every storage profile, including `ha` and `distributed`, in its own state directory.

## Related

- [`grdr-ports-testkit`](../grdr-ports-testkit/): the shared job tests it passes.
- [`grdr-server`](../../programs/grdr-server/): the caller.
