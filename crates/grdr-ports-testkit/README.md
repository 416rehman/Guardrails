# grdr-ports-testkit

In-memory versions of every storage and messaging back end, plus the shared tests that every real back end must pass.

## Who uses it

Contributors writing or changing an adapter. The server's own tests also use the in-memory versions so they run without a database.

## What it offers

- In-memory adapters: `MemoryBlobStore`, `MemoryLogBus`, `MemoryJobJournal`, `MemoryEventLake`, `MemoryRelationalStore`, plus store, event sink and sensor test doubles and a `FixedClock`.
- Contract checks that take any implementation and assert it behaves correctly: `assert_blob_port_contract`, `assert_bus_port_contract`, `assert_job_port_contract`, `assert_events_port_contract`, `assert_relational_store_contract`, `assert_store_port_contract` and others.

## Use it

In your adapter crate:

```toml
[dev-dependencies]
grdr-ports-testkit = { workspace = true }
```

Call the matching `assert_*_contract` function from a test with your adapter. To run this crate's own tests:

```sh
cargo test -p grdr-ports-testkit --locked
```

## Limits

The in-memory adapters keep everything in process memory and are for tests only. They are not a deployment option.

## Related

- [`grdr-ports`](../grdr-ports/): the traits being checked.
