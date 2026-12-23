# grdr-ports

The list of "sockets" Guardrails plugs storage, messaging and platform features into. Each socket is a Rust trait; each real implementation lives in its own crate.

## Who uses it

Contributors who add or replace a back end (a database, a message bus, an object store, a sensor), and anyone embedding Guardrails with their own storage.

## What it defines

- Storage: `BlobPort` (object storage), `RelationalStorePort` with its repositories (`DeviceRepo`, `FindingRepo`, `PolicyRepo`, `UserRepo`, ...), `EventsPort` (the event lake), `JobPort` (durable background work), `TokenUseRepo` (the record of used one-time tokens and revoked token ids, where a use is a conditional insert so only one caller succeeds).
- Messaging: `BusPort`.
- Keys: `KeyPort`, the root level that wraps each organisation's key-encryption keys (implemented by [`grdr-keys`](../grdr-keys/)), and the reserved `SealKeyBroker` for fields sensors seal to a customer-held key.
- Platform: `Clock`, `LocalFsPort`, `SensorPort`, `SandboxPort`, `DecisionEnginePort`, `StorePort`, `EventSinkPort`.
- AI and detection helpers: `JudgeBackend` for model-based review, `DetectorPort`, `LabelReaderPort`.
- Tenant context types (`TenantCtx`, `OrgId`) that every storage call must carry, so one organisation's data is never read for another.
- A parser for the hunt query language (`parse_hunt_sql`) and the distribution manifest (`dist`), including the `target_template` of an update source, which maps a release target to the flat asset name a host such as GitHub Releases serves it under (`dist_target`).

## Use it

```toml
grdr-ports = { workspace = true }
```

```sh
cargo test -p grdr-ports --locked
```

To write an adapter, implement a trait and run the matching `assert_*_contract` check from [`grdr-ports-testkit`](../grdr-ports-testkit/). The walkthrough is in [`resources/docs/content/extending`](../../resources/docs/content/extending/).

## Status

The traits are used today by the SQLite, PostgreSQL, filesystem, S3, NATS (a message-queue system), log-bus, lake and jobs adapters listed below.

## Related

- Adapters: [`grdr-rel-sqlite`](../grdr-rel-sqlite/), [`grdr-rel-postgres`](../grdr-rel-postgres/), [`grdr-blob`](../grdr-blob/), [`grdr-bus-log`](../grdr-bus-log/), [`grdr-bus-nats`](../grdr-bus-nats/), [`grdr-lake`](../grdr-lake/), [`grdr-jobs`](../grdr-jobs/).
