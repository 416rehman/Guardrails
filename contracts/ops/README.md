# contracts/ops

Schemas for hosted operational feeds.

## What is here

- [`status-feed.schema.json`](status-feed.schema.json): JSON Schema describing the public hosted service status feed format, including cell states and active incidents.

## Related

- [`../ops-bounds.toml`](../ops-bounds.toml): safety limits enforced on hosted maintenance steps and usage ledgers.
- [`../../crates/grdr-saas/`](../../crates/grdr-saas/): the crate enforcing hosted operational bounds.
