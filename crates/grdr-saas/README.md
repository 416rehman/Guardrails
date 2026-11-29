# grdr-saas

The building blocks for running Guardrails as a hosted service made of many independent cells: where each organisation lives, how it moves, and how usage is billed.

## Who uses it

The team operating a hosted Guardrails service. Self-hosted customers do not need it.

## What it offers

- **Routing**: maps each device to one of `BUCKET_COUNT` buckets and each bucket to a cell in a region (`device_bucket`, `CellId`, `RegionId`, `OrgPlacement`); splits a cell when it fills.
- **Signed route and redirect tickets** that tell a device which cell to talk to.
- **Portability**: bundles an organisation's data, audit trail and revocation state so it can move between cells.
- **Usage and billing**: an idempotent usage ledger and invoice adapters for a statement file, Stripe metering and Kill Bill, with a reconciliation report (`reconcile_usage_vs_invoice`).
- **Gates**: checklists for hosted launch and paid offers, unit-economics maths and a sanctions screening result type.

## Use it

```sh
cargo test -p grdr-saas --locked
```

## Status

This is a library with tests. No program in this repository calls it yet, and nothing here contacts a billing provider; the adapters shape the data you would send.

## Related

- [SaaS cells guide](../../docs/product/operate/saas-cells.md).
- [`grdr-compat`](../grdr-compat/): version types used for cell compatibility.
