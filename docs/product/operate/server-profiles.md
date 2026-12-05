---
id: server-profiles
type: how-to
personas:
  - operator
shapes:
  - self-hosted
covers:
  - embedded
  - ha
  - distributed
  - preflight
  - migrate
owner_squad: platform
stability: beta
title: Server Storage Profiles and Migrations
---

# Server Storage Profiles and Migrations

`grdr-server` supports three storage topologies (`--profile`):

| Profile | Relational Store | Event Bus Adapter | Object Store | Primary Use Case |
| --- | --- | --- | --- | --- |
| `embedded` | SQLite (`grdr-rel-sqlite`) | Relational WAL log (`grdr-bus-log` / `sqlite-log` in `contracts/support.toml`) | Local filesystem | Single-node self-hosted and developer setups |
| `ha` | PostgreSQL 18 (`grdr-rel-postgres`) | Relational WAL log (`grdr-bus-log` / `postgresql-log` in `contracts/support.toml`) | Local or S3-compatible object store | High-availability multi-replica team clusters |
| `distributed` | PostgreSQL 18 (`grdr-rel-postgres`) | NATS JetStream (`grdr-bus-nats` / `2.15.2`) | AWS S3, GCS, Azure Blob, SeaweedFS, or Ceph RGW | Large enterprise fleets and regional SaaS cells |

## Connect production back ends

In the `ha` and `distributed` profiles the server refuses to start, and `grdr server preflight` fails, unless every network back end uses TLS that verifies the server certificate. Loopback addresses get no exception. The refusal carries `GRDR-STORE-0004` and names the setting to change. The `embedded` profile keeps its local storage and is not affected. The rule for each profile is `require_verified_tls` in `contracts/support.toml`.

- **PostgreSQL**: use `sslmode=verify-full` (the default), which checks the certificate chain and the hostname. `sslmode=verify-ca` skips the hostname check, so it is accepted only when the connection URI also sets `sslrootcert` to the CA file for that database. `disable`, `prefer` and `require` are refused.
- **NATS** (`distributed`): set `storage.bus.url` to `tls://host:port`. `nats://` is refused.
- **S3-compatible object store**: if `storage.object_store.endpoint` is set, it must be an `https://` URL. `http://` is refused. Leave it empty to keep lake data in `storage.object_store.dir`.

When `tls.ca_file` is set, PostgreSQL and NATS trust only that bundle; public and operating-system roots are not added. A PostgreSQL `sslrootcert` replaces `tls.ca_file` for that connection. Without either, the bundled public roots and the operating-system store verify the server.

## Preflight Verification

Run preflight checks before starting or upgrading a deployment profile:

```powershell
cargo run -p grdr -- server preflight --profile ha --strict --json
```

Preflight validates disk headroom, PostgreSQL/NATS connectivity where configured, object-store readiness, and sensor skew constraints (`-2` / `+1` minor versions per `contracts/support.toml`).

## Schema Migrations

Preview and execute deterministic, lock-fenced schema and object migrations prior to rolling traffic:

```powershell
cargo run -p grdr -- server migrate --from-data-dir ./grdr-data --target-bucket-dir ./grdr-object-store --dry-run
cargo run -p grdr -- server migrate --from-data-dir ./grdr-data --target-bucket-dir ./grdr-object-store
```

Consult [RB-02 Upgrade and Rollback](../../runbooks/RB-02-release-upgrade-rollback.md) before hopping minor versions.
