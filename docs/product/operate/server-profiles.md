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

In the `ha` and `distributed` profiles the server refuses to start, and `grdr server preflight` fails, unless every network back end uses TLS that verifies the server certificate. Loopback addresses get no exception. The refusal carries `GRDR-STORE-0005` and names the setting to change. The `embedded` profile keeps its local storage and is not affected. The rule for each profile is `require_verified_tls` in `contracts/support.toml`.

- **PostgreSQL**: use `sslmode=verify-full` (the default), which checks the certificate chain and the hostname. `sslmode=verify-ca` skips the hostname check, so it is accepted only when the connection URI also sets `sslrootcert` to the CA file for that database. `disable`, `prefer` and `require` are refused.
- **NATS** (`distributed`): set `storage.bus.url` to `tls://host:port`. `nats://` is refused.
- **S3-compatible object store**: if `storage.object_store.endpoint` is set, it must be an `https://` URL. `http://` is refused. Leave it empty to keep lake data in `storage.object_store.dir`.

When `tls.ca_file` is set, PostgreSQL and NATS trust only that bundle; public and operating-system roots are not added. A PostgreSQL `sslrootcert` replaces `tls.ca_file` for that connection. Without either, the bundled public roots and the operating-system store verify the server.

## Preflight Verification

Run preflight checks before starting or upgrading a deployment profile:

```powershell
cargo run -p grdr -- server preflight --profile ha --strict --json
```

Preflight checks disk headroom; logs in to PostgreSQL and confirms the supported server version; completes a verified TLS handshake with NATS and confirms JetStream is enabled for the account; refuses a NATS release or PostgreSQL major the support matrix in `contracts/support.toml` has not tested, and a NATS host that answers on the leafnode or MQTT port; refuses a database an embedded import has not finished; checks S3 signing, clock skew and bucket versioning; and checks sensor skew constraints (`-2` / `+1` minor versions per `contracts/support.toml`).

Add `--check-object-store-data` to also write, read back, list, range-read, overwrite, upload in parts and delete scratch objects in the lake bucket under `grdr-preflight/`. It needs object-store credentials, removes only the versions it wrote, and reports the store's support tier: Tier 1 when the store is one the support matrix names, Tier 2 (a warning) when it passes every probe but is untested.

## Move an embedded install to `ha` or `distributed`

Stop the embedded server first and run the migration as the account the cluster server runs as, so the files it writes belong to that account. Pass the cluster's boot configuration with `--config`: the migration then writes exactly where the cluster reads (`server.data_dir` and `storage.object_store.dir`) and uses its database, bus and trust anchors. Without `--config`, pass `--to`, `--target-object-store-dir` (and `--target-data-dir` when the state directory is not the `<object-store-dir>-state` sibling), `--postgres-dsn` and, for `distributed`, `--nats-url`. A flag may repeat the configuration but never contradict it.

`--to ha` copies the embedded server into PostgreSQL and the cluster directories; `--to distributed` instead replays the bus messages no consumer has processed yet onto NATS JetStream. The command runs the same checks as preflight before it writes anything, and refuses a database, bus or directory that already holds data, a data directory holding files the server does not own, and an embedded server that is still running. It copies every organisation's records, the event lake and its catalogue, the signing key, lake key, deployment ID, federation, response and job state, and verifies each one by count and SHA-256 digest. Files are written to hidden staging directories and moved into place together only after every check matches. If anything fails, the database stays marked incomplete, cluster servers refuse to start on it, and the command exits non-zero; rerun with `--resume` from the same embedded directory to finish it.

Export destinations are not moved: if the embedded server has any, note their settings, delete them and resolve their dead letters, migrate, then add them on the cluster.

```powershell
cargo run -p grdr -- server migrate --config ./grdr-server.toml --from-data-dir ./grdr-data --dry-run
cargo run -p grdr -- server migrate --config ./grdr-server.toml --from-data-dir ./grdr-data
cargo run -p grdr -- server migrate --to ha --from-data-dir ./grdr-data --target-object-store-dir ./grdr-object-store --postgres-dsn "$env:GRDR_POSTGRES_DSN"
```

Consult [RB-02 Upgrade and Rollback](../../runbooks/RB-02-release-upgrade-rollback.md) before hopping minor versions.
