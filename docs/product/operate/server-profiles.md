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

| Profile | Relational Store | Event Bus Adapter | Object Store | Server replicas | Primary Use Case |
| --- | --- | --- | --- | --- | --- |
| `embedded` | SQLite (`grdr-rel-sqlite`) | Relational WAL log (`grdr-bus-log` / `sqlite-log` in `contracts/support.toml`) | Local filesystem | 1 | Single-node self-hosted and developer setups |
| `ha` | PostgreSQL 18 (`grdr-rel-postgres`) | Relational WAL log in the server's state directory (`grdr-bus-log`) | Local or S3-compatible object store | 1 | Team deployments on a managed PostgreSQL |
| `distributed` | PostgreSQL 18 (`grdr-rel-postgres`) | NATS JetStream (`grdr-bus-nats` / `2.15.2`) | AWS S3, GCS, Azure Blob, SeaweedFS, or Ceph RGW | 1 | Large enterprise fleets and regional SaaS cells |

## Server replicas

Every profile runs one server replica today. A replica still keeps approvals, Grants, audit entries and Receipts in its own memory, and its event log and lake catalogue on its own disk, so a second replica would overwrite the first one's records. `[platform.replica_safe]` in `contracts/support.toml` records which profiles may run more than one replica, and the server Helm chart refuses to render, for any other profile, `replicaCount` above 1, `autoscaling.enabled`, or `upgrade.strategy: RollingUpdate`, which can start the new pod while the old one is still stopping. Left empty, `upgrade.strategy` upgrades such a profile with `Recreate`: Kubernetes stops the old pod before it starts the new one. The chart renders a PodDisruptionBudget only when more than one replica runs, so a single replica never blocks a node drain.

A server locks `server.lock` in its data directory (`embedded`) or state directory (`ha`, `distributed`), so a second server on the same directory refuses to start with `GRDR-STORE-0006`. If a second server process starts against the same database anyway, it does no store work. The process that writes the event store holds a lease, kept in `jobs.sqlite3` for `embedded` and in the database for `ha` and `distributed`, under its holder ID: `grdr-server/<pod or host name>` for `embedded`, and `grdr-server/<pod or host name>/<random ID>` for `ha` and `distributed`. It renews the lease in the background every `writer_lease_renew_ms` (5 seconds) and stops writing if it has not renewed it within `writer_lease_ttl_ms` minus one renewal; both are in `[server.relational]` of `contracts/limits.toml`, and the lease expiry is taken from the database clock, so clock skew between hosts never decides the writer. Any other process refuses every write with `503 Service Unavailable`, `Retry-After` and `GRDR-STORE-0005` until it takes the lease over. On a stop signal (SIGTERM or SIGINT; on Windows a console close, Ctrl+C or system shutdown) the server stops accepting connections, gives open requests `shutdown_drain_ms` (10 seconds) in `[server.rest]` to finish, and releases the lease, so the next process writes at once. A lease a crashed process left lapses `writer_lease_ttl_ms` (15 seconds) after its last renewal.

## Connect production back ends

In the `ha` and `distributed` profiles the server refuses to start, and `grdr server preflight` fails, unless every network back end uses TLS that verifies the server certificate. Loopback addresses get no exception. The refusal carries `GRDR-STORE-0008` and names the setting to change. The `embedded` profile keeps its local storage and is not affected. The rule for each profile is `require_verified_tls` in `contracts/support.toml`. `grdr server migrate --schema` connects with owner credentials and follows `platform.databases.schema_migration_require_verified_tls` there instead, whatever the boot profile.

- **PostgreSQL**: use `sslmode=verify-full` (the default), which checks the certificate chain and the hostname. `sslmode=verify-ca` skips the hostname check, so it is accepted only when the connection URI also sets `sslrootcert` to a file holding one private root CA for that database, a self-signed certificate marked as a CA: not an intermediate or server certificate, not a public root from the bundled or operating-system trust store, not a bundle of several CAs, and not a CA (or re-issued same-key copy) that is also in `tls.ca_file`. `disable`, `prefer` and `require` are refused.
- **NATS** (`distributed`): set `storage.bus.url` to `tls://host:port`. `nats://` is refused.
- **S3-compatible object store**: if `storage.object_store.endpoint` is set, it must be an `https://` URL. `http://` is refused. Leave it empty to keep lake data in `storage.object_store.dir`.

When `tls.ca_file` is set, PostgreSQL and NATS trust only that bundle; public and operating-system roots are not added. A PostgreSQL `sslrootcert` replaces `tls.ca_file` for that connection. Without either, the bundled public roots and the operating-system store verify the server.

## The Operator Plane's database login

The `ha` and `distributed` profiles connect to PostgreSQL twice. The application role (`GRDR_POSTGRES_DSN`) serves customer data and has no privilege on `operator_kv`, the table that holds the Operator Plane's settings, sessions and audit ledger. The Operator Plane connects as its own login, `grdr_operator` (`GRDR_POSTGRES_OPERATOR_DSN`, or `storage.database.operator_dsn_file`), which holds that table and nothing else. Both DSNs name the same host, port and database; the server refuses to start when the operator DSN uses another user or another database, and `grdr server preflight` checks that the role holds exactly those privileges.

Create the login before `grdr server migrate --schema`: the migration grants it `operator_kv` and revokes the table from every other role. Give it `CONNECT` on the database and `USAGE` on the schema, and no default privileges.

The operator audit ledger's high-water mark is kept outside the database too, in `operator-audit.anchor` in the server's data directory (`embedded`) or state directory (`ha`, `distributed`), signed with the server's key. A server raises it before an audit entry counts as written and checks it on every verification, so someone who can write every operator table cannot roll the ledger back unnoticed. `grdr server migrate --from-data-dir` carries the file into the cluster's state directory. A server that has no anchor yet takes the ledger as it stands and anchors it.

## Preflight Verification

Run preflight checks before starting or upgrading a deployment profile:

```powershell
cargo run -p grdr -- server preflight --profile ha --strict --json
```

Preflight checks disk headroom; logs in to PostgreSQL and confirms the supported server version; completes a verified TLS handshake with NATS and confirms JetStream is enabled for the account; refuses a NATS release or PostgreSQL major the support matrix in `contracts/support.toml` has not tested, and a NATS host that answers on the leafnode or MQTT port; refuses a database an embedded import has not finished; checks S3 signing, clock skew and bucket versioning; and when `--target <VERSION>` is passed, enforces `lifecycle.toml`, `contracts/upgrade-path.json` hop/rollback limits, and sensor skew constraints (`-2` / `+1` minor versions per `lifecycle.toml`).

Add `--check-object-store-data` to also write, read back, list, range-read, overwrite, upload in parts and delete scratch objects in the lake bucket under `grdr-preflight/`. It needs object-store credentials, removes only the versions it wrote, and reports the store's support tier: Tier 1 when the store is one the support matrix names, Tier 2 (a warning) when it passes every probe but is untested.

## Move an embedded install to `ha` or `distributed`

Stop the embedded server first and run the migration as the account the cluster server runs as, so the files it writes belong to that account. Pass the cluster's boot configuration with `--config`: the migration then writes exactly where the cluster reads (`server.data_dir` and `storage.object_store.dir`) and uses its database, bus and trust anchors. Without `--config`, pass `--to`, `--target-object-store-dir` (and `--target-data-dir` when the state directory is not the `<object-store-dir>-state` sibling), `--postgres-dsn` and, for `distributed`, `--nats-url`. A flag may repeat the configuration but never contradict it.

The migration writes the Operator Plane's records through the cluster's operator login, so it needs `--postgres-operator-dsn` (`GRDR_POSTGRES_OPERATOR_DSN`) beside `--postgres-dsn`, or both from `--config`.

`--to ha` copies the embedded server into PostgreSQL and the cluster directories; `--to distributed` instead replays the bus messages no consumer has processed yet onto NATS JetStream. The command runs the same checks as preflight before it writes anything, and refuses a database, bus or directory that already holds data, a data directory holding files the server does not own, and an embedded server that is still running. It copies every organisation's records, the event lake and its catalogue, the signing key, lake key, deployment ID, federation, response and job state, and verifies each one by count and SHA-256 digest (`keyed per-run hmac-sha256` for `outbox-jobs.sqlite3`, so the printed digest reveals nothing about endpoint tokens). Files are written to hidden staging directories and moved into place together only after every check matches. If anything fails, the database stays marked incomplete, cluster servers refuse to start on it, and the command exits non-zero; rerun with `--resume` from the same embedded directory to finish it.

Export destinations, dead letters and egress settings move too (dead letters stream in bounded chunks rather than buffering whole queues in memory). The migration seals them with the cluster's shared outbox key (`storage.outbox.key_file` from `--config`, or `--outbox-key-file`) and refuses a key the cluster's servers do not share (`GRDR-MIGRATE-0014`). Before you migrate:

- Let the embedded server deliver every queued export and every event feed record waiting for a destination, resuming paused destinations first. The migration refuses while any are waiting (`GRDR-MIGRATE-0013`); exports that keep failing become dead letters, which move.
- Remove the event feed streams from every destination, or delete it. Cluster servers do not serve live event feed subscriptions, so the migration refuses a subscribed destination and names it (`GRDR-MIGRATE-0015`).
- Point every destination secret at OpenBao (`openbao`) or the environment (`env`). A `keystore` secret is sealed to this host and user, so no cluster server can read it, and the migration refuses it, naming the destination and secret (`GRDR-MIGRATE-0012`). The migration report (`destination_secrets` in `--json`) lists each moved destination's secret store, key, exact cluster host environment variable (`GRDR_OUTBOX_SECRET_<org digest>_<key>` for `env`), and OpenBao settings (`GRDR_OPENBAO_URL`, `GRDR_OPENBAO_TOKEN`, `GRDR_OPENBAO_KV_MOUNT`, and entry `<org digest>.<key>` for `openbao`).

Signed webhook destinations (`webhook_ed25519`) are signed with the cluster's delivery key from then on. The migration prints its key identifier and public key with the destinations it affects (`delivery_signing` in `--json`); add it to every receiver that pins the embedded server's key.

Egress settings move as they are. If an organisation lets destinations reach internal ranges (`allowed_internal_ranges`), the migration lists them (`internal_egress` in `--json`): those ranges were chosen for the embedded server's network, so check that none covers the cluster's own services, such as PostgreSQL, NATS, OpenBao or a cloud metadata endpoint.

A resumed migration needs the outbox key even when the embedded server no longer holds any export settings, because it removes what an earlier attempt imported and the embedded server has since deleted.

```powershell
cargo run -p grdr -- server migrate --config ./grdr-server.toml --from-data-dir ./grdr-data --dry-run
cargo run -p grdr -- server migrate --config ./grdr-server.toml --from-data-dir ./grdr-data
cargo run -p grdr -- server migrate --to ha --from-data-dir ./grdr-data --target-object-store-dir ./grdr-object-store --postgres-dsn "$env:GRDR_POSTGRES_DSN" --postgres-operator-dsn "$env:GRDR_POSTGRES_OPERATOR_DSN" --outbox-key-file ./outbox.key
```

Consult [RB-02 Upgrade and Rollback](../../runbooks/RB-02-release-upgrade-rollback.md) before hopping minor versions.
