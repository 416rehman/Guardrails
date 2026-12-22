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
| `ha` | PostgreSQL 18 (`grdr-rel-postgres`) | Relational WAL log in the server's state directory (`grdr-bus-log`) | Directory or S3-compatible bucket for the lake | 1 | Team deployments on a managed PostgreSQL |
| `distributed` | PostgreSQL 18 (`grdr-rel-postgres`) | NATS JetStream (`grdr-bus-nats` / `2.15.2`) | AWS S3, GCS, Azure Blob, SeaweedFS, or Ceph RGW | 1 | Large enterprise fleets and regional SaaS cells |

## Server replicas

Every profile runs one server replica today. A replica still keeps approvals, Grants, audit entries and Receipts in its own memory, and its event log and lake catalogue on its own disk, so a second replica would overwrite the first one's records. `[platform.replica_safe]` in `contracts/support.toml` records which profiles may run more than one replica, and the server Helm chart refuses to render, for any other profile, `replicaCount` above 1, `autoscaling.enabled`, or `upgrade.strategy: RollingUpdate`, which can start the new pod while the old one is still stopping. Left empty, `upgrade.strategy` upgrades such a profile with `Recreate`: Kubernetes stops the old pod before it starts the new one. The chart renders a PodDisruptionBudget only when more than one replica runs, so a single replica never blocks a node drain.

A server locks `server.lock` in its data directory (`embedded`) or state directory (`ha`, `distributed`), so a second server on the same directory refuses to start with `GRDR-STORE-0006`. If a second server process starts against the same database anyway, it does no store work. The process that writes the event store holds a lease, kept in `jobs.sqlite3` for `embedded` and in the database for `ha` and `distributed`, under its holder ID: `grdr-server/<pod or host name>` for `embedded`, and `grdr-server/<pod or host name>/<random ID>` for `ha` and `distributed`. It renews the lease in the background every `writer_lease_renew_ms` (5 seconds) and stops writing if it has not renewed it within `writer_lease_ttl_ms` minus one renewal; both are in `[server.relational]` of `contracts/limits.toml`, and the lease expiry is taken from the database clock, so clock skew between hosts never decides the writer. Any other process refuses every write with `503 Service Unavailable`, `Retry-After` and `GRDR-STORE-0005` until it takes the lease over. On a stop signal (SIGTERM or SIGINT; on Windows a console close, Ctrl+C or system shutdown) the server stops accepting connections, gives open requests `shutdown_drain_ms` (10 seconds) in `[server.rest]` to finish, and releases the lease, so the next process writes at once. A lease a crashed process left lapses `writer_lease_ttl_ms` (15 seconds) after its last renewal.

## Trace storage

The server stores agent session traces in the event lake. Ingest acknowledges a batch once the event bus holds it. A background task, run only by the process that holds the event-store lease, reads the bus into memory, writes it to the lake when 32 MiB are buffered or the oldest row is an hour old, and only then moves the bus offset forward. After a crash the next start reads the unwritten tail from the bus again, so every acknowledged event is stored once. The same task compacts each day and removes data past its retention class; a legal hold keeps its data.

When the store falls more than `ingest_max_store_lag_messages` behind the bus, ingest answers `429 Too Many Requests` with `Retry-After` and `GRDR-STORE-0010`; endpoints keep their events queued and send them again. Memory use is bounded by `memtable_budget_bytes`. These limits, and the flush, compaction and history settings, are in `[server.lake]` of `contracts/limits.toml`.

The Operator plane shows the store's progress: `GetDeploymentHealth` carries memtable bytes, flush lag, pending messages and the last compaction, and `/metrics` (Operator token required) exposes the same as Prometheus gauges.

## Connect production back ends

In the `ha` and `distributed` profiles the server refuses to start, and `grdr server preflight` fails, unless every network back end uses TLS that verifies the server certificate. Loopback addresses get no exception. The refusal carries `GRDR-STORE-0008` and names the setting to change. The `embedded` profile keeps its local storage and is not affected. The rule for each profile is `require_verified_tls` in `contracts/support.toml`. `grdr server migrate --schema` connects with owner credentials and follows `platform.databases.schema_migration_require_verified_tls` there instead, whatever the boot profile.

- **PostgreSQL**: use `sslmode=verify-full` (the default), which checks the certificate chain and the hostname. `sslmode=verify-ca` skips the hostname check, so it is accepted only when the connection URI also sets `sslrootcert` to a file holding one private root CA for that database, a self-signed certificate marked as a CA: not an intermediate or server certificate, not a public root from the bundled or operating-system trust store, not a bundle of several CAs, and not a CA (or re-issued same-key copy) that is also in `tls.ca_file`. `disable`, `prefer` and `require` are refused.
- **NATS** (`distributed`): set `storage.bus.url` to `tls://host:port`. `nats://` is refused.
- **S3-compatible object store**: `storage.object_store.endpoint` must be an `https://` URL. `http://` is refused. The bucket's certificate chains to `tls.ca_file` when that is set.

## Keys for `ha` and `distributed`

The server's signing key (the fleet key that devices pin) and the lake key-encryption key are never files on a cluster server. Each is created the first time a replica starts, wrapped by the Keys back end, and stored in the shared database, so every replica opens the same keys and a lost disk loses nothing. Name the back end with `keys.config_file` (`GRDR_KEYS_CONFIG_FILE`): a JSON file in the form `grdr server keys --keys-config` takes, for OpenBao Transit, a PKCS#11 hardware module, AWS KMS or Google Cloud KMS. With none set, the back end is a `local` root key, `root.key`, in the state directory; give every replica of a cluster the same one or a back end that is not a per-replica file, because a replica whose root key did not wrap the stored keys refuses to start (`GRDR-KEYS-0004`).

The operator audit ledger's high-water mark is kept outside the database too, in `operator-audit.anchor` in the server's data directory (`embedded`) or state directory (`ha`, `distributed`), signed over `(entry_count, head_digest, key_id)` with the audit key (`grdr.operator.audit-anchor.v2`). A server checks both the entry count and chain digest continuity on every verification, so someone who can write every operator table cannot roll the ledger back or fork it at an earlier sequence number unnoticed. `grdr server migrate --from-data-dir` carries the file into the cluster's state directory. The anchor is per-replica: `ha` and `distributed` replicas need persistent per-replica `state_dir` storage to keep it across restarts (the Helm chart's `emptyDir` resets on pod restart), and a new replica with an empty `state_dir` anchors the ledger state it first sees. If retention prunes past a lagging replica's anchor, that replica fails closed (`GRDR-OPERATOR-0001`) until deliberately re-anchored. Because a local `root.key` sits beside `operator-audit.anchor` in `state_dir`, production `ha` and `distributed` deployments should use an external Keys back end so filesystem write access to `state_dir` cannot forge a new anchor. The anchor is raised immediately after the ledger row compare-and-swap commits; if raising fails (for example, disk full), the append returns an error, attempts to record `operator.change.aborted`, and logs `committed_seq` and `intent` if that abort also fails.

When `tls.ca_file` is set, PostgreSQL and NATS trust only that bundle; public and operating-system roots are not added. A PostgreSQL `sslrootcert` replaces `tls.ca_file` for that connection. Without either, the bundled public roots and the operating-system store verify the server.

## Keep the lake in a bucket

A cluster keeps its lake in a directory (`storage.object_store.dir`) or in an S3-compatible bucket, never both. To use a bucket, set `storage.object_store.endpoint`, `bucket` and `region` (and `prefix` to share a bucket, `path_style = true` for stores such as SeaweedFS and MinIO), plus `server.data_dir`, where the server keeps its keys and state under `state/`. Credentials come from `storage.object_store.credentials_file`, a TOML file with `access_key_id`, `secret_access_key` and an optional `session_token`, or else from `GRDR_OBJECT_STORE_ACCESS_KEY` and `GRDR_OBJECT_STORE_SECRET_KEY` (`GRDR_OBJECT_STORE_SESSION_TOKEN`). Keep the file readable only by the server's account.

```toml
[server]
profile = "ha"
data_dir = "/var/lib/grdr"

[storage.object_store]
endpoint = "https://s3.example.internal"
bucket = "grdr-lake"
region = "eu-west-1"
prefix = "prod"
credentials_file = "/etc/grdr-server/s3-credentials.toml"
```

Before it opens the lake, the server runs the data-plane probe `grdr server preflight --check-object-store-data` runs, and it refuses to start (`GRDR-STORE-0009`) on a bucket that fails it: the bucket needs read-after-write consistency, listing, range reads, object versioning and multipart uploads. The response state file (`respond-ops.json`) lives in the state directory when the lake is a bucket.

## Preflight Verification

Run preflight checks before starting or upgrading a deployment profile:

```powershell
cargo run -p grdr -- server preflight --profile ha --strict --json
```

Preflight checks disk headroom; logs in to PostgreSQL and confirms the supported server version; completes a verified TLS handshake with NATS and confirms JetStream is enabled for the account; refuses a NATS release or PostgreSQL major the support matrix in `contracts/support.toml` has not tested, and a NATS host that answers on the leafnode or MQTT port; refuses a database an embedded import has not finished; checks S3 signing, clock skew and bucket versioning; and when `--target <VERSION>` is passed, enforces `lifecycle.toml`, `contracts/upgrade-path.json` hop/rollback limits, and sensor skew constraints (`-2` / `+1` minor versions per `lifecycle.toml`).

Add `--check-object-store-data` to also write, read back, list, range-read, overwrite, upload in parts and delete scratch objects in the lake bucket under `.grdr-probe/` (below `prefix` when one is set). It uses the credentials the boot configuration names, removes only the versions it wrote, and reports the store's support tier: Tier 1 when the store is one the support matrix names, Tier 2 (a warning) when it passes every probe but is untested. When `storage.object_store.bucket` is set, plain `grdr server preflight` also requires credentials, matching `grdr-server` startup.

## Move an embedded install to `ha` or `distributed`

Stop the embedded server first and run the migration as the account the cluster server runs as, so the files it writes belong to that account. Pass the cluster's boot configuration with `--config`: the migration then writes exactly where the cluster reads (`server.data_dir` and `storage.object_store.dir`, or the lake bucket and its credentials) and uses its database, bus and trust anchors. Without `--config`, pass `--to`, `--target-object-store-dir` (and `--target-data-dir` when the state directory is not the `<object-store-dir>-state` sibling), `--postgres-dsn`, `--operator-postgres-dsn` (the `grdr_operator` login, which receives the Operator Plane's records) and, for `distributed`, `--nats-url`. A flag may repeat the configuration but never contradict it.

`--to ha` copies the embedded server into PostgreSQL and the cluster directories; `--to distributed` instead replays the bus messages no consumer has processed yet onto NATS JetStream. The command runs the same checks as preflight before it writes anything, and refuses a database, bus or directory that already holds data, a data directory holding files the server does not own, and an embedded server that is still running. It copies every organisation's records, the event lake and its catalogue, the deployment ID, federation, response and job state, and verifies each one by count and SHA-256 digest (`keyed per-run hmac-sha256` for `outbox-jobs.sqlite3`, so the printed digest reveals nothing about endpoint tokens). Files are written to hidden staging directories and moved into place together only after every check matches. A bucket lake is the exception to staging: the lake objects are uploaded straight into the bucket under the keys the embedded lake used (`org=<organisation>/<path>`, below `prefix`), the lake's own scratch and superseded-version files stay behind (the bucket keeps its own versions), and a bucket that already holds objects of a migrated organisation is refused (`GRDR-MIGRATE-0001`). The upload is verified by listing the bucket page by page and comparing the count and SHA-256 of every object with the source. If anything fails, the database stays marked incomplete, cluster servers refuse to start on it, and the command exits non-zero; rerun with `--resume` from the same embedded directory to finish it. With a bucket lake, `--resume` reads each object already in the bucket and uploads only those that are missing or differ, so a finished object is never uploaded twice.

The signing key and the lake key move into the cluster's Keys back end rather than into a directory: the migration wraps each under the back end `keys.config_file` (`GRDR_KEYS_CONFIG_FILE`) names in the boot configuration you pass with `--config` (or from `GRDR_KEYS_CONFIG_FILE` when `--config` is omitted), stores the wrapped copy in the cluster database, and checks that the cluster opens the same key (`signing.key` and `lake.kek` in the report). Without `keys.config_file`, the back end is a `local` root key (`root.key`): it reuses an existing `root.key` in the embedded source or (on `--resume`) the target state directory, or creates a new one in the cluster's state directory. A source key file that other users can read is refused, as the embedded server refuses it. A database that already holds another signing key or lake key is refused (`GRDR-MIGRATE-0007`).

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
cargo run -p grdr -- server migrate --to ha --from-data-dir ./grdr-data --target-object-store-dir ./grdr-object-store --postgres-dsn "$env:GRDR_POSTGRES_DSN" --operator-postgres-dsn "$env:GRDR_OPERATOR_POSTGRES_DSN" --outbox-key-file ./outbox.key
```

Consult [RB-02 Upgrade and Rollback](../../runbooks/RB-02-release-upgrade-rollback.md) before hopping minor versions.
