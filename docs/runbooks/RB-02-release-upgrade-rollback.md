---
id: RB-02
actor: release-manager
rto: 30m
rpo: 0m
---

# RB-02: Release Upgrade and Minor Rollback

## Diagnosis

1. Inspect `lifecycle.toml` and `contracts/upgrade-path.json` for approved hop paths (`max_upgrade_minor_hop = 2`, `rollback_window_minors = 1`).
2. Check active endpoint versions against sensor skew policy (`2` minors behind to `1` minor ahead per `lifecycle.toml`).
3. Run the new release's `grdr server preflight --profile ha --target <VERSION> --strict --json` against the cluster. Check `PF-13 relational_schema` and `PF-14 compat_upgrade_path`: preflight lists pending/applied migrations and refuses any jump outside `contracts/upgrade-path.json`.
4. Preview the schema change with the new release: `grdr server migrate --schema --dry-run --json` (uses `GRDR_POSTGRES_DSN`; pass `--data-dir <dir>` for `embedded`). `will_apply` lists the expand and backfill steps the upgrade applies.

## Actions

1. Take a pre-upgrade backup before applying migrations.
2. Upgrade the server. The release applies expand and backfill migrations before taking traffic. A PostgreSQL advisory lock or SQLite exclusive transaction lets one replica migrate at a time. Every profile runs one server replica today, so the chart upgrades it with the `Recreate` strategy: the old server stops and releases the event-store lease before the new one starts ([server replicas](../product/operate/server-profiles.md#server-replicas)). Once a profile is marked replica-safe, old and new replicas can serve together after an additive change.
   - In Helm, put the migration and runtime DSNs in separate keys in the database Secret. Select the migration key with `storage.database.migrationUrlKey` (default `migration-url`). The `schema` init container runs `grdr server migrate --schema`.
   - In Compose, set `GRDR_SCHEMA_POSTGRES_DSN` for the `grdr-schema` service and `GRDR_POSTGRES_DSN` for the replicas.
   - On a VM, run the schema command with the migration credential before starting the server, or pipe the credential into `grdr-server --postgres-migration-dsn-stdin` through your secret provider. Set `GRDR_POSTGRES_DSN` to the runtime DSN in the server environment.
   - For PostgreSQL, use `sslmode=verify-full` in both DSNs and point both roles at the same database and default schema. If the previous installation used one role to own the tables and run the application, keep it as the migration owner and provision a separate runtime role. Grant the runtime role schema usage, read access to `schema_migrations`, `USAGE` and `SELECT` on sequences (for example `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO grdr_runtime`), `SELECT` and `INSERT` on `grdr_delivery_key`, and application privileges on the remaining tables. The migration owner can set default table and sequence privileges for future objects. Ledger and delivery-key creation remove excess grants automatically. For an existing database, revoke grants beyond `SELECT` on `schema_migrations`, beyond `SELECT, INSERT` on `grdr_delivery_key`, and `UPDATE` on `grdr_job_fence` from the runtime role and roles it can assume. The runtime role must lack table or sequence ownership, `TRUNCATE`/`TRIGGER`, and `BYPASSRLS`.
   - The Operator Plane's records belong to a PostgreSQL login of their own, `grdr_operator`. Create it before the migration (`CREATE ROLE grdr_operator LOGIN PASSWORD ...`, with `CONNECT` on the database and `USAGE` on the schema, and no default privileges). The migration then grants it `operator_kv` and takes that table away from every other role, the application role included; it stops with a message naming the role when it does not exist. Give the server the login through `GRDR_POSTGRES_OPERATOR_DSN` (Helm key `storage.database.operatorUrlKey`, default `operator-database-url`, a third key beside the runtime and migration DSNs), or `storage.database.operator_dsn_file`. Release 0.1.0 introduces this step and is not N-compatible with earlier builds, so upgrade every replica together.
   - Embedded servers migrate the SQLite database at startup.
3. Roll server deployments canary-first under `contracts/ops-bounds.toml` concurrency caps (`1` region at a time), monitoring Connect RPC error rates.
   - Each server also keeps `operator-audit.anchor` in its state directory: the signed count of operator audit entries it has seen, held outside the database so rolling the database back cannot hide an audit rollback. After restoring the database from a backup, a server reports `GRDR-OPERATOR-0001` until its anchor matches. Restore the anchor kept with the same backup, or, to accept the restored ledger as it stands, remove `operator-audit.anchor` from each server's state directory and restart it.
4. Contract steps drop a form older releases still read. Run `grdr server migrate --schema --contract` after every replica has reached the release required by the contract step and all older processes have stopped.

## Verification

- `GetHealth` on every replica reports the expected `storageMode.kind` (`STORAGE_KIND_POSTGRES` for `ha` and `distributed`) and `storageMode.schemaVersion`. Allow a schema health polling interval for running replicas to show a newly applied version.
- `grdr server migrate --schema --dry-run --json` on the new release shows no `will_apply` entries.
- Verify `grdr doctor` and `grdr server preflight --profile ha --strict` pass on upgraded nodes.
- Verify endpoint hooks continue enforcing the signed local floor cache without fallback disruptions.

## Rollback

If error rates or p99 decision latency exceed SLO thresholds, check the schema with `grdr server migrate --schema --dry-run --json` from the previous release. If it reports `runnable: true`, roll the server back one minor with `helm rollback` or the previous image in Compose. Additive migrations are compatible with the previous release.

`GRDR-MIGRATION-0001` names the database's version and the version it needs. Start the release that applied the incompatible change, or restore the pre-upgrade backup and start the older release on it.

## Escalation

Escalate to Platform Architecture if a schema compatibility bump forces emergency protocol negotiation changes.
