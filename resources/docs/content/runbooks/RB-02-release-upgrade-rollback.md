---
id: RB-02
type: how-to
personas:
  - operator
  - responder
shapes:
  - hosted
  - self-hosted
covers:
  - lifecycle
  - upgrade-path
owner_squad: platform
stability: beta
actor: release-manager
rto: 30m
rpo: 0m
title: "RB-02: release upgrade and minor rollback"
description: Upgrade across planes in order and roll back one minor release.
---

# RB-02: Release Upgrade and Minor Rollback

## Diagnosis

1. Inspect `lifecycle.toml` and `contracts/upgrade-path.json` for approved hop paths (`max_upgrade_minor_hop = 2`, `rollback_window_minors = 1`).
2. Check active endpoint versions against sensor skew policy (`2` minors behind to `1` minor ahead per `lifecycle.toml`).
3. Run the new release's `grdr server preflight --profile ha --target <VERSION> --strict --json` against the cluster. Check `PF-13 relational_schema` and `PF-14 compat_upgrade_path`: preflight lists pending/applied migrations and refuses any jump outside `contracts/upgrade-path.json`.
4. Preview the schema change with the new release: `grdr server migrate --schema --dry-run --json` (uses `GRDR_POSTGRES_DSN`; pass `--data-dir <dir>` for `embedded`). `will_apply` lists the expand and backfill steps the upgrade applies.

## Actions

1. Take a pre-upgrade backup before applying migrations.
2. Upgrade the server. The release applies expand and backfill migrations before taking traffic. A PostgreSQL advisory lock or SQLite exclusive transaction lets one replica migrate at a time. Every profile runs one server replica today, so the chart upgrades it with the `Recreate` strategy: the old server stops and releases the event-store lease before the new one starts ([server replicas](../guides/server-profiles.md#server-replicas)). Once a profile is marked replica-safe, old and new replicas can serve together after an additive change.
   - In Helm, put the migration, runtime and operator DSNs in separate keys in the database Secret. Select the migration key with `storage.database.migrationUrlKey` (default `migration-url`) and the operator key with `storage.database.operatorUrlKey` (default `operator-url`). The `schema` init container runs `grdr server migrate --schema`.
   - In Compose, set `GRDR_SCHEMA_POSTGRES_DSN` for the `grdr-schema` service and `GRDR_POSTGRES_DSN` and `GRDR_OPERATOR_POSTGRES_DSN` for the replicas.
   - On a VM, run the schema command with the migration credential before starting the server, or pipe the credential into `grdr-server --postgres-migration-dsn-stdin` through your secret provider. Set `GRDR_POSTGRES_DSN` to the runtime DSN and `GRDR_OPERATOR_POSTGRES_DSN` to the `grdr_operator` DSN in the server environment.
   - For PostgreSQL, use `sslmode=verify-full` in all three DSNs (migration owner, `grdr_runtime`, and `grdr_operator`) and point all three roles at the same database and default schema. If the previous installation used one role to own the tables and run the application, keep it as the migration owner and provision separate `grdr_runtime` and `grdr_operator` roles. Grant `grdr_runtime` schema usage, read access to `schema_migrations`, `USAGE` and `SELECT` on sequences (for example `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO grdr_runtime`), `SELECT` and `INSERT` on `grdr_delivery_key`, and application privileges on the remaining tables. The migration owner can set default table and sequence privileges for future objects. Ledger and delivery-key creation remove excess grants automatically, and step 8 creates `grdr_operator` (if absent), revokes every other role's grant on `operator_kv`, and grants `grdr_operator` only schema `USAGE` plus `SELECT`, `INSERT`, `UPDATE`, and `DELETE` on `operator_kv`. For an existing database, revoke grants beyond `SELECT` on `schema_migrations`, beyond `SELECT, INSERT` on `grdr_delivery_key`, `UPDATE` on `grdr_job_fence`, and any grant on `operator_kv` from `grdr_runtime` and roles it can assume. Both `grdr_runtime` and `grdr_operator` must lack `SUPERUSER`, `BYPASSRLS`, `CREATEROLE`, `CREATEDB`, `REPLICATION`, database or schema `CREATE`, object ownership, `TRUNCATE`/`TRIGGER`/`REFERENCES`, and membership in roles that hold them; `grdr_operator` must additionally hold no grant on any relation other than `operator_kv`, and neither role may hold `MAINTAIN` on `operator_kv`.
   - Embedded servers migrate the SQLite database at startup.
3. Roll server deployments canary-first under `contracts/ops-bounds.toml` concurrency caps (`1` region at a time), monitoring Connect RPC error rates.
   - Each server also keeps `operator-audit.anchor` in its state directory: the signed `(entry_count, head_digest, key_id)` mark of the operator audit ledger (`grdr.operator.audit-anchor.v2`), held outside the database so rolling back or forking the database cannot hide an audit change. Mount persistent per-replica storage for `state_dir` on `ha` and `distributed` (the Helm chart's `emptyDir` drops the anchor on restart) and configure an external Keys back end in production so `root.key` does not sit beside the anchor. If raising the anchor fails after the ledger write commits, the server attempts to write `operator.change.aborted` and logs `committed_seq` and `intent` on abort failure. After restoring the database from a backup, or if retention prunes past a lagging replica's anchor, the server reports `GRDR-OPERATOR-0001` until its anchor matches. Restore the anchor kept with the same backup, or, to accept the restored ledger as it stands, remove `operator-audit.anchor` from each server's state directory and restart it.
4. Contract steps drop a form older releases still read. Run `grdr server migrate --schema --contract` after every replica has reached the release required by the contract step and all older processes have stopped.

## Verification

- `GetHealth` on every replica reports the expected `storageMode.kind` (`STORAGE_KIND_POSTGRES` for `ha` and `distributed`) and `storageMode.schemaVersion`. Allow a schema health polling interval for running replicas to show a newly applied version.
- `grdr server migrate --schema --dry-run --json` on the new release shows no `will_apply` entries.
- Verify `grdr doctor` and `grdr server preflight --profile ha --strict` pass on upgraded nodes.
- Verify endpoint hooks continue enforcing the signed local floor cache without fallback disruptions.

## Rollback

If error rates or p99 decision latency exceed SLO thresholds, check the schema with `grdr server migrate --schema --dry-run --json` from the previous release. If it reports `runnable: true`, roll the server back one minor with `helm rollback` or the previous image in Compose. Most additive migrations are compatible with the previous release, except steps 7 (`0007_expand_operator_kv_realm`) and 8 (`0008_expand_operator_kv_role`), which are not N-compatible: a binary built before step 7 does not declare the operator realm, and a binary built before step 8 reads `operator_kv` with `grdr_runtime`, which step 8 revokes. Upgrade every replica before or with step 8; rolling back across step 8 requires restoring the pre-upgrade backup.

`GRDR-MIGRATION-0001` names the database's version and the version it needs. Start the release that applied the incompatible change, or restore the pre-upgrade backup and start the older release on it.

## Escalation

Escalate to Platform Architecture if a schema compatibility bump forces emergency protocol negotiation changes.
