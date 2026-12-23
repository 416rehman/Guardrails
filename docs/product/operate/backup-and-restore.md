---
id: backup-and-restore
type: how-to
personas:
  - operator
shapes:
  - self-hosted
covers:
  - embedded
  - backup
  - restore
  - drill
owner_squad: platform
stability: beta
title: Back Up, Verify and Restore a Server
---

# Back Up, Verify and Restore a Server

A server's state is more than its database. The signing key that makes past Receipts verifiable, the lake key, the federation snapshot, the job and bus files and the lake objects all sit beside the database in the data directory. `grdr server backup` captures all of them as one consistent copy, and `grdr server restore` brings a deployment back from it.

This release backs up the `embedded` profile. For `ha` and `distributed` see [the cluster profiles](#ha-and-distributed-profiles).

## Take a backup

```sh
export GRDR_BACKUP_PASSPHRASE='a passphrase of at least 12 characters'
grdr server backup --config /etc/grdr-server/server.toml --out /mnt/offsite/grdr-2026-12-22
```

- The server can keep running. Databases are copied through SQLite's online copy, and lake objects never change after they are written.
- `--out` is a folder that is empty or does not exist yet, outside the data directory. Put it on another disk or host; a backup on the disk it protects is lost with it.
- Read the passphrase from a file with `--passphrase-file <file>` instead of the environment variable. It is never accepted as a flag value, so it does not show in a process list.
- Keep the passphrase apart from the backup. Without it the backup cannot be restored, and nobody, including Guardrails, can recover it.

The folder holds `manifest.json`, signed by the deployment key, and `parts/`, one sealed file per file the server keeps. Every part is encrypted and authenticated in chunks under a key derived from the passphrase, so a cut, reordered or altered part fails to open. The command lists anything it left out: files the server does not declare as its own, and the outbox secrets, which are sealed to the host's keystore and cannot be opened on another machine.

## Verify a backup

```sh
grdr server verify --from /mnt/offsite/grdr-2026-12-22
```

Without a passphrase this checks the manifest signature and the size and digest of every part, which finds a damaged or altered copy. With `GRDR_BACKUP_PASSPHRASE` set it also opens every part and matches its content to the manifest.

## Restore

```sh
grdr server restore --from /mnt/offsite/grdr-2026-12-22 --data-dir /var/lib/grdr-server
```

The data directory must be empty or not exist yet. To replace a damaged server, move its directory aside first. The restore rebuilds everything in a private staging folder, checks every digest, that the restored signing key is the one that signed the manifest, and that each database passes SQLite's integrity check. Only then does it move the files into place, so a server never starts on a half-restored directory.

A restore is a signed state transition. It raises the server epoch, signed by the deployment key and written to `server-epoch.json`, so a command issued after a restore is never mistaken for one from before it.

### Erasures made after the backup

A backup is a point in time. A subject erased after it was taken must stay erased. The server writes a `state-log/` record for every content-key destruction under its blob directory (`blobs/org=<id>/state-log/`). Pass the newest copy you have, from the old data directory or from wherever you replicate it:

```sh
grdr server restore --from <backup> --data-dir <dir> --state-log /old/data/blobs
```

Every record is replayed through the event lake's own erasure before the directory is placed. If a record cannot be replayed, nothing is restored. A backup older than 35 days (`server.backup.restore_max_age_days`) restores only with a `--state-log`, because erasures since then would otherwise come back.

## Backup drills

The operator console's backup drill runs this same engine. It backs up the live data directory under `backup-drill/`, opens every file, restores into a second scratch folder, matches every digest, and deletes both. The drill record holds the manifest digest of that backup, the number of files, the number of databases that passed the integrity check and how long it took; its note holds the byte counts. A drill that cannot complete is recorded as failed. It needs free space for two copies of the data directory while it runs.

## HA and distributed profiles

`grdr server backup` and `restore` do not cover these profiles yet. Back up PostgreSQL with its own archiver (Barman Cloud with CloudNativePG, pgBackRest, or your provider's point-in-time recovery), keep the object store's versioning on, and copy the state directory (`signing.key`, `lake.kek`, `federation.json`) with your usual tooling. `grdr server preflight` checks archive lag and bucket versioning.
