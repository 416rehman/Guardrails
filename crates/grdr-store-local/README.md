# grdr-store-local

The files the endpoint daemon keeps on the device: the event spool, the local flight recorder and signed audit checkpoints.

## Who uses it

The endpoint daemon (`grdr-daemon`) and the updater.

## What it offers

- **Spool** (`SegmentedSpool`): an append-only, hash-chained log in 4 MiB segments with a 512 MiB cap. When it fills up it drops low-priority records first and keeps a reserve for decisions. It writes a gap record whenever it drops something.
- **Sealed daemon state** (`LocalStore`, `snapshot_seal`): authenticated AEAD snapshot storage (`state.json`, schema v3) paired with a separate signed monotonic high-water mark (`snapshot-hwm.sig` / `daemon-snapshot-hwm.sig`); an unsealed `state.json` is always refused with `GRDR-LSTORE-0018`, with or without a high-water mark, and a save interrupted between its two writes is finished on the next load. `persisted_snapshot_state` reports whether a directory holds no state, unsealed state or sealed state, so the daemon can tell a first start from deleted state.
- **Flight recorder** (`FlightRecorderDb`): a local SQLite history, zstd-compressed, capped in size and deleted after a retention time, with bounded look-back queries.
- **Audit checkpoints** (`SignedAuditCheckpoint`): signed snapshots of the audit log head that can be verified later.
- **File safety** (`fs_hardening`): private directory and file permissions, and refusal to follow symlinks.
- JSON encoders for Grants, Receipts and check-in messages.

## Use it

```sh
cargo test -p grdr-store-local --locked
```

## Recover a daemon in safe recovery

The daemon starts in safe recovery (`GRDR-DAEM-0012`) when it cannot verify its saved state. `grdr status` prints the reason with both codes, and `grdr status --json` carries `lifecycle: safe_recovery` and the reason in `recovery_snapshot_code`:

| Code | What the daemon found |
|---|---|
| `GRDR-LSTORE-0017` | `state.json` or its high-water mark was changed after it was sealed. |
| `GRDR-LSTORE-0018` | `state.json` is not sealed. A pre-release install whose `state.json` was written before sealing (schema 1 or 2) lands here. |
| `GRDR-LSTORE-0019` | `state.json` is older than its high-water mark, or `state.json` and its high-water mark are both gone on a device that has run before. |
| `GRDR-LSTORE-0003` | The sealing key for a sealed `state.json` cannot be read: the `snapshot-keystore` entry or `snapshot-sealing.key` is missing, or no longer decrypts (for example after a re-image or a disk clone). |

The daemon seals an empty `state.json` the moment it first starts, before anything else can fail, and only then writes `snapshot-store/store.epoch`, `recorder.db`, `engine-snapshot-hwm.sig` and the state directory's `audit.checkpoint`. Missing state beside any of those files therefore means the state was deleted, whether or not the sealing key was deleted with it. If the first start cannot create the sealing key or seal that first `state.json` (an OS key store that cannot be read, such as a locked macOS Keychain, or a full disk), it writes none of those files and exits with `GRDR-DAEM-0001`; the service manager starts it again, and it starts once the cause is gone. It never falls back to `snapshot-sealing.key` while the Keychain may still hold a key, because two keys would split custody. A power loss in the middle of a save is not reported: a `state.json` one generation ahead of its mark, or a first `state.json` with no mark yet, is accepted when its seal opens, and the mark is brought up to date.

The reason that `grdr status` shows ends with the reset command below.

In safe recovery the daemon enforces only the built-in Essentials floor. It loads no packs, grants, approvals, revocations, pinned keys or kill switch from disk and refuses policy and trust changes. It never rewrites `state.json`, its high-water mark or the sealing key, though it still advances `store.epoch`, rewrites `floor.bin` and appends to the spool and the flight recorder. It stays in safe recovery across restarts until an operator resets the saved state:

1. If nobody upgraded or restored this device on purpose, treat the code as a sign that someone changed the daemon's files. Copy the data directory (`--data-dir`) and the state directory (`--state-dir`) somewhere safe before you change anything.
2. Stop the daemon service. The reset refuses to run while the daemon holds the data directory (`daemon.lock`), because a running daemon would write its old state back at its next save.
3. Run `grdr-daemon --reset-state` with the same `--profile`, `--data-dir` and `--state-dir` the service uses. It moves `state.json`, its high-water mark, `engine.snapshot` and its mark into a new `state-reset-<id>` folder in the data directory, seals an empty `state.json` with the existing sealing key, and keeps the store epoch above the last audit checkpoint. An audit checkpoint the reset state cannot verify (signed by an earlier install) is moved into the same folder. If the sealing key cannot be read, the reset moves `snapshot-keystore` and `snapshot-sealing.key` into the folder too and creates a new key; it readies the key before it moves any state, so a reset that fails leaves the state where it was. The reset is recorded only in that folder and in its own output; nothing is sent to the server, so note it in your change records.
4. Start the daemon service. It reports `healthy`.
5. Put back what the old state held. An enrolled device gets its packs, grants, revocations and kill switch from the server at the next check-in. On a local-only device, add local packs, operator-pinned keys and approvers again.

Do not reset by deleting files: moving `state.json` aside, or the whole `snapshot-store/` folder, leaves the files above in place and returns `GRDR-LSTORE-0019` again. A pre-release install with an old unsealed `state.json` follows the same steps: the daemon cannot verify that file, so it does not carry its contents over.

The engine keeps its own state in `engine-state/engine.snapshot` under the state directory, checked against `engine-snapshot-hwm.sig` in the data directory. If the engine snapshot is older than that mark, or the mark is missing for any snapshot after the first, the daemon does not start and reports `GRDR-DAEM-0001`. `grdr-daemon --reset-state` clears this too; the engine rebuilds its state.

### What the high-water marks do not catch

Both high-water marks are signed by the device key in the data directory, and nothing outside the daemon's own directories records the latest generation. Someone who can write those directories can put back an earlier `state.json` together with the high-water mark written beside it, or an earlier `engine.snapshot` with its mark, and the daemon accepts the pair. Deleting both engine files is treated as an engine with no saved state, because the engine rebuilds it. The marks catch a file replaced on its own, not a matched pair; on an enrolled device the server restores packs, grants, revocations and the kill switch at the next check-in.

## Related

- [`grdr-daemon`](../../programs/grdr-daemon/): the owner of these files.
- [`grdr`](../../programs/grdr/): `grdr audit verify` checks a local audit log.
- [`grdr-uplink`](../../programs/grdr-uplink/): the program that sends data to the server.
