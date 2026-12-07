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
| `GRDR-LSTORE-0003` | The sealing key for a sealed `state.json` is missing (both `snapshot-keystore` and `snapshot-sealing.key` are gone) or cannot be read, for example after a re-image or a disk clone. |

The daemon seals an empty `state.json` the moment it first starts, before anything else can fail, and only then writes `snapshot-store/store.epoch`, `recorder.db`, `engine-snapshot-hwm.sig` and the state directory's `audit.checkpoint`. Missing state beside any of those files (or beside `state-reset.ledger.sig`) therefore means the state was deleted, whether or not the sealing key was deleted with it. If the first start cannot check those files, create the sealing key or seal that first `state.json` (a file it cannot read, a Windows key store that refuses the key, or a full disk), it writes none of those files and exits with `GRDR-DAEM-0001`; the service manager starts it again, and it starts once the cause is gone. A file it cannot check beside one of the files above still counts as saved state. On macOS, a first start whose Keychain cannot be read (a root daemon may have no default keychain) seals with `snapshot-sealing.key` instead, since no state a Keychain key sealed is kept; once sealed state exists, an unreadable Keychain with no `snapshot-sealing.key` is reported as `GRDR-LSTORE-0003`, because the Keychain may hold its key. If the Keychain later turns out to hold a key for the same device key as well, the daemon reports `GRDR-LSTORE-0003` and a reset clears it. Each lineage binds a random `lineage_id` in the sealed envelope, its AAD and the signed mark: a power loss in the middle of a save is not reported when a `state.json` one generation ahead of its mark shares the mark's `lineage_id` (or is a first `state.json` with no mark yet and none of the files above) and its seal opens, and the mark is brought up to date; a snapshot from an earlier lineage at `hwm+1` is refused as a rollback (`GRDR-LSTORE-0019`). A first `state.json` with no mark beside any of those files is refused as a rollback (`GRDR-LSTORE-0019`), because a copy of the empty first state put back that way would drop everything saved since.

The reason that `grdr status` shows ends with the reset command below.

In safe recovery the daemon enforces only the built-in Essentials floor. It loads no packs, grants, approvals, revocations, pinned keys or kill switch from disk and refuses policy and trust changes. It never rewrites `state.json`, its high-water mark or the sealing key, though it still advances `store.epoch`, rewrites `floor.bin` and appends to the spool and the flight recorder. It stays in safe recovery across restarts until an operator resets the saved state:

1. If nobody upgraded or restored this device on purpose, treat the code as a sign that someone changed the daemon's files. Copy the data directory (`--data-dir`) and the state directory (`--state-dir`) somewhere safe before you change anything.
2. Stop the daemon service. `--reset-state` refuses to run while the daemon holds the data directory (`daemon.lock`), so the reset happens at a start you choose rather than at the next unplanned restart.
3. Run `grdr-daemon --reset-state` with the same `--profile` and `--data-dir` the service uses. For a Protected install, run it from an administrator or root shell. For a User-profile install, run it as the user the daemon runs as: that user's device key is readable only by them, so an administrator or root shell cannot sign the request. It changes no state: it writes a reset request signed with the device key (`state-reset.request`) and prints the `state-reset-<id>` folder the old files will go to. The sealing key belongs to the service account (on Windows it is protected for that account alone), so the daemon carries the reset out itself.
4. Start the daemon service. Before it opens its saved state, it moves `state.json`, its high-water mark, `engine.snapshot` and its mark into the `state-reset-<id>` folder, seals an empty `state.json` with a fresh `lineage_id` (keeping the revocations, last check-in time and any active kill switch of a moved `state.json` whose seal verifies, so a reset never revives a revoked grant or clears a kill switch) at a generation above every one the moved snapshot and its mark may hold (so a moved `state.json` copied back on its own is refused as a rollback, even at `hwm+1`), keeps the store epoch above the last audit checkpoint and reports `healthy`. Files under a state directory on another volume are copied into the folder without following symlinks and then removed. An audit checkpoint or unusable reset ledger the reset state cannot verify (signed by an earlier install, not a plain file, or over its size limit) is moved into the same folder; one the daemon cannot read right now (for example, another program holds it open) fails the reset before anything moves and is tried again at the next start. If the service account cannot read the sealing key, the daemon moves `snapshot-keystore` and `snapshot-sealing.key` into the folder too and creates a new key; it readies the key before it moves any state, and puts the old key back if it cannot move both key stores or create a new one. A reset that fails logs why, keeps the request and is tried again at the next start; files already in the folder are the originals and a retry never overwrites them. Once the reset finishes the daemon marks the folder done (`reset-complete`) and records the request id in `state.json`, `daemon-snapshot-hwm.sig` and `state-reset.ledger.sig` (and every later save keeps it in `state.json` and the HWM), so a request no newer than the last reset carried out is removed and ignored even after its folder is deleted and even when `state.json` or the HWM is corrupt. The one exception is a last reset dated more than `endpoint.enrolment.state_reset_request_max_future_s` ahead of the clock (the clock was wrong when it ran): then only that exact request is refused, and an older request that is still inside the age limit and whose folder was deleted is carried out again, so the age limit is the only bound. Anyone who can set the clock back and write the data directory can already sign a new request. A request that this device's key did not sign, that is malformed, that is older than `endpoint.enrolment.state_reset_request_ttl_s`, or that is dated more than `endpoint.enrolment.state_reset_request_max_future_s` ahead of the device clock is removed and ignored too; a request the daemon cannot read or check right now, or whose saved state, HWM or ledger it cannot read right now to find the last reset, is kept and tried again at the next start. If the folder cannot be marked done after the new state is sealed, the reset still counts as finished and the request is removed. The reset is recorded only in that folder, the reset ledger and the daemon log; nothing is sent to the server yet (#844), so note it in your change records.
5. Put back what the old state held. An enrolled device gets its packs, grants, revocations the reset could not keep and kill switch from the server at the next check-in. On a local-only device, add local packs, operator-pinned keys and approvers again.

Do not reset by deleting files: moving `state.json` aside, or the whole `snapshot-store/` folder, leaves the files above in place and returns `GRDR-LSTORE-0019` again. A pre-release install with an old unsealed `state.json` follows the same steps: the daemon cannot verify that file, so it does not carry its contents over.

The engine keeps its own state in `engine-state/engine.snapshot` under the state directory, checked against `engine-snapshot-hwm.sig` in the data directory. If the engine snapshot is older than that mark, or the mark is missing for any snapshot after the first, the daemon does not start and reports `GRDR-DAEM-0001`. A first snapshot with no mark is not restored, whether a save was interrupted or a copy was put back; the engine rebuilds its state, as when both files are gone. `grdr-daemon --reset-state` clears this too; the engine rebuilds its state.

### What the high-water marks do not catch

Both high-water marks are signed by the device key in the data directory, and nothing outside the daemon's own directories records the latest generation. Someone who can write those directories can put back an earlier `state.json` together with the high-water mark written beside it, or an earlier `engine.snapshot` with its mark, and the daemon accepts the pair. Deleting both engine files is treated as an engine with no saved state, because the engine rebuilds it. The marks catch a file replaced on its own, not a matched pair; on an enrolled device the server restores packs, grants, revocations and the kill switch at the next check-in.

## Related

- [`grdr-daemon`](../../programs/grdr-daemon/): the owner of these files.
- [`grdr`](../../programs/grdr/): `grdr audit verify` checks a local audit log.
- [`grdr-uplink`](../../programs/grdr-uplink/): the program that sends data to the server.
