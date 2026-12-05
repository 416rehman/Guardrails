# grdr-store-local

The files the endpoint daemon keeps on the device: the event spool, the local flight recorder and signed audit checkpoints.

## Who uses it

The endpoint daemon (`grdr-daemon`) and the updater.

## What it offers

- **Spool** (`SegmentedSpool`): an append-only, hash-chained log in 4 MiB segments with a 512 MiB cap. When it fills up it drops low-priority records first and keeps a reserve for decisions. It writes a gap record whenever it drops something.
- **Sealed daemon state** (`LocalStore`, `snapshot_seal`): authenticated AEAD snapshot storage (`state.json`, schema v3) paired with a separate signed monotonic high-water mark (`snapshot-hwm.sig` / `daemon-snapshot-hwm.sig`); an unsealed `state.json` is always refused with `GRDR-LSTORE-0018`, with or without a high-water mark. `persisted_snapshot_state` reports whether a directory holds no state, unsealed state or sealed state, so the daemon can tell a first start from deleted state.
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
| `GRDR-LSTORE-0019` | `state.json` is older than its high-water mark, or `state.json` and the high-water mark are both gone while the sealing key is still there. |

In safe recovery the daemon enforces only the built-in Essentials floor. It loads no packs, grants, approvals, revocations, pinned keys or kill switch from disk, refuses policy and trust changes, and leaves every file as it found it. It stays there across restarts until an operator resets the saved state:

1. If nobody upgraded or restored this device on purpose, treat the code as a sign that someone changed the daemon's files. Copy the daemon data directory (`--data-dir`) somewhere safe before you change anything.
2. Stop the daemon service.
3. In the data directory, move aside `snapshot-store/state.json`, `daemon-snapshot-hwm.sig` and the sealing key: `snapshot-keystore/` on Windows, `snapshot-sealing.key` where present, and on macOS the Keychain item in the `grdr-daemon-snapshot` service. Move all three: a sealing key left on its own reads as deleted state and returns `GRDR-LSTORE-0019`.
4. Start the daemon. It starts like a new install, seals a fresh `state.json` at once and reports `healthy`.
5. Put back what the old state held. An enrolled device gets its packs, grants, revocations and kill switch from the server at the next check-in. On a local-only device, add local packs, operator-pinned keys and approvers again.

A pre-release install with an old unsealed `state.json` follows the same steps: the daemon cannot verify that file, so it does not carry its contents over.

The engine keeps its own state in `engine-state/engine.snapshot` under the state directory (`--state-dir`), checked against `engine-snapshot-hwm.sig` in the data directory. If the engine snapshot is older than that mark, or the mark is missing while the snapshot exists, the daemon does not start and reports `GRDR-DAEM-0001`. To recover, stop the service, move both files aside and start it again; the engine rebuilds its state.

## Related

- [`grdr-daemon`](../../programs/grdr-daemon/): the owner of these files.
- [`grdr`](../../programs/grdr/): `grdr audit verify` checks a local audit log.
- [`grdr-uplink`](../../programs/grdr-uplink/): the program that sends data to the server.
