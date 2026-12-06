# grdr-store-local

The files the endpoint daemon keeps on the device: the event spool, the local flight recorder and signed audit checkpoints.

## Who uses it

The endpoint daemon (`grdr-daemon`) and the updater.

## What it offers

- **Spool** (`SegmentedSpool`): an append-only, hash-chained log in 4 MiB segments with a 512 MiB cap. When it fills up it drops low-priority records first and keeps a reserve for decisions. It writes a gap record whenever it drops something.
- **Sealed daemon state** (`LocalStore`, `snapshot_seal`): authenticated AEAD snapshot storage (`state.json`, schema v3) paired with a separate signed monotonic high-water mark (`snapshot-hwm.sig` / `daemon-snapshot-hwm.sig`) and one-time clean upgrade from older unsealed files.
- **Flight recorder** (`FlightRecorderDb`): a local SQLite history, zstd-compressed, capped in size and deleted after a retention time, with bounded look-back queries.
- **Local Activity reads** (`activity_local::read_for_account`): the recorder's receipts of one OS account as an Activity source, read over a read-only connection. The daemon calls it for the local API verb `ReadActivity` with the caller's account, so the local console can answer Activity reads for the person running it, with the same rows and Coverage as the server, and never show another account's agents; `grdr console serve` does not call the verb yet. Every receipt carries its owner (`uid=..;sid=..`) and its Activity event id, so `GetEvent` reads one record from the index. Dropped-record gaps appear as device gaps in Coverage. Comparisons, patterns and saved views need the server and return `unavailable`. `tests/activity_parity.rs` checks the parity on a shared fixture.
- **Audit checkpoints** (`SignedAuditCheckpoint`): signed snapshots of the audit log head that can be verified later.
- **File safety** (`fs_hardening`): private directory and file permissions, and refusal to follow symlinks.
- JSON encoders for Grants, Receipts and check-in messages.

## Use it

```sh
cargo test -p grdr-store-local --locked
```

## Related

- [`grdr-daemon`](../../programs/grdr-daemon/): the owner of these files.
- [`grdr`](../../programs/grdr/): `grdr audit verify` checks a local audit log.
- [`grdr-uplink`](../../programs/grdr-uplink/): the program that sends data to the server.
