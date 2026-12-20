# grdr-lake

The long-term store for events. It writes them in compact Parquet files on top of any object store, encrypted, and answers search queries over them.

## Who uses it

The server. It writes events as they arrive and reads them back for the Sessions and Respond screens and for hunts.

## What it does

- Writes batches of events into encrypted Parquet segments with a manifest that is checked on read (`LakeStore`).
- Rebuilds its catalogue from the stored objects (`LakeRebuildResult`).
- Repairs segments: splits those above the size bound and rebuilds one whose file is missing or damaged from the archive of raw batches (`LakeStore::rebuild_oversized_segments`). A rebuild that the archive cannot fully cover fails and changes nothing.
- Runs queries over segments, skipping those that cannot match through a small per-segment filter.
- Merges small segments (compaction) and deletes data when its retention period ends.
- Honours legal holds and gives an erasure receipt when data is erased on request.
- Uses a fencing token so two writers cannot corrupt the same organisation's data.
- Buffers appended batches in a memtable bounded by `memtable_budget_bytes`: an append past the budget is refused with `GRDR-LAKE-0007` until a flush. A flush records the bus offset it made durable in the same catalogue transaction, so a restart replays only the rest and a batch the lake already holds is never stored twice.
- Keeps an erased session erased: a batch replayed after erasure arrives without its content.

It implements `EventsPort` from [`grdr-ports`](../grdr-ports/) and stores bytes through `BlobPort`, so it runs on a local folder or on S3.

## Use it

```sh
cargo test -p grdr-lake --locked
```

## Related

- [`grdr-blob`](../grdr-blob/): where the segments are stored.
- [`grdr-crypto`](../grdr-crypto/): the encryption.
- [`grdr-export`](../grdr-export/): sends events on to SIEMs (security log platforms) from the server.

`LakeStore::scan_export_range` pages through committed records for one organisation, filtered by
sequence and observation time. Pass the returned cursor to fetch the next page. The scan returns
metadata so replay jobs can apply the destination's delivery policy.
