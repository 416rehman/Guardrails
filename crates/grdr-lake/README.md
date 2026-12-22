# grdr-lake

The long-term store for events. It writes them in compact Parquet files on top of any object store, encrypted, and answers search queries over them.

## Who uses it

The server. It writes events as they arrive and reads them back for the Sessions and Respond screens and for hunts.

## What it does

- Writes batches of events into encrypted Parquet segments with a manifest that is checked on read (`LakeStore`).
- Rebuilds its catalogue from the stored objects (`LakeRebuildResult`).
- Repairs segments: splits those above the size bound and rebuilds one whose file is missing or damaged from the archive of raw batches (`LakeStore::rebuild_oversized_segments`). A rebuild that the archive cannot fully cover fails and changes nothing.
- Answers queries with Apache DataFusion over the segments, and skips whatever cannot match before it reads a byte: segments outside the time window, segments without the session or observable, row groups ruled out by column statistics or by a bloom filter.
- Merges small segments (compaction) a bounded number of rows at a time and deletes data when its retention period ends.
- Honours legal holds and gives an erasure receipt when data is erased on request.
- Uses a fencing token so two writers cannot corrupt the same organisation's data.
- Buffers appended batches in a memtable bounded by `memtable_budget_bytes`: an append past the budget is refused with `GRDR-LAKE-0009` until a flush. A flush records the bus offset it made durable in the same catalogue transaction, so a restart replays only the rest and a batch the lake already holds is never stored twice.
- Keeps an erased session erased: a batch replayed after erasure arrives without its content.

It implements `EventsPort` from [`grdr-ports`](../grdr-ports/) and stores bytes through `BlobPort`, so it runs on a local folder or on S3.

## How events are stored

- One segment is one Parquet file with one row group of at most `row_group_max_rows` rows, compressed with zstd, with column statistics and page indexes on. Rows are sorted by device, session, epoch, monotonic time, lane and sequence, so a session sits in a few contiguous ranges.
- Every page and the footer are encrypted with Parquet modular encryption. Each file gets a fresh random key, wrapped under the organisation's key for that class and day and stored in the footer. The organisation, class, day and object path are bound into every page, so a copied or moved object fails to open.
- The columns are the record envelope, the fields listed in [`lake_columns.toml`](lake_columns.toml) (typed from the schema registry, so a duration is a number and `9` sorts before `100`) and a map for every other field. To promote another field, add it to that file; nothing in the code names it.
- Bloom filters live in the catalogue next to the segment statistics, not inside the Parquet file, because Parquet cannot write bloom filters on encrypted columns. The columns that get one are the ones `lake_columns.toml` marks.
- The raw batches the server received are kept byte for byte in an archive object per lane and day: also Parquet, also encrypted, with the payload compressed by zstd. Erasing a session strips the payload of the batches that carry it and keeps their digests.

## How queries run

A query takes the unflushed tail and the catalogue under short locks and then lets go of both, so appending and flushing never wait for a query that is reading objects. A scan thread reads only the segments and columns the query needs and feeds DataFusion; a query that has enough rows stops the scan. The engine runs inside the memory limit `query_memory_bytes` and never spills to disk, so decrypted rows are never written to a temporary file: a query that outgrows the limit fails with an error.

`Timeline`, `Scan`, `Aggregate` and `Hunt` take an optional time window. Minimum and maximum compare numbers as numbers where the column is a number, and distinct counts use a fixed-size sketch.

## Limits

All bounds come from `[server.lake]` in `contracts/limits.toml`: segment rows and bytes, zstd level, bloom filter size and minimum rows, query memory, how many batches the scan may run ahead, rows per batch and the compaction merge buffer.

## Use it

```sh
cargo test -p grdr-lake --locked
```

To print the size and speed table of the trace-storage audit for your machine:

```sh
GRDR_LAKE_REPORT_ROWS=1000000 cargo test -p grdr-lake --release --test lake_scale_report -- --ignored --nocapture
```

## Related

- [`grdr-blob`](../grdr-blob/): where the segments are stored.
- [`grdr-crypto`](../grdr-crypto/): the encryption.
- [`grdr-export`](../grdr-export/): sends events on to SIEMs (security log platforms) from the server.

`LakeStore::scan_export_range` pages through committed records for one organisation, filtered by
sequence and observation time. Pass the returned cursor to fetch the next page. The scan returns
metadata so replay jobs can apply the destination's delivery policy.
