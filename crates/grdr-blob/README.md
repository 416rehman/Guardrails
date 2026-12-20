# grdr-blob

Object storage for Guardrails: a folder on disk, or any S3-compatible service.

## Who uses it

The server, which stores the event lake and backups through it. Operators choose the back end by choosing a server profile; they do not call this crate.

## What it offers

- `FilesystemBlobStore`: stores objects as files under a directory. Used by the `embedded` profile.
- `S3BlobStore`: speaks the S3 protocol directly (own request signing and XML handling, no AWS SDK). Settings cover addressing style (path or virtual host), transport security, credentials and object lifecycle mode (`S3BlobConfig`). It also has a conformance report that checks a given bucket supports what Guardrails needs (`S3ConformanceReport`), and a live data-plane probe (`S3BlobStore::run_data_plane_probes`, returning `S3DataPlaneReport`) that writes, reads back, lists, range-reads, uploads in parts and deletes versioned objects under a scratch prefix, follows paginated version listings, then removes only the versions it wrote. The report carries the store's `Server` header so callers can tell which implementation answered. `grdr server preflight --check-object-store-data` runs it before a server starts on the bucket.
- `FilesystemBlobStore` also streams: `put_stream` copies a reader into an object through a fixed buffer and hashes it on the way, `digest` hashes a stored object the same way, and `rename_object` moves one within an organisation. The air-gap importer uses them so a multi-gigabyte bundle never sits in memory; the S3 store has no equivalent yet.
- Both implement the `BlobPort` trait from [`grdr-ports`](../grdr-ports/): put, versioned put, get, ranged reads and the rest of that trait.

## Use it

```sh
cargo test -p grdr-blob --locked
```

To run a server on S3, see [Server profiles](../../docs/product/operate/server-profiles.md) and the `grdr server preflight` command in [`programs/grdr`](../../programs/grdr/).

## Related

- [`grdr-lake`](../grdr-lake/): the main user.
- [`grdr-ports-testkit`](../grdr-ports-testkit/): the shared tests this crate passes.
