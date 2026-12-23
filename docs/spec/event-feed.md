<!-- SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0 -->

# Host Event Feed (`grdr.api.feed.v1alpha1.FeedService`)

Stability class: `experimental` (`contracts/surfaces.toml`, package `api.feed.v1alpha1`). The wire shape, the REST parameters and the limit names can change between pre-release builds. The class moves when the package is promoted.

The event feed lets a host product or partner system read the organisation's event records from the server in order, stop, and resume later from a cursor it was handed, with no duplicates and no gaps. It is the pull side of the export pipeline in `docs/design/25-integrations-imports-exports.md`: the records are the same records a push destination receives.

## 1. Records

Each feed entry carries one export envelope (`grdr.export.v1alpha1.StreamExportEnvelope`) as JSON in `envelope`, with the fields `grdr_export`, `stream`, `record_id`, `revision`, `dedup_key`, `emitted_at`, `organisation`, `replay`, `schema` and `record`. The OCSF mapping is the one pull and push destinations share (`docs/design/25-integrations-imports-exports.md`). A reader that already parses a webhook destination's payload parses the feed with no change.

Streams today: `finding`, `approval`, `decision`, `audit`. A `streams` filter takes a subset; an unknown stream name is refused with `UNKNOWN_FEED_STREAM`.

## 2. Operations

| RPC (Connect) | REST | Purpose |
|---|---|---|
| `Read` | `GET /v1/feed` | Return up to `limit` records after `cursor`, the cursor to resume from, and any gap records. |
| `Follow` | `GET /v1/feed?wait_ms=<n>` | The same read, but when nothing is newer than `cursor` the call waits up to `timeout_ms` (REST: `wait_ms`) for a record, then returns. |

REST query parameters: `cursor`, `limit`, `streams` (comma separated), `occurred_from_ms`, `occurred_until_ms`, `wait_ms`. Both operations need the `audit.read` permission and are audited as a sensitive read.

Connect: `POST /grdr.api.feed.v1alpha1.FeedService/Read` and `/Follow` with the request messages in `contracts/proto/grdr/api/feed/v1alpha1/feed.proto`.

`Follow` is a long poll, not a stream: each call returns once, and the reader calls it again with the returned `next_cursor`.

## 3. Cursor

The cursor is the export record sequence, wrapped as an opaque token. Callers store it and send it back unchanged; they never build or compare one. The token is the `grdr.export.v1alpha1.ExportCursor` message (the one cursor type, generated from the proto), base64url encoded, and is bound to one organisation.

- An empty cursor starts at the oldest record still kept.
- `next_cursor` is the position after the last record in the page (or after the last record the read skipped). Reading from it returns the next record, never a repeat and never a skip.
- A cursor from another organisation, a cursor that does not decode, and a cursor ahead of the newest record are refused with `INVALID_FEED_CURSOR` (HTTP 400).
- A cursor is valid for the retention window (section 5). `has_more` is true when the page was cut by `limit` and more records are available now.

A time-range read (`occurred_from_ms`, `occurred_until_ms`) pages the same way: the cursor walks the sequence and the time bounds filter what is returned, so 2,000 decisions in the range come back across pages with no duplicates.

## 4. Gap records

A gap is returned in `gaps` rather than failing the read, so a reader always learns what it lost.

| `reason` | Meaning |
|---|---|
| `retention_expired` | The cursor, or the requested start time, is older than the oldest kept record. `earliest_cursor` is the first position a reader can still resume from, and `through_ms` is the event time up to which records were removed. The same response carries the records that remain, starting at the earliest kept record. |
| `unreadable` | A stored record could not be decoded. It is skipped and reported; the rest of the page is unaffected. |

## 5. Retention and limits

The feed reads the server's outbox event log. Records are kept for `feed_retention_hours` and at most `feed_retained_max_events`, whichever is reached first, and never removed past the position of the slowest push destination. Retention removes the oldest records first, so the removed range is always a prefix and the gap is exact.

Limits (`contracts/limits.toml`, `[server.integrations]`): `feed_retention_hours`, `feed_retained_max_events`, `feed_read_page_default`, `feed_read_page_max`, `feed_follow_wait_max_ms`, `feed_follows_per_principal`, `feed_follows_per_organisation`. A request over a page or wait maximum is clamped, not refused. A `Follow` over the concurrent slot limit is refused with `TOO_MANY_FEED_FOLLOWS` (HTTP 429).

## 6. Access

A credential reads only its own organisation's records. Use a service account whose role holds `audit.read` (the owner, auditor and privacy officer roles do). Device and operator-plane credentials are refused (HTTP 403).

## 7. Availability

The feed needs the local outbox in `embedded` or `ephemeral` mode. With the outbox `disabled` or `shared`, both operations return `FEED_UNAVAILABLE` (failed precondition, HTTP 400). The server observes the default organisation's changes today; other organisations are not fed until multi-organisation observation lands.
