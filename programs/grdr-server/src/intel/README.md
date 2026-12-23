# Threat intelligence mirror

The server keeps a copy of the public threat intelligence feeds up to date and hands it to your devices. A device learns about a malicious package or an exploited vulnerability the next time it checks in, with no outside request of its own.

## What it does

- Fetches each declared feed when its interval is due: OpenSSF malicious packages, GitHub malware advisories and the CISA known-exploited list.
- Publishes each feed as one signed organisation intel pack, `mirror-<feed id>`, in the Ask or Watch mode the feed declares. Devices receive it in their check-in like any other organisation intel pack.
- Keeps the newest records that fit a pack (`intel.mirror_pack_max_kb`). When a feed holds more, the refresh says so (`truncated`).
- Records each refresh as an audit entry, `intel.mirror_refreshed` or `intel.mirror_failed`, with the record count and the time the feed was read. A failed refresh keeps the last good pack in place and is tried again sooner; the same failure repeating adds no new audit entry.
- Never publishes anything that did not pass the same intel pack checks a device applies.

## Feeds are data

The shipped list is [`packs/lists/intel-feeds.toml`](../../../../packs/lists/intel-feeds.toml). To add, change or drop a feed, name a file in `GRDR_INTEL_MIRROR_FILE` with the same `[[feed]]` tables: an entry with a shipped feed's id replaces it, and `disabled = true` drops it. A new feed that uses an existing adapter and normaliser is a data change only. The file must be a regular file only the server user or root can write.

```toml
format = "grdr.intel-feeds.v1"

[operator]
network = true               # false on a site with no route out: nothing is fetched
export_dir = "/var/lib/grdr/intel-export"
first_party_publication = false

[[feed]]
id = "partner-kev"
publisher = "Partner mirror"
adapter = "json_document"
normaliser = "cisa_kev"
url = "https://intel.partner.example/kev.json"
interval_secs = 3600
mode = "watch"
redistribution = "server_local_only"
```

Intervals, sizes and request budgets are bounded by the `[intel]` section of `contracts/limits.toml`.

## What may leave the server

Each feed declares a `redistribution` class.

- `public`: delivered to your devices and written to `export_dir`.
- `server_local_only`: delivered to your devices, never exported. The CISA list ships this way until its redistribution terms are settled, so a pack you carry to another site holds no CISA records.
- `reference_only`: kept as a reference to the upstream verdict. It is never delivered to devices or exported, and switching a feed to it withdraws its pack.

`export_dir` receives `<feed id>.json` with the records upstream databases can take, and `<feed id>.provisional.json` with records in ecosystems no upstream accepts yet. Records Guardrails wrote itself are refused until `first_party_publication = true`.

## Sites with no route out

Set `network = false`. The mirror never fetches; packs arrive through the air-gap import and are served to devices by the same check-in. Carry the files in `export_dir` of a connected server.

## Not covered yet

- The console and the health response do not show the per-feed status yet; the audit log does.
- A server that shares its store with replicas does not run the mirror: it needs one writer.
- The mirror's requests do not pass through the organisation egress policy.
- A feed holds only its newest records on a device; the full set needs the base and daily segment channel.

## Use it

```sh
cargo test -p grdr-server --locked intel::
```
