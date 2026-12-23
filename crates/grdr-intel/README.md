# grdr-intel

Threat intelligence: reads feeds of known-bad packages and addresses, and answers "is this thing known to be bad?" quickly and offline.

## Who uses it

[`grdr-server`](../../programs/grdr-server/src/intel/) runs the feed mirror with it and publishes the result to devices. [`grdr-updater`](../../programs/grdr-updater/) shares its list of keys no pack may carry.

## What it does

- **Normalises observables** (domains, IPs, hosts, package names) into one standard form so lookups match (`normalize_observable`).
- **Reads feeds**: STIX (a threat-intelligence format) bundles, TAXII (a threat-intelligence exchange protocol) envelopes, MISP (a threat-sharing platform) events, OSV (open vulnerability database) records, OpenSSF malicious-package reports, GitHub advisories and the CISA known-exploited list.
- **Builds a compact index** (`BinaryFuse24`, `IntelIndex`) that can be shipped inside a signed pack and queried without a network call.
- **Validates packs** and applies governance rules for what may be published (`IntelGovernancePolicy`).
- **Shares sightings anonymously**: counts how common an artefact is in coarse buckets only (`SightingsAggregator`, `PrevalenceBucket`).
- A circuit breaker that limits how many intel blocks an hour can add (`IntelCircuitBreaker`).
- **Decides what may leave the server** (`publication`): which feeds' records may be exported, which belong to ecosystems upstream databases do not accept yet, and whether records Guardrails wrote itself may be published.

## Use it

```sh
cargo test -p grdr-intel --locked
```

A sample pack is in [`tests/fixtures`](tests/fixtures/).

Its bounds (the hourly block cap, the sightings cohort and tenure floors, the lane record caps) are in the `[intel]` section of `contracts/limits.toml`.

## Status

The parsers, index and checks work and have tests. Fetching feeds over the network is not part of this crate: the server does that.

## Related

- [`packs/lists`](../../packs/lists/): the governance settings it reads.
- [`grdr-core`](../grdr-core/): the decision engine. It does not read intel yet.
- [`grdr-server`](../../programs/grdr-server/src/intel/): fetches the feeds and publishes the packs.
