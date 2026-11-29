# grdr-intel

Threat intelligence: reads feeds of known-bad packages and addresses, and answers "is this thing known to be bad?" quickly and offline.

## Who uses it

Nothing in this repository calls it yet. It is a tested library that is ready to be wired into the server and the endpoint programs.

## What it does

- **Normalises observables** (domains, IPs, hosts, package names) into one standard form so lookups match (`normalize_observable`).
- **Reads feeds**: STIX (a threat-intelligence format) bundles, TAXII (a threat-intelligence exchange protocol) envelopes, MISP (a threat-sharing platform) events, OSV (open vulnerability database) records, OpenSSF malicious-package reports, GitHub advisories and the CISA known-exploited list.
- **Builds a compact index** (`BinaryFuse24`, `IntelIndex`) that can be shipped inside a signed pack and queried without a network call.
- **Validates packs** and applies governance rules for what may be published (`IntelGovernancePolicy`).
- **Shares sightings anonymously**: counts how common an artefact is in coarse buckets only (`SightingsAggregator`, `PrevalenceBucket`).
- A circuit breaker that limits how many intel blocks an hour can add (`IntelCircuitBreaker`).

## Use it

```sh
cargo test -p grdr-intel --locked
```

A sample pack is in [`packs/intel/`](../../packs/intel/).

## Status

The parsers, index and checks work and have tests. Fetching feeds over the network is not part of this crate, and no program imports intel packs today.

## Related

- [`packs/lists`](../../packs/lists/): the governance settings it reads.
- [`grdr-core`](../grdr-core/): the decision engine. It does not read intel yet.
