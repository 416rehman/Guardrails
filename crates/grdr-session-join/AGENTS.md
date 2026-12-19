# grdr-session-join

layer: 1   privilege: none   surface: public   trust core: no
stability: experimental   design: docs/design/06-attribution-and-session-graph.md; notes: docs/crates/README.md

## Purpose
Owns rule-free session, process, effect, and hook correlation (`join`, `k_join`, `hops`, `reconcile`, `lifecycle`, `graph`, `outward`). Never imports `grdr-core`, `grdr-fastpath`, Cedar, detection rules, taint labels, denial counters, grant inheritance, or enforcement `Mode` ceilings.

## Invariants
- Shared-host empty, K3-only, and K6-only correlation candidates return `SessionActorKind::Undetermined` without falling back to `Human`.
- Tracked session capacity, child spawn default depth, lineage walk hop caps, and graph edge capacity are loaded from `[endpoint.session_join]` in `contracts/limits.toml` and return coded `GRDR-SESS-*` errors on exhaustion.
- `SessionRecord` carries identity and lifecycle state only (including `started_before_install: bool`).
- `#![forbid(unsafe_code)]` and `#![deny(clippy::arithmetic_side_effects)]` hold across the crate with zero panic paths in non-test code.

## Allowed dependencies
Layer 0 (`grdr-schema`), plus same-layer edges in `contracts/architecture.toml`: `grdr-crypto`, `grdr-discover`, `grdr-model`.

## How to test
- `cargo test --locked -p grdr-session-join`
- Fuzz and differential targets: none inside this crate (pure deterministic joins over structured inputs).

## Data classes
Reads: session/process/hook correlation inputs and embedded packs (`attribution-hops.yaml`, `limits.toml`). Writes: correlation outcomes and HMAC outward pseudonyms. Logs: LogSafe only.

## Limits
Bounds in `contracts/limits.toml` `[endpoint.session_join]`: `max_tracked_sessions`, `default_child_max_depth`, `lineage_walk_max_hops`, `max_graph_edges`, and the default agent grade floors `min_attribution_grade_session_exclusive`, `_shared_host`, `_multiplexer` (design 06 section 9). A caller fills `JoinContext::min_attribution_grade` from the catalogue entry, else from these defaults; the crate holds no grade table. Hot/cold spill bounds live in `[endpoint.session]` and spill through `grdr_schema::cold_store::ColdStore` (`RefuseSpill` fails with `GRDR-SESS-0005` when unattached).

## Do not
- Do not add `grdr-core`, `grdr-fastpath`, or `cedar-policy` as dependencies.
- Do not store taint labels, prior denials, `GrantInheritancePolicy`, or ceiling `Mode` fields in `SessionRecord` or `LineageGraph`.
