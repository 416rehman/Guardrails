# grdr-model

The plain data types that Guardrails passes around: what an agent tried to do, what Guardrails decided, and the record of it.

## Who uses it

Everyone who writes Rust in this repository, and anyone embedding the decision engine who needs to build an action attempt or read a Receipt.

## What it holds

- The vocabulary as types: `Mode` (`Off`, `Watch`, `Ask`, `Block`), `Verdict` (`Allow`, `Modify`, `StepUp`, `Defer`, `Deny`), `ActionClass`, `AssuranceLevel`, `GrantScope`, `KillSwitchState`, finding classes and severities.
- `ActionAttempt` (the request to judge) and `DecisionReceipt` (the signed answer), plus policy packs and rules.
- API shapes for devices, sessions, findings, rules and approvals, and a conversion layer to the wire messages in [`grdr-proto`](../grdr-proto/).
- A small query model for hunting through events (`query_ir`, `query_catalog`).
- Activity reads (`activity`): one engine that answers every `ActivityService` read over an `ActivitySource`, so the server (`SnapshotSource`) and the local console (the recorder source in [`grdr-store-local`](../grdr-store-local/)) return the same rows and Coverage. It refuses person and content fields before reading anything, samples Allow rows only (Block, Ask, Watch hits and Finding-linked events are always exact), suppresses small person-linked groups on raw counts together with their complement, hides people when the organisation is pseudonymous, and builds the `target_template` pattern column. `read_encoded` runs a method over protobuf bytes for the daemon's local API. Its numbers are the `[activity]` section of `contracts/limits.toml`.
- The AIP-160 filter parser and evaluator (`aip_filter`) shared by the server's collections and Activity, bounded in length, depth and terms by `[filter]` in `contracts/limits.toml`. Repeated enum and rule-id set fields match one value (`risk_signals:has-scripts`) or any value (`risk_signals:*`).
- Inventory deltas (`inventory_delta`): per-item content hashes and a snapshot digest of a device's agents, MCP servers and artifacts, which the endpoint and the server both compute, so a check-in can carry only what changed and the server can prove it merged it correctly. `discovery_probe` holds the plain data the daemon and the engine exchange to discover agents.
- Fleet-wide inventory totals and the agent protection rule (`inventory_summary`): an agent is sandboxed at AL3 or AL4, hooked when only its hook is installed, and discovery only otherwise.
- Where an inventory item lives (`location`) and what an endpoint may report about it (`inventory_privacy`, `inventory_screen`). A path is reported as a root (`$HOME`, `$WORKSPACE/<digest>`, `$MANAGED`, `$SYSTEM`) and a path under it, never as an absolute path, so no account name leaves the machine. `InventoryPrivacy::screen_checkin` leaves out each field that breaks the rules in [`packs/lists/inventory-privacy.yaml`](../../packs/lists/inventory-privacy.yaml) (a path that is not a location, secret material, a path into a home folder, a person's identity) and counts what it left out, so one bad field never stops a report. The endpoint and the server run the same screen.
- Signing helpers for Receipts and a coded error type (`CodedError`).
- Bounded multi-layer payload decoding (`decode`, `decode_layers`, `deflate`), deterministic secret detection (`secret_markers`), and untrusted-text redaction (`redaction`, `log_safe`).
- Schema-driven two-stage capture filtering (`capture_filter`) enforcing field dispositions (`withheld`, `redacted`, `digest_only`, `pseudonymous`, `full`) and emitting `Redaction` metadata.

## Use it

```toml
grdr-model = { workspace = true }
```

```sh
cargo test -p grdr-model --locked
```

## Status

The types are used by every program today. The public shape is not frozen; expect changes before a stable release.

## Related

- [`grdr-core`](../grdr-core/): makes the Verdicts.
- [`grdr-schema`](../grdr-schema/): the limits and schema these types follow.
