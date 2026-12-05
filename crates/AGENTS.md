# crates

Library crates of the root Cargo workspace. A crate's own `AGENTS.md`, where it has one, is its contract (layer, invariants, allowed dependencies, how to test): read it before editing the crate. New contracts start from `docs/agents/templates/crate-AGENTS.md`.

## Rules
- Layers and allowed dependency edges are data in `contracts/architecture.toml`, checked by `node scripts/check-architecture.mjs`.
- Many crates, or files in them, are trust core (`security/trust-core.paths`): run `grdr-threat-model-change` before changing them. A crate contract `AGENTS.md` under a trust-core path lands through a pull request, not the dev-meta lane.
- Realm code (the `opr_` Operator Plane, the `org_` / `acc_` console) proves its isolation with negative tests here as in `programs/` (root `AGENTS.md`).
- `crates/grdr-ui-model/` is interface code: the root `AGENTS.md` interface skills and UI screenshot rule apply.
- A new crate starts with `grdr-scaffold-crate`; a new store, bus, blob, sandbox or sensor back end with `grdr-add-port-adapter`.

## Test and lint
`node scripts/dev/build-pool.mjs verify --cwd <wt>` runs changed-file `rustfmt` and clippy and tests for the crates you touched; `--plan` prints them. Manual extra:
- Whole workspace (workspace-wide changes only; CI runs it on every PR): `cargo fmt --all -- --check`, `cargo clippy --workspace --locked --all-targets -- -D warnings`, `cargo test --workspace --locked`, `cargo deny --config security/deny.toml check`.
