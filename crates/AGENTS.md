# crates

Library crates of the root Cargo workspace. A crate's own `AGENTS.md`, where it has one, is its contract (layer, invariants, allowed dependencies, how to test): read it before editing the crate. New contracts start from `docs/agents/templates/crate-AGENTS.md`.

## Rules
- Layers and allowed dependency edges are data in `contracts/architecture.toml`, checked by `node scripts/check-architecture.mjs`.
- Many crates, or files in them, are trust core (`security/trust-core.paths`): run `grdr-threat-model-change` before changing them.
- A new crate starts with `grdr-scaffold-crate`; a new store, bus, blob, sandbox or sensor back end with `grdr-add-port-adapter`.

## Test and lint
Run only what you touched; `node scripts/dev/build-pool.mjs verify --cwd <wt> --plan` prints the scoped commands for your diff.
- One crate: `cargo clippy --locked -p <crate> --all-targets -- -D warnings` and `cargo test --locked -p <crate>`.
- Format only the files you changed: `rustfmt --edition 2024 --check <files>`.
- Whole workspace (workspace-wide changes only; CI runs it on every PR): `cargo fmt --all -- --check`, `cargo clippy --workspace --locked --all-targets -- -D warnings`, `cargo test --workspace --locked`, `cargo deny --config security/deny.toml check`.
