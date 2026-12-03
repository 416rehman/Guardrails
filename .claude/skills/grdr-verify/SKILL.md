---
name: grdr-verify
description: Run fast deterministic repository gates via scripts/dev/build-pool.mjs before shipping or when CI reports a failure.
license: Apache-2.0
metadata:
  version: "3"
  owner: agent-kit
---

# Run fast local verification gates

CI runs the full workspace matrix on every pull request. Locally, run the scoped fast gate via `scripts/dev/build-pool.mjs` so each issue finishes in under 10 minutes without thrashing disk or cache slots.

| Scope | Command |
|---|---|
| Fast PR pre-ship verify (recommended) | `node scripts/dev/build-pool.mjs verify --cwd <wt>` |
| Full Rust fmt (manual/wave) | `cargo fmt --all -- --check` |
| Full Rust clippy (manual/wave) | `node scripts/dev/build-pool.mjs run --cwd <wt> -- cargo clippy --workspace --locked --all-targets -- -D warnings` |
| Full Rust tests (manual/wave) | `node scripts/dev/build-pool.mjs run --cwd <wt> -- cargo test --workspace --locked` |
| Dependencies & licences | `cargo deny --config security/deny.toml check` |
| Hooks & dev scripts | `node --test scripts/dev/*.test.mjs .claude/hooks/*.test.mjs .agents/hooks/agy-pre-tool-use.test.mjs` |

## What `build-pool.mjs verify` checks automatically
- Format on changed `.rs` files (`rustfmt --edition 2024 --check --config skip_children=true ...`).
- `cargo clippy --locked -p <touched...> --all-targets -- -D warnings` and `cargo test --locked -p <touched...>` inside one pooled NVMe/`kache` slot.
- `cargo deny --config security/deny.toml check` when manifests or lockfiles changed.
- `node scripts/check-architecture.mjs` when workspace crates/contracts changed.
- `pnpm --dir web run typecheck` and `test` when `web/` changed.
- Hook and script unit tests when `.claude/hooks/`, `.agents/hooks/`, or `scripts/` changed.

## Rules
1. Never weaken tests, assertions, or lint rules to pass.
2. Fix failures inside your issue's write set cleanly, without `#[allow]` workarounds or `unwrap`/`expect`/`panic!` in non-test Rust.
3. Keep non-test source files under 500 lines (`grdr-structure` S1-S7) and commit subjects to a single Conventional Commit line <= 72 characters.
