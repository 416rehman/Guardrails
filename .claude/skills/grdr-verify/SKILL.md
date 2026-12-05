---
name: grdr-verify
description: Run fast deterministic repository gates via scripts/dev/build-pool.mjs before shipping or when CI reports a failure.
license: Apache-2.0
metadata:
  version: "4"
  owner: agent-kit
---

# Run fast local verification gates

CI runs the full workspace matrix on every pull request. Locally, run the scoped fast gate via `scripts/dev/build-pool.mjs` so each issue finishes in under 10 minutes without thrashing disk or cache slots.

| Scope | Command |
|---|---|
| Fast PR pre-ship verify (recommended) | `node scripts/dev/build-pool.mjs verify --cwd <wt>` |
| See what verify will run for your diff | `node scripts/dev/build-pool.mjs verify --cwd <wt> --plan` |
| One area by hand | the "Test and lint" list in the nearest folder `AGENTS.md` |
| Full Rust fmt (manual/wave) | `cargo fmt --all -- --check` |
| Full Rust clippy (manual/wave) | `node scripts/dev/build-pool.mjs run --cwd <wt> -- cargo clippy --workspace --locked --all-targets -- -D warnings` |
| Full Rust tests (manual/wave) | `node scripts/dev/build-pool.mjs run --cwd <wt> -- cargo test --workspace --locked` |
| Dependencies & licences | `cargo deny --config security/deny.toml check` |
| Hooks & dev scripts | `node --test scripts/dev/*.test.mjs .claude/hooks/*.test.mjs .agents/hooks/*.test.mjs` |

## What `build-pool.mjs verify` checks automatically
- Format on changed `.rs` files (`rustfmt --edition 2024 --check --config skip_children=true ...`).
- `cargo clippy --locked -p <touched...> --all-targets -- -D warnings` and `cargo test --locked -p <touched...>` inside one pooled NVMe/`kache` slot (Markdown-only changes in a crate touch no crate).
- `cargo deny --config security/deny.toml check` when manifests or lockfiles changed.
- `node scripts/check-architecture.mjs` when workspace crates/contracts changed.
- Every other area from `scripts/dev/verify-areas.json`: the touched web package (with the apps that use it) or app, the whole web gate only for workspace-level web files, `desktop/grdr-desktop` and the kernel object by manifest path, hook tests when hooks or agent hook config changed, the test file of a changed script, and `agent-context.mjs check` when an `AGENTS.md`, `CLAUDE.md` or skill changed. Add a new area there, not in code.

## Rules
1. Never weaken tests, assertions, or lint rules to pass.
2. Fix failures inside your issue's write set cleanly, without `#[allow]` workarounds or `unwrap`/`expect`/`panic!` in non-test Rust.
3. Keep non-test source files under 500 lines (`grdr-structure` S1-S7) and commit subjects to a single Conventional Commit line <= 72 characters.
