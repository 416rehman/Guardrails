# desktop

Rules for Guardrails Desktop (`desktop/grdr-desktop`), the Rune GPU app. The root `AGENTS.md` applies as well; this file adds what is specific here.

## Rules
- `grdr-desktop` is its own Cargo workspace outside the root one: root `cargo` commands do not build it unless you pass its manifest.
- Before any interface change read `ui-architect`, `grdr-interface` and `signs-of-ai-design`. Desktop follows the same six Platform Personality Pillars and Porcelain Light / Carbon Obsidian palette as the web (`signs-of-ai-design`, `grdr-visual-audit`), with the canonical Rune components (`grdr-ui-primitives`).
- `ui-architect` principles apply as on the web: exponential spacing tokens, Lucide icons (never emojis), smart defaults, ethical friction on high-stakes approvals, inert rendering of untrusted text.
- UI PRs carry real Desktop GPU captures, taken locally and never committed (`grdr-visual-audit`).

## Test and lint
- `cargo fmt --manifest-path desktop/grdr-desktop/Cargo.toml -- --check`
- `cargo clippy --locked --manifest-path desktop/grdr-desktop/Cargo.toml --all-targets -- -D warnings`
- `cargo test --locked --manifest-path desktop/grdr-desktop/Cargo.toml`
- Run it: `cargo run --manifest-path desktop/grdr-desktop/Cargo.toml`
