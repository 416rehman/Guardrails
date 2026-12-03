# CODEX.md

@AGENTS.md

## Codex CLI specifics
- Follow the `<10 min` fast-ship workflow in `AGENTS.md` using `scripts/dev/`:
  - `node scripts/dev/worktree.mjs create --issue <n> --branch <branch>` (keeps worktrees on fast NVMe storage when `GRDR_WT_ROOT` or `F:` is available).
  - `node scripts/dev/build-pool.mjs verify --cwd <wt>` (changed-file `rustfmt`, pooled `CARGO_TARGET_DIR` + `kache`, touched-crate `-p` clippy/test).
  - `node scripts/dev/ship.mjs` to validate, commit, merge `origin/latest-main`, push, open/update the PR, and enqueue for `node scripts/dev/merge-queue.mjs`.
  - `node scripts/dev/batch-audit.mjs run-codex` to run single-pass parallel wave audits across `trust-core-security`, `architecture-review`, and `ui-visual-sweep` buckets asynchronously.
- Reasoning effort overrides (always set explicitly when invoking `codex exec`):
  - Mechanical fixes, merge conflict resolution, and trivial docs/pins: `-c model_reasoning_effort="low"`
  - Standard feature implementation, bug fixes, `architecture-review`, and `ui-visual-sweep` wave buckets: `-c model_reasoning_effort="medium"`
  - `trust-core-security` wave audits: `-c model_reasoning_effort="high"`
- Always pass `--ephemeral -c features.hooks=false -c notify=[]` plus disabled unused GUI/3D MCP servers in automated Codex lanes, and never touch `.git/` internals.
