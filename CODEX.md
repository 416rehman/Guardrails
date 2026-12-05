# CODEX.md

@AGENTS.md

## Codex CLI specifics
- Follow the `<10 min` fast-ship workflow in `AGENTS.md` using `scripts/dev/`:
  - `node scripts/dev/worktree.mjs create --issue <n> --branch <branch>` (keeps worktrees on fast NVMe storage under `GRDR_WT_ROOT`, `GRDR_BUILD_ROOT`, `GRDR_SHIP_STATE_DIR` and `KACHE_CACHE_DIR`, all on `E:`).
  - `node scripts/dev/build-pool.mjs verify --cwd <wt>` (changed-file `rustfmt`, pooled `CARGO_TARGET_DIR` + `kache`, touched-crate `-p` clippy/test).
  - `node scripts/dev/ship.mjs` to validate, commit, merge `origin/latest-main`, push, open/update the PR, and enqueue for `node scripts/dev/merge-queue.mjs`.
  - `node scripts/dev/batch-audit.mjs run-codex` to run single-pass parallel wave audits across `trust-core-security`, `architecture-review`, and `ui-visual-sweep` buckets asynchronously.
- Reasoning effort overrides (always set explicitly when invoking `codex exec`):
  - Mechanical fixes, merge conflict resolution, and trivial docs/pins: `-c model_reasoning_effort="low"`
  - Standard feature implementation, bug fixes, `architecture-review`, and `ui-visual-sweep` wave buckets: `-c model_reasoning_effort="medium"`
  - `trust-core-security` wave audits and foundational Phase 1 / Phase 2 independent reviews: `-c model_reasoning_effort="high"`
- **Bottom-up foundations & realm separation:** Do not start upper-layer features while Layer 0/1 foundations remain unmerged; verify Operator BIOS (`opr_` / `Grdr::Operator`) vs Customer Console Admin (`org_` / `acc_` / `Grdr::Console`) isolation with negative tests.
- Codex runs without the skill-gate hook, so read the skills named in AGENTS.md "Required skills" (`.claude/skills/<name>/SKILL.md`) yourself before designing or editing product, interface or user-facing text; `.claude/hooks/skill-gates.json` lists which paths need which skill.
- Always pass `--ephemeral -c features.hooks=false -c notify=[]` plus disabled unused GUI/3D MCP servers in automated Codex lanes, and never touch `.git/` internals.
