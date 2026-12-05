# scripts/dev

Developer and agent workflow scripts. They are dev-meta: a change made only of them ships on the fast lane. `README.md` describes each script.

## Workflow
- Before creating worktrees or launching a wave, inspect `git worktree list` and `GRDR_WT_ROOT` (`E:\guardrails-wt\`) for incomplete or partly complete issue worktrees and branches, and batch-finish them first in bottom-up architectural order, skipping worktrees owned by running agents.
- New worktrees, build pools, ship state and the kache cache live on `E:` (`GRDR_WT_ROOT`, `GRDR_BUILD_ROOT`, `GRDR_SHIP_STATE_DIR`, `KACHE_CACHE_DIR`), never on a slow HDD. Older worktrees on `F:`, under `.claude/worktrees` or in Gemini/Codex folders are finished where they are and pruned once merged, never moved.
- Create a worktree: `node scripts/dev/worktree.mjs create --issue <n> --branch <branch>` (`rescue` on a stale `index.lock`; never edit `.git/`).
- Verify: `node scripts/dev/build-pool.mjs verify --cwd <wt>` runs changed-file `rustfmt`, touched-crate clippy and test in pooled `CARGO_TARGET_DIR` slots with `kache`, and the gates of every other area you touched (`verify-areas.json`). `--plan` prints the commands without running them.
- Ship in about 15 seconds without waiting on LLM CI: `node scripts/dev/ship.mjs --issue <n> --cwd <wt> --branch <branch> --commit "<subject>" --body-file <file>` (UI PRs add `--screenshots p1,p2`). It validates, commits, merges `origin/latest-main`, pushes, opens or updates the PR and enqueues it.
- Run `node scripts/dev/merge-queue.mjs --watch --include-open` asynchronously: it updates behind PRs, squash-merges green ones, prunes merged worktrees and flags due wave audits.
- PRs ship on green deterministic local and CI gates with no synchronous per-PR LLM judge (ADR-0043). LLM security, architecture and UI visual reviews run asynchronously across merged waves (default 20 commits, 10 for trust core; blocker and major findings only): `node scripts/dev/batch-audit.mjs plan --write` or `run-codex`. File actionable findings as neutral fix issues, and as D-62 private advisories when security-sensitive.
- Scripts that start agent sessions set `GRDR_CONTEXT_SUGGEST=0` so the session-end context hook stays quiet.

## Test
- One script: `node --test scripts/dev/<name>.test.mjs`.
- All of them: `node --test scripts/dev/*.test.mjs`.
