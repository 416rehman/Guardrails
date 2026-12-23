# scripts/dev

Developer and agent workflow scripts. They are dev-meta: a change made only of them ships on the fast lane. `README.md` describes each script.

## Workflow
- The startup worktree sweep (bottom-up, skipping worktrees owned by running agents) is a root `AGENTS.md` rule. `GRDR_WT_ROOT` is `E:\guardrails-wt\`: new worktrees, build pools, ship state and the kache cache live on `E:` (`GRDR_WT_ROOT`, `GRDR_BUILD_ROOT`, `GRDR_SHIP_STATE_DIR`, `KACHE_CACHE_DIR`), never on a slow HDD. Older worktrees on `F:`, under `.claude/worktrees` or in Gemini/Codex folders are finished where they are and pruned once merged, never moved.
- Create a worktree: `node scripts/dev/worktree.mjs create --issue <n> --branch <branch>` (`rescue` on a stale `index.lock`; never edit `.git/`).
- Verify: `node scripts/dev/build-pool.mjs verify --cwd <wt>` runs changed-file `rustfmt`, touched-crate clippy and test in pooled `CARGO_TARGET_DIR` slots with `kache`, and the gates of every other area you touched. `verify-areas.json` is the one list of area commands: change a gate there, not in an `AGENTS.md`. `--plan` prints the commands without running them. A slot keeps dependency artifacts for the last 12 worktrees it served, so they are reused; when it switches to another worktree it first cleans the workspace's own crates, because cargo would otherwise take them from the worktree it built before.
- Run every other cargo build, check or test through the pool too: `node scripts/dev/build-pool.mjs run --cwd <wt> -- cargo test -p <crate> <filter>`. A plain `cargo` in a worktree builds every dependency again in that worktree's own `target/`, which is what saturates the host when many agents work at once. Iterate with `cargo check`/targeted tests and run `verify` once before shipping; never `touch` sources to force a rebuild.
- Ship in about 15 seconds without waiting on LLM CI: `node scripts/dev/ship.mjs --issue <n> --cwd <wt> --branch <branch> --commit "<subject>" --body-file <file>` (UI PRs add `--screenshots p1,p2`). It validates, commits, merges `origin/latest-main`, pushes, opens or updates the PR and enqueues it.
- A pull request branched before ADR-0060 that conflicts with `main` only in the error-code docs or the proto descriptor, which are no longer committed, needs no agent: `node scripts/dev/resolve-generated.mjs --pr <n>` merges main, deletes them and pushes.
- Run `node scripts/dev/merge-queue.mjs --watch --include-open` asynchronously: it updates behind PRs, squash-merges green ones, prunes merged worktrees and flags due wave audits.
- When many ready PRs wait on Actions capacity, run `node scripts/dev/merge-train.mjs --watch` beside the merge queue: it tests up to six PRs in one CI run and merges each, so a backlog drains several PRs per run instead of one.
- PRs ship on green deterministic local and CI gates with no synchronous per-PR LLM judge (ADR-0043). LLM security, architecture and UI visual reviews run asynchronously across merged waves (default 20 commits, 10 for trust core; blocker and major findings only): `node scripts/dev/batch-audit.mjs plan --write` or `run-codex`. File actionable findings as neutral fix issues, and as D-62 private advisories when security-sensitive.
- Scripts that start agent sessions set `GRDR_CONTEXT_SUGGEST=0` so the end-of-turn context hook stays quiet.

## Test
The gate runs the test file of each script you change (`--plan` lists it). Every script suite at once, for a change shared by several scripts: `node --test scripts/dev/*.test.mjs`.
