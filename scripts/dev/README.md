# Developer Fast-Ship Tools

Portable scripts that let engineers and automated agents classify changes, manage isolated worktrees, run pooled builds, open pull requests, merge green pull requests, and run massively batched wave audits without waiting synchronously on slow storage or per-change review queues.

## Scripts

- `risk-lane.mjs`: Classifies changed paths into batched wave audit buckets (`trust-core-security`, `architecture-review`, `ui-visual-sweep`, or `none`) with zero synchronous per-MR judges (`perMrEvaluators = []`), and detects touched workspace crates and deterministic verification gates.
- `worktree.mjs`: Creates, rescues (when a stale lock blocks commits), removes git worktrees, reclaims stale remote-fetch/build-slot locks (`rescue-locks`), aligns `origin/main` with `origin/latest-main`, and fast-forwards clean `main` checkouts (`sync-main`) using fast storage (`GRDR_WT_ROOT`).
- `build-pool.mjs`: Allocates pooled `CARGO_TARGET_DIR` and `pnpm` build slots with `kache` caching (`GRDR_BUILD_ROOT`) and runs fast changed-file formatting and crate-scoped clippy/test verification.
- `verify-plan.mjs` and `verify-areas.json`: Turn a change set into the gates `build-pool.mjs verify` runs. Each area (a web package or app, Desktop, the kernel object, hooks, a script and its test, agent context files) is a data entry in `verify-areas.json`; `verify --plan` prints the commands without running them.
- `agent-context.mjs`: `check` confirms every folder `AGENTS.md` has a `CLAUDE.md` that only imports it and every skill `paths` glob still matches a file; `write` adds missing imports and links `.agents/skills` to `.claude/skills` for Codex, Gemini CLI and Antigravity.
- `ship.mjs`: Validates commit subjects, branch names, non-committed screenshots, and D-62 neutrality, cleanly rescues stale locks, commits, merges `origin/latest-main`, pushes, opens or updates the pull request, and enqueues it for merging.
- `merge-queue.mjs`: Polls open and watched pull requests in parallel, updates behind branches, queues failing or conflicting pull requests for repair, squash-merges green pull requests, prunes merged worktrees, and signals when batched wave audits are due.
- `resolve-generated.mjs`: Merges `origin/main` into open pull requests (`--pr <n>` or `--all` conflicting ones, `--skip <n,...>`, `--dry-run`) whose only conflicts are the generated files that are no longer committed (error-code docs, the proto descriptor), deletes them and pushes the merge; a pull request with a source conflict is reported and left alone.
- `batch-audit.mjs`: Collects merged commits since the last watermark into parallel `trust-core-security`, `architecture-review`, and `ui-visual-sweep` wave buckets and runs single-pass asynchronous reviews across whole batches.
