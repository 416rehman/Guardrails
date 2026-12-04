# Developer Fast-Ship Tools

Portable scripts that let engineers and automated agents classify changes, manage isolated worktrees, run pooled builds, open pull requests, merge green pull requests, and run massively batched wave audits without waiting synchronously on slow storage or per-change review queues.

## Scripts

- `risk-lane.mjs`: Classifies changed paths into batched wave audit buckets (`trust-core-security`, `architecture-review`, `ui-visual-sweep`, or `none`) with zero synchronous per-MR judges (`perMrEvaluators = []`), and detects touched workspace crates and deterministic verification gates.
- `worktree.mjs`: Creates, rescues (when a stale lock blocks commits), removes git worktrees, reclaims stale remote-fetch/build-slot locks (`rescue-locks`), aligns `origin/main` with `origin/latest-main`, and fast-forwards clean `main` checkouts (`sync-main`) using fast storage (`GRDR_WT_ROOT`).
- `build-pool.mjs`: Allocates pooled `CARGO_TARGET_DIR` and `pnpm` build slots with `kache` caching (`GRDR_BUILD_ROOT`) and runs fast changed-file formatting and crate-scoped clippy/test verification.
- `ship.mjs`: Validates commit subjects, branch names, non-committed screenshots, and D-62 neutrality, cleanly rescues stale locks, commits, merges `origin/latest-main`, pushes, opens or updates the pull request, and enqueues it for merging.
- `merge-queue.mjs`: Polls open and watched pull requests in parallel, updates behind branches, queues failing or conflicting pull requests for repair, squash-merges green pull requests, prunes merged worktrees, and signals when batched wave audits are due.
- `batch-audit.mjs`: Collects merged commits since the last watermark into parallel `trust-core-security`, `architecture-review`, and `ui-visual-sweep` wave buckets and runs single-pass asynchronous reviews across whole batches.
