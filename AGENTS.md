# AGENTS.md

Guardrails ADR is an open-source agent detection and response (ADR) platform (`grdr`).

## Product mandate
Read `docs/product/MANDATE.md` before planning or reviewing work. It holds the owner's standing instructions: audit every flow from every deployment perspective, think like a customer, production-only code (no demo, mock, hardcoded or temporary paths), Rust-only native code, a customer-facing README for every module, and issue-driven development (one issue, one PR; every issue opens with a plain user-facing summary free of doc references; UI PRs carry real screenshots).

## Shipping & workflow
- Build directly from the architecture design docs (`docs/design/00-decisions.md`, `03`, `11`, `12`, `20`, `23`, `27`). Follow issue-first development: create self-contained GitHub issue(s) before starting implementation (quoting the user request, design doc refs, exact scope, and verification commands so any cold agent can execute them; split multi-part work into separate issues). Multi-issue waves can run in parallel isolated `Workspace: "share"` worktrees.
- Link every PR via `Closes #<n>` in the PR body, and close with verification summary comments. PR and issue screenshots (`gh pr comment <n> --attach <png>` / `gh issue comment <n> --attach <png>`) are strictly for UI-changing PRs (`web/`, `desktop/grdr-desktop/`, `crates/grdr-ui-model/`, `contracts/interface/brand/`): upload real rendered Web desktop + mobile or Desktop GPU UI captures, never commit PNGs in git, and NEVER generate, render, or attach synthetic screenshots of CI results, terminal logs, or verification cards on non-UI PRs (report commands, test counts, CI status, and Security Judge verdicts strictly in markdown text).
- Work on descriptive feature/fix branches (`feat/<slug>`, `fix/<slug>`, `chore/<slug>`, `docs/<slug>`, `refactor/<slug>`), never pushing directly to `main`, and open a clean PR to merge.
- Keep commit messages to a single short Conventional Commit line (`feat(web): ...`), max 72 chars, no body, no AI trailers.

## Engineering rules
- **Rust safety & quality:** No `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `unreachable!`, indexing that can panic, or `process::exit` in non-test code. Use checked or saturating arithmetic where `clippy::arithmetic_side_effects` is denied. Keep `unsafe` out of product code unless explicitly isolated with a `// SAFETY:` comment.
- **Structure (`grdr-structure`):** Keep source files focused (<500 lines outside tests), declare types before `impl`s, represent lifecycles as explicit enums rather than boolean flags, and include `GRDR-<AREA>-<NNNN>` error codes.
- **Privacy (P8) & Vocabulary:** Respect data classes and never leak local secrets or untrusted prompt/agent text into logs or raw HTML. Use Guardrails terminology (`Mode`: `Off`/`Watch`/`Ask`/`Block`, `Verdict`, `Assurance level`, `Grant`, `Receipt`, `Finding`, `Incident`; never "posture" or "case").
- **Web & Desktop UI (`web/`, `desktop/grdr-desktop/`):** Use `pnpm` only (never `npm`, `npx`, `yarn`, or `bun`). Enforce the 6 Platform Personality Pillars and Porcelain Light / Carbon Obsidian palette in `.claude/skills/signs-of-ai-design/SKILL.md` and `.claude/skills/grdr-visual-audit/SKILL.md` across both Web and Desktop (`360°` minimal rings, slender matching-legend bars, quiet inline statuses, un-underlined resting `EntityLink`, zero wallpaper/stripe/pill clutter). Follow `ui-architect` principles: exponential spacing tokens, Lucide icons (never emojis), smart defaults (never empty forms), ethical friction on high-stakes approvals, inert rendering for untrusted text, zero third-party CDN trackers or fonts. All Web UI MUST be responsive across mobile (`390px+`), tablet (`768px+`), and desktop (`1280px+`) viewports with zero page-level horizontal overflow, touch-friendly controls, and adaptive navigation and grids.
- **Rust only for native code:** never add C, C++ or Objective-C sources or headers (`.c`, `.h`, `.cc`, `.cpp`, `.hpp`, `.m`, `.mm`); DLLs, drivers, guest helpers and FFI bridges are Rust (#194 ports what remains).
- **Data-driven, never hardcoded:** build the mechanism, then express each case (an agent such as Claude, a provider, sink, detection, limit, brand) as a data declaration; no static or compile-time-only special cases, one source of truth for every fact, no duplication.
- **Axiomatic design:** every issue and PR states its functional requirements, design parameters and design matrix (MIT axiomatic design); designs must be uncoupled or decoupled and carry the least information content. Reviewers fail coupled designs, hardcoding and duplicated sources of truth.
- **Production only:** no demo data, mock backends, placeholder values or stubs in shipped code paths; operator-tunable values come from config, packs, manifests or `contracts/limits.toml`.
- **No direct edits to `.git` internals or unpinned external CI actions.**
- **Plan / Design Doc Alignment Gate:** Every non-trivial feature, refactor, or PR must cite its governing `docs/design/` document or decision/principle IDs (`D-01`..`D-71`, `P1`..`P17`) alongside `Closes #<n>`. Never deviate silently from the planned architecture or introduce unapproved frameworks (`next`, `nuxt`, `express`, `fastify`, `koa`, `@nestjs/*`, `prisma`, `drizzle-orm`, `mongodb`, `mongoose`) into `web/`; update `docs/design/` first before changing any chosen architecture component.
- **Fast-Ship & Massively Batched Wave Audits (<10 min target, ADR-0043):** Individual MRs ship on green deterministic local and CI gates (`0` synchronous per-MR LLM judge blocks), leaving `docs-check.mjs`, `structure-check.mjs`, `branch-check.mjs`, and committed-screenshot bans always enforced:
  - Create fast worktrees (`GRDR_WT_ROOT`, never slow HDDs): `node scripts/dev/worktree.mjs create --issue <n> --branch <branch>` (or `rescue` on stale `index.lock`, zero `.git/` edits).
  - Verify touched files/crates via pooled NVMe/temp `kache` builds: `node scripts/dev/build-pool.mjs verify --cwd <wt>`.
  - Ship deterministically in ~15s without LLM CI waits: `node scripts/dev/ship.mjs --issue <n> --cwd <wt> --branch <branch> --commit "<subject>" --body-file <file>` (UI PRs pass `--screenshots p1,p2`).
  - Run `node scripts/dev/merge-queue.mjs --watch --include-open` asynchronously to update behind PRs, squash-merge green PRs, prune worktrees, and flag wave audits.
  - Run LLM security, architecture, and UI visual reviews asynchronously across whole merged waves (default 20 commits / 10 trust-core commits, blocker/major findings only) via `node scripts/dev/batch-audit.mjs plan --write` or `run-codex`. File actionable findings as neutral fix issues (and D-62 private advisories when security-sensitive).

## Engineering principles
1. **(Pre-release / Beta dev lifecycle only; drop this rule at GA release):** Do not maintain backward compatibility with previous unreleased dev versions of this platform. Delete outdated code outright with no compatibility layers, migration scripts, or fallback shims (still model data schemas and versioned contracts cleanly for future post-GA compatibility).
2. Choose the simplest implementation that meets current needs. No speculative abstractions or configuration layers added "just in case".
3. Grow the system in layers: get a minimal end-to-end slice working first, then extend it. Never tear down working code because of hypothetical future complexity.
4. Keep components modular with clear separation of concerns.
5. Prefer mature, maintained third-party libraries; do not rewrite them yourself without a compelling reason.
6. Inspect existing project dependencies first before adding a new package or writing custom code.
7. Make architectural decisions for the long term. No "make it work for now and deal with it later" stopgaps.
8. Research how mature products in our space solve the problem and adopt proven patterns rather than inventing from scratch.
9. Push back on harmful changes: if a requested task or change would hurt the end product more than it helps (for example, hard-coding compile-time types in a way that breaks data-driven extensibility or destroys modularity), push back directly, explain the concrete harm, and propose a better alternative before implementing it.

## Verification gates
Run fast local verification per issue before shipping (CI runs the full workspace matrix on PRs):
- Fast per-MR local gate: `node scripts/dev/build-pool.mjs verify --cwd <wt>`
- Full manual Rust gates: `cargo fmt --all -- --check`, `cargo clippy --workspace --locked --all-targets -- -D warnings`, `cargo test --workspace --locked`, `cargo deny --config security/deny.toml check`
- For `web/`: `pnpm --dir web run typecheck`, `pnpm --dir web run test`, `pnpm --dir web run build`
- For hooks & dev scripts: `node --test scripts/dev/*.test.mjs .claude/hooks/branch-check.test.mjs .claude/hooks/ci-stop.test.mjs .claude/hooks/design-check.test.mjs .claude/hooks/docs-check.test.mjs .claude/hooks/security-audit-check.test.mjs .claude/hooks/structure-check.test.mjs .claude/hooks/visual-audit-check.test.mjs .agents/hooks/agy-pre-tool-use.test.mjs`
