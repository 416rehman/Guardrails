# AGENTS.md

Guardrails ADR is an open-source agent detection and response (ADR) platform (`grdr`).

## Product mandate
Read `docs/product/MANDATE.md` before planning or reviewing work. It holds the owner's standing instructions: audit every flow from every deployment perspective, think like a customer, production-only code (no demo, mock, hardcoded or temporary paths), Rust-only native code, a customer-facing README for every module, and issue-driven development (one issue, one PR; every issue opens with a plain user-facing summary free of doc references; UI PRs carry real screenshots).

## Context
- This file holds repository-wide rules and critical gotchas only. Area rules live in the nearest `AGENTS.md` between a file's folder and the root (`web/`, `desktop/`, `crates/`, `programs/`, `scripts/dev/`, `.claude/hooks/`, and each crate or program contract). Claude Code (through folder `CLAUDE.md` imports) and Gemini CLI (when a tool first reads a file there) load them on demand; Codex and Antigravity: read the nearest `AGENTS.md` before editing a folder.
- Agent-specific notes: `CLAUDE.md`, `GEMINI.md`, `CODEX.md` (Codex does not load `CODEX.md` itself: read it at start).
- No codebase index, embeddings or vector stores, and never add an indexing MCP server: search the live tree (Grep/Glob or `rg`) and read the files, so you never work from a stale copy.
- Find a symbol by its definition, not by string: Claude Code has the LSP tool (`grdr-dev` plugin); other agents use an anchored search such as `rg -nw '(fn|struct|enum|trait|type|impl|const|function|class|interface) <Name>' crates programs web`.
- Map before you edit: before changing a subsystem you have not mapped in this session, build a read-only map with the `grdr-map-subsystem` skill and edit with it in context. An orchestrator runs the read-only mapper agent and pastes the map into the implementer's prompt; an agent that cannot start agents does the pass itself before its first edit.
- When you learn a durable rule, gotcha or command that is not written down, propose it for the nearest `AGENTS.md`; the end-of-turn context hook reminds you when a session has changed files.

## Required skills (all agents)
Every agent instruction, skill and hook this project relies on lives in this repository (`.claude/skills/`, `.claude/hooks/`, `.agents/`, `.gemini/`, `.codex/`, these files); keep them here and current rather than in user-level configuration.
- Before designing, planning or implementing any feature, workflow, API, CLI, configuration, interaction or architecture change, read `.claude/skills/product-quality-engineering/SKILL.md` and finish against its Product-Quality Check: design from the user backward, prefer industry standards and sensible defaults, eliminate before you automate, and never push internal complexity onto the customer.
- Before any interface work or design decision, read `.claude/skills/ui-architect/SKILL.md`, then `grdr-interface` and `signs-of-ai-design`.
- Features are mechanisms plus data: no hard-coded cases, rigid compile-time lists or one-off flags where a declaration, pack, manifest or `contracts/limits.toml` entry belongs.
- A change to a hook, skill, rule or agent workflow covers Claude Code, Codex, Gemini CLI and Antigravity in the same commit, and a live hook (`.claude/hooks/`, `.agents/hooks/`) is edited atomically: one whole-file write, or a copy checked with `node --check` and moved into place (how: `.claude/hooks/AGENTS.md`).

## Elevated commands (Windows)
Never run anything elevated on the development host, and never trigger a UAC prompt (`Start-Process -Verb RunAs`, `runas`, `sudo`, or a binary that self-elevates). Anything that needs administrator rights (WFP and filter tests, drivers, services including `grdr server`, installers, trusting a CA, firewall or ACL changes, daemon and server end-to-end runs) runs in the Win11 test VM: build on the host, then `powershell -NoProfile -ExecutionPolicy Bypass -File "$LOCALAPPDATA/grdr-vm/vm-run.ps1" -Script <host .ps1> [-Push <built files>...] [-Pull <guest path>] [-TimeoutSec N]`. The script runs elevated in the guest's `C:\grdr\in\` and its output and exit code come back. Do not build inside the guest, and never copy the VM's login details anywhere. Exit 125 means the test crashed the guest (the VM was reset): treat it as a finding to fix, not a retry. If the VM is unreachable, mark the check "pending VM" in the PR and carry on.

## Shipping & workflow
- Build from the architecture design docs (`docs/design/00-decisions.md`, `03`, `11`, `12`, `20`, `23`, `27`). Issue first: create self-contained GitHub issue(s) before implementation (quote the user request, design doc refs, exact scope and verification commands so any cold agent can execute them; split multi-part work into separate issues). Multi-issue waves run in parallel isolated `Workspace: "share"` worktrees.
- **Bottom-up foundations (`D-35`, `D-38`, `D-55`, `D-70`, `design/21`):** land foundational layers (bootstrap sign-in, auth/sessions, Cedar roles/RBAC, multi-organisation tenancy and `FORCE ROW LEVEL SECURITY`, SCIM/invites, device auth and enrolment, database migrations/boot/TLS, Keys/KMS, HA outbox/replicas, and the isolated Operator Plane) before dependent upper-layer features. Foundational PRs need design-doc and RFC research, negative/invariant tests and an independent `high`-effort adversarial security/architecture review (`0 blocking, 0 hardening`); leaf bugfixes and upper features use the fast-ship path with batched wave audits.
- **Review rules (`.claude/hooks/review-rules.json`, enforced by `review-check.mjs`):**
  1. Reconsider the approach after 3 failed review rounds: stop incremental patching, reconsider the design or decomposition from first principles, and run `node .claude/hooks/review-check.mjs --reconsider --reason "<new approach>"` before editing, committing, pushing, or marking a PR ready again (enforced by PreToolUse hooks and `githooks/pre-commit`).
  2. Focus subsequent reviews on newly modified code: round 1 reviews `origin/main...HEAD`; round 2+ reviews only newly modified code since the last reviewed commit (`<lastReviewedSha>..HEAD` via `node .claude/hooks/review-check.mjs --scope`), directly affected callers/invariants, and closure of prior findings; never raise new findings on unchanged code (file unrelated issues separately).
  3. Flag similar bugs together: sweep the diff in scope and group every matching `file:line` instance into one finding with one shared root cause and unified fix instead of drip-feeding instances across rounds; fix every sibling instance of a flagged bug class in the same round.
- **Realm boundary (`opr_` vs `org_` / `acc_`):** the **Operator Plane** (`opr_`, `Grdr::Operator`, `grdr.operator.v1alpha1`) is the server BIOS / infrastructure operations layer with its own listener, sessions, database role and audit chain and zero route to tenant content (time-boxed `SupportGrant` or two-person break-glass for metadata only). Customer administration (`org_`, `acc_`, `Grdr::Console`, `grdr.api`: OIDC/SAML BFF, invites, SCIM, roles, policy) stays in the console realm. Prove the isolation with negative tests wherever realm code lives, in crates as well as programs.
- Every PR body says `Closes #<n>` and the issue closes with a verification summary comment. Only UI-changing PRs (`web/`, `desktop/grdr-desktop/`, `crates/grdr-ui-model/`, `contracts/interface/brand/`) carry screenshots: real rendered desktop and mobile Web captures or Desktop GPU captures, uploaded with `node scripts/dev/ship.mjs --screenshots p1,p2`, `gh pr comment <n> --attach <png>` or `gh issue comment <n> --attach <png>`, never committed (`grdr-visual-audit`). Non-UI PRs report commands, test counts, CI status and review verdicts in markdown text, never synthetic screenshots.
- Work on `feat/<slug>`, `fix/<slug>`, `chore/<slug>`, `docs/<slug>` or `refactor/<slug>` branches; never push product changes to `main`; open a clean PR.
- **Dev-meta fast lane:** a change made only of `dev_meta_paths` in `.claude/hooks/branch-rules.json` (agent config, hooks, skills, dev scripts, `AGENTS.md` and `CLAUDE.md` files; a folder `AGENTS.md` under `security/trust-core.paths` excepted) needs no issue: verify locally, commit on `main`, fast-forward push to `origin main`. Anything touching product code, contracts, CI workflows (`.github/**`) or security policies (`security/**`) needs an issue, a work branch and a PR.
- Ship in under 10 minutes on deterministic gates with batched wave audits (ADR-0043): `grdr-work-issue`, commands in `scripts/dev/AGENTS.md`. On startup or resume, before creating worktrees or launching a wave, sweep `git worktree list` and `GRDR_WT_ROOT` and batch-finish incomplete worktrees first, in bottom-up order, skipping worktrees owned by running agents (never two writers in one worktree).
- Commit messages are one Conventional Commit line (`feat(web): ...`), at most 72 characters, no body, no AI trailers.

## Engineering rules
- **Rust:** no `unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`, `unreachable!`, indexing that can panic, or `process::exit` in non-test code; checked or saturating arithmetic where `clippy::arithmetic_side_effects` is denied; no `unsafe` in product code unless isolated with a `// SAFETY:` comment.
- **Structure:** follow `grdr-structure` (files under 500 lines outside tests, types before `impl`s, lifecycles as enums not boolean flags, `GRDR-<AREA>-<NNNN>` error codes).
- **Privacy (P8) & Vocabulary:** respect data classes and never leak local secrets or untrusted prompt/agent text into logs or raw HTML. Use Guardrails terms (`Mode`: `Off`/`Watch`/`Ask`/`Block`, `Verdict`, `Assurance level`, `Grant`, `Receipt`, `Finding`, `Incident`; never "posture" or "case").
- **Rust only for native code:** never add C, C++ or Objective-C sources or headers (`.c`, `.h`, `.cc`, `.cpp`, `.hpp`, `.m`, `.mm`); DLLs, drivers, guest helpers and FFI bridges are Rust (#194 ports what remains).
- **Data-driven, never hardcoded:** build the mechanism, then express each case (an agent such as Claude, a provider, sink, detection, limit, brand) as a data declaration; no static or compile-time-only special cases, one source of truth for every fact, no duplication.
- **Axiomatic design:** every issue and PR states its functional requirements, design parameters and design matrix (MIT axiomatic design); designs must be uncoupled or decoupled and carry the least information content. Reviewers fail coupled designs, hardcoding and duplicated sources of truth.
- **Production only:** no demo data, mock backends, placeholder values or stubs in shipped code paths; operator-tunable values come from config, packs, manifests or `contracts/limits.toml`.
- **No direct edits to `.git` internals or unpinned external CI actions.**
- **Design doc alignment:** every non-trivial feature, refactor or PR cites its governing `docs/design/` document or decision/principle IDs (`D-01`..`D-72`, `P1`..`P17`) alongside `Closes #<n>`. Never deviate silently from the planned architecture or add an unapproved framework; update `docs/design/` first before changing a chosen architecture component.

## Engineering principles
Read the full text in `.agents/engineering-principles.md` before designing a change. In short:
1. Pre-release only (drop at GA): no backward compatibility with unreleased dev versions; delete outdated code, no shims.
2. The simplest implementation that meets current needs; nothing "just in case".
3. Grow in layers from a minimal end-to-end slice; never tear down working code over hypothetical complexity.
4. Modular components with clear separation of concerns.
5. Prefer mature, maintained libraries over rewrites.
6. Check existing dependencies before adding a package or custom code.
7. Long-term architecture; no "for now" stopgaps.
8. Adopt proven patterns from mature products.
9. Push back on harmful changes with the concrete harm and a better alternative.
10. Performance, network and storage cost are part of every design: state the budget, cache with a named key, invalidation, bound and tenancy scope, batch and stream, paginate, measure.

## Verification
- A loop that sleeps until a condition holds needs a time limit (`timeout <seconds> bash -c '...'`, or a PowerShell deadline); an unbounded one stalls the run forever when the condition never comes true. The PreToolUse gate refuses it (`.claude/hooks/wait-loop-check.mjs`); Codex runs without that gate and follows this line.
Run `node scripts/dev/build-pool.mjs verify --cwd <wt>` before shipping: it runs only the gates for the areas you touched (`scripts/dev/verify-areas.json`, the one list of area commands), and `--plan` prints them without running. A folder's `AGENTS.md` lists only manual extras the gate does not run; run whole-workspace suites only for workspace-wide changes (CI runs the full matrix on every PR).
