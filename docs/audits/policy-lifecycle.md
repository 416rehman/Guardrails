---
id: audit-policy-lifecycle
type: explanation
personas:
  - operator
  - contributor
shapes:
  - self-hosted
  - standalone
  - embedded
  - msp
covers:
  - audit
  - policy
  - gitops
  - rollout
owner_squad: core
stability: beta
title: Audit - policy change lifecycle from authoring to rollback
---

# Audit: policy change lifecycle from authoring to rollback

Flow 6 of the audit epic (#202), audit issue #217. Standing instructions: `docs/product/MANDATE.md`. Governing design: `docs/design/12-policy-engine.md` and `docs/design/23-api-policy-as-code-and-mcp-server.md`.

The question was whether a team can change policy safely: write a rule, test it against recorded activity, review it, roll it out gradually through Off, Watch, Ask and Block, watch the effect, roll it back, and confirm that the endpoint, the server and the console agree on what is in force. The short answer for this version is **no**:

- **The rules that run are not the rules that ship.** Every program enforces a hand-written Rust copy of Essentials. The signed pack folders are a second copy with different rule ids, and the other default packs are loaded only by tests. The console's Code view shows yet another rendering, built in the browser.
- **Every console edit is live, global and permanent.** There is no draft, no revision, no rollback, no second reviewer and no rollout by group. The pack version stays `1.0.0` whatever changes.
- **The Watch-first gate is advisory.** Rules can be created in Ask, moved from Off to Block, or edited into Block without a replay. The audit log says "replay verified" when no replay ran.
- **Nobody can tell what a device enforces.** Devices report no policy revision. In the run, the server blocked an action that the endpoint allowed.
- **Standalone users cannot change policy at all.** There is no `grdr policy` command, and the desktop app reports "Applied" for a Mode change it never sends.

PR #180 (#144) is open and adds `PolicyChange` records, a GitOps lock, REST `/v1` and SDKs. It addresses part of the review problem for API and Git sources. Where it changes a finding, the finding says so.

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash |
| Toolchain | cargo 1.99.1 (debug build, `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0`), Python 3.11, pnpm 9.9.0 |
| Commit | `grdr-server` and `grdr` built at `89a6ae5` (origin/main when the audit started) |
| PR #180 | Read from `pull/180/head` (`programs/grdr-server/src/gitops/`, `rest/`); not built |
| Docker, WSL | Available, not needed: both binaries are native Windows builds |

Steps run for real:

1. **Server.** A debug `grdr-server` ran in the `embedded` profile on disk, with test tokens generated into scratch files, on `127.0.0.1:18931`. A Python client drove the Connect JSON API with the console token and `X-Grdr-Confirm: confirmed`, as the console does.
2. **Inventory of policy.** `ListPacks` on a fresh server.
3. **Device view.** A `DeviceCheckin` with the enrolment token, read for the packs and fields the device receives. A second check-in after the changes.
4. **History.** Three `Evaluate` calls (the console Tester's path) for a push to `main`, an upload to a paste host and `rm -rf build/`.
5. **Authoring.** `CreateRule` directly in Ask; `CreateRule` in Watch; mode changes Watch to Block with and without `replayConfirmed`; Block to Watch; `UpdateRule` changing mode through an edit; renaming an unlocked Essentials rule; creating a rule in a new pack; submitting a `permit` rule.
6. **Replay.** `ReplayRule` on the Watch rule with candidate Block.
7. **Locked rules.** An attempt to move a locked Essentials rule to Watch.
8. **Rollback.** Probes for revision, history, rollback, change and effective-policy methods; `DeleteRule`.
9. **Audit trail.** `ListAuditEvents` after all changes.
10. **Endpoint.** `grdr check` with no daemon reachable, for the action the server now blocks. `grdr policy` and `grdr --help`.
11. **Air gap.** `grdr airgap build --packs-dir packs --ephemeral-dev-keys`.
12. **Web console.** Steps 2 to 9 were repeated on a fresh data folder, with the console built from this commit (`pnpm --dir web/apps/console run build`) and served by `grdr-server --web-dir`. The console was then driven in the desktop app's built-in browser, with the test token in session storage, covering:
    - Home;
    - Protect in its Simple, Advanced and Code views;
    - a Watch to Block promotion, and an Ask to Off to Block change;
    - the New rule form.

    No screenshots are committed (repository rule).

Not run, read in code only:

- The daemon and engine applying a check-in. The inventory audit (#224) ran the daemon and found that it never checks in (#314).
- The desktop app's Rules screen. Read in `crates/grdr-ui-model/src/reduce.rs` and `desktop/grdr-desktop/src/kit.rs`.
- PR #180's GitOps flow.

## Walkthrough

### 1. Author a policy in the console and as code

What exists (run): `ListPacks` returned one pack, `pack-essentials-slice0` v1.0.0, with 7 rules: two locked at Block, three at Ask and two at Watch. `CreateRule`, `UpdateRule`, `UpdateRuleMode` and `DeleteRule` work. A `permit` rule was refused with `GRDR-POL-0003`, and a locked rule could not be weakened (`GRDR-API-0409`).

What does not:

- **Three copies of Essentials (code).** The enforced copy is `crates/grdr-model/src/eval_rules.rs`, under the pack id `pack-essentials-slice0`. The signed pack is `packs/essentials/rules/essentials.cedar`, id `grdr.essentials`, with 8 rules and different ids: `essentials.cred-store.read` against `essentials.credential-stores`. The third copy is `packs/rules/essentials-parity.cedar`. `canonical_essentials_pack()` verifies and merges the signed copy, but no program calls it. (#356)
- **Default packs are not enforced (code and run).** `packs/base`, `destructive`, `egress`, `secrets`, `supply-chain`, `agents`, `cloud`, `elevate` and `mcp` have Cedar rules. They are loaded only from `tests_wave1.rs`, and the server listed none of them. (#356)
- **A fourth copy in the browser (console run).**
  - The Code view, titled "Read-only Cedar projection", is rendered in TypeScript (`ProtectRuleViews.tsx::formatCedarPolicySource`) from each rule's matcher, as `resource.target like "*.claude/*"`.
  - The engine enforces the stored `cedar` field instead, which reads `resource.classes.containsAny(["agent-control", ...])`.
  - So what an administrator reviews is not what runs. (#371, #356)
- **Customer rules go inside the vendor pack (run).** In the console, the custom rule "Block pushing to main" was listed under "Essentials (1.0.0) · Built-in pack". Every new rule was appended to `pack-essentials-slice0`. `CreateRule` with `packId: org-acme` returned 404, and nothing creates a pack. An unlocked Essentials rule was renamed in place, so a vendor update to it would clash. (#357)
- **No layers (code).** There are no organisation, group, provider or user layers. Only vendor rules can be locked. The layer merge in `crates/grdr-core/src/policy/layers.rs` and the reference model in `grdr-policy-ref` are unused. (#357)
- **The form is too narrow (console run and code).** The New rule form has one action class, one "Target contains pattern" and "Initial mode" preset to Ask, with no pack or scope choice. It sends one action class and one substring (`target_contains`), so "git push" also matches unrelated commands containing it. `views.rs` already has the Simple and Advanced views and Cedar round-trips, but nothing calls them. There is no diff before save. (#371)
- **Policy as code (code).** There is no `grdr policy` command (run: "unrecognized subcommand 'policy'") and no repository layout (`grdr.toml`, `layers/`, `packs/`). (#366)

### 2. Test it against recorded sessions before it is live

- **Replay needs a live rule (code).** `ReplayRule` takes a saved rule id. To preview a draft, you must first save it, and saving makes it live. (#361)
- **The window label is fixed (run).** The replay reported `windowLabel: "Last 7 days"` with `totalScanned: 6`, which was every stored attempt. The label is a literal in `replay.rs`. (#361)
- **"Current" is recomputed, not recorded (run).** Two uploads that were answered `ALLOW` when they happened were shown as `currentVerdict: VERDICT_DENY`, because replay recomputes from the rule's present mode. (#361)
- **One rule at a time (code).** Replay has no almost-matched or not-evaluable buckets and gives no prompts-per-developer estimate. `replay_pack_4bucket` is unused on main. PR #180 uses it for `PolicyChange` simulation, but with `watch_days` fixed at 7 and `promotion_ready` starting as `true`. (#361)
- **The Tester writes real records (code and run).** `Evaluate` signs and stores a receipt and an attempt, emits a live event, and passes the real grants mutably, so a test can spend a single-use approval. When the caller leaves the session or device out, it falls back to `sess-live-eval` and `dev-demo-01`. The three tester calls in this run were counted by the later replay. On the console's Home page, the test of `rm -rf build/` appeared as "1 action waiting for your decision" with a real approval request, and the paste test appeared as an open finding. (#362)

### 3. Review and merge through GitOps

On main:

- **No review.** No change record, no second reviewer and no GitOps binding.
- **Only a confirmation header.** The `X-Grdr-Confirm` header is a single-person intent check: every change in the run was made with one console token.

PR #180 adds the following:

- `PolicyChange`, with the states DRAFT, CHECKED, AWAITING_APPROVAL, ROLLING_OUT, APPLIED, DENIED and SUPERSEDED;
- approval for widening changes and agent-originated proposals;
- a structural diff;
- a GitOps lock (`GITOPS_LOCKED`) that also refuses the console's direct `CreateRule` while a binding exists.

Without a binding, the direct console methods stay open and unreviewed, so there are two write paths with different rules (#363).

### 4. Roll out gradually, moving between Off, Watch, Ask and Block

- **The gate is advisory (run).**
  - A rule was created directly in Ask.
  - Watch to Block with `replayConfirmed` omitted succeeded.
  - Watch to Block with `replayConfirmed: true` and no replay succeeded and was logged "(replay verified)".
  - An edit moved an Ask rule to Block.
  - In the console, Watch to Block opened the replay card ("Window chosen: Last 7 days", "Scanned: 3", no way to choose the window). Moving the credential-store rule from Ask to Off and then to Block applied at once, with no card, and the rule then read "Applies in Block mode". The edit form also skips the card, and the create form defaults to Ask.
  - `promotion_gate_passes` is never called. (#360)
- **No staged rollout (code).** The check-in returns the same `guard.packs` to every device. PR #180 sets `rollout_ring = Some(1)` and moves straight to `RollingOut` or `Applied`, with no groups, rings or gates. (#364)

### 5. Observe the effect, then roll back

- **No rollback (run).** `ListRuleRevisions`, `GetPackHistory`, `RollbackPack`, `ListPolicyChanges`, `GetEffectivePolicy` and `CreatePolicyChange` all returned 404. After seven changes, the pack was still v1.0.0, and a deleted rule could not be restored. (#358)
- **The audit trail is thin (run).** Eight policy entries, every one by `console-operator`, with summaries such as "Updated rule `Block pushing to main`" and no before or after content. (#365)
- **Rule hit counters (code).** The counters on each rule count decisions from every source, tester calls included, so they do not measure agent activity (#362).

### 6. Confirm the endpoint, server and console all agree

- **No reported policy (run).** The device record carries no policy revision or hash. Its fields are `agents`, `arch`, `artifacts`, `daemonVersion`, `hookEffective`, `hostname`, `id`, `installProfile`, `lastSeen`, `mcpServers`, `online`, `os`, `publicKey`, `userDisplay` and `userId`. (#359)
- **The endpoint disagreed (run).**
  - The server answered `DENY` for a push to `main` after the rule was set to Block.
  - `grdr check` on the endpoint answered "Verdict: Allow | Rule: none | Source: offline-essentials".
  - The console cannot show which devices have which policy. (#359)
- **Rules are never removed from a device (code).** The daemon keeps its packs when the server sends an empty list (`if !resp.packs.is_empty()` in `uplink.rs`), so removing the last customer rule never reaches devices. (#359)
- **The console claims more than it knows (console run).**
  - Home showed "8 Active rules · Compiled locally", although no device had reported compiling anything.
  - Each rule read "Applies in Block mode across 0 sandboxed devices", with an enrolled device present and nothing about which policy it held. (#359)
- **Delivery depends on a check-in (code).** The daemon checks in only on a local `Reload` that nothing sends, as #314 found. The push channel for urgent changes is #209. Both are noted, not re-filed.

## Perspectives

| Perspective | What they get today | What they need next | Issues |
|---|---|---|---|
| Enterprise | One global rule list; every edit live on every device at once; audit entries by "console-operator" | Four-eyes on enforcing changes from any source; staged rollout by group with automatic halt; numbered revisions with diff and rollback; who changed what, with before and after; a reliable replay; per-device policy status | #363, #364, #358, #365, #361, #360, #359 |
| Air-gapped | `grdr airgap build` packages vendor packs (run: 169 entries) | The organisation's own policy as a signed bundle; GitOps against an internal Git server; import as a reviewed revision | #368, #356 |
| Standalone developer | No `grdr policy`; the desktop Mode switch does nothing; `grdr check` uses built-in Essentials | Change a rule locally and undo it with one command; the desktop applies what it says | #366, #367 |
| Embedded / OEM | Console Connect calls with console tokens; nothing a partner can lock | A stable host policy API with scoped credentials (REST from #180); a partner layer whose locked settings customers cannot loosen | #369, #357 |
| MSP | A provider workbench of seeded, made-up customers; "advance ring" edits that seed | A baseline layer for all customers with per-customer overrides; rollout by customer ring; real customer list and coverage | #370, #357, #364 |

## Competitor comparison

Reference only: patterns to learn from, not products to integrate.

| Capability | Styra DAS / OPA | AWS Verified Permissions (Cedar) | Cloudflare Zero Trust | CrowdStrike prevention policies | Bitdefender GravityZone | Origin | Guardrails today |
|---|---|---|---|---|---|---|---|
| Test a draft against past decisions | Validate replays decision logs against the draft | Not built in | Access policy tester | Not documented | Not documented | Not documented | Saved rule only; wrong window and baseline (#361) |
| Strict validation against a schema | Rego tests | `STRICT` validation mode rejects invalid policies | API normalises expressions | Not applicable | Not applicable | Not documented | Cedar validated on save |
| Git as source of truth | Git sync deploys bundles to agents | Through IaC | Terraform resources | API, PSFalcon, FalconPy | API | Not documented | PR #180 only (#363) |
| Watch before enforcing | Decision logs | Not built in | Report-only for Access; `enabled = false` | Detect-only, promoted per setting | Report or block per module | Detection-focused | Advisory, bypassable (#360) |
| Scoped and staged rollout | Systems and stacks | Policy stores | Precedence and test groups | Host groups, ordered precedence, canary groups | Group tree inheritance | Not documented | All devices at once (#364) |
| Inheritance and locking | Stacks over systems | Not built in | Not documented | Precedence order | "Force inheritance" to child groups and companies | Not documented | Vendor rules only (#357) |
| Rollback and history | Git history | Not documented | Terraform state | Not documented | Not documented | Not documented | None (#358) |
| MSP baseline | Not applicable | Not applicable | Not applicable | Not checked | One policy per managed company, forced inheritance | Not documented | Seeded fake data (#370) |

Sources:
- Styra DAS: https://docs.styra.com/das/policies/policy-authoring/test-policies, https://docs.styra.com/das/overview/policy-lifecycle, https://docs.styra.com/das/observability-and-audit/decision-logs/overview, https://www.styra.com/blog/policy-lifecycle-management-from-vs-code-and-cli-with-styra-link/
- AWS Verified Permissions: https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/policy-validation-mode.html, https://docs.aws.amazon.com/verifiedpermissions/latest/userguide/policy-stores-create.html
- Cloudflare: https://developers.cloudflare.com/learning-paths/replace-vpn/build-policies/test-your-first-application/, https://developers.cloudflare.com/api/operations/zero-trust-gateway-rules-update-zero-trust-gateway-rule
- CrowdStrike: https://developer.crowdstrike.com/api-reference/collections/prevention-policy/, https://github.com/CrowdStrike/falconpy/wiki/Prevention-Policy, https://howtoharden.com/guides/crowdstrike/
- Bitdefender: https://help.gravityzone.bitdefender.com/en/77211-89915-assigning-policies.html, https://www.bitdefender.com/business/support/en/77211-544294-setting-up-and-configuring-a-managed-company-as-an-msp-partner.html
- Origin: https://www.originhq.com/solutions/ai-governance, https://docs.originhq.com/walkthroughs/how-origin-is-organized, https://www.originhq.com/changelog

Caveats:
- The detect-only soak periods and canary percentages for CrowdStrike come from third-party guides, not CrowdStrike's own documentation.
- No Cloudflare Gateway report-only action was found. Its Access policy tester and report-only mode come from a community guide and Cloudflare's learning path.
- Origin's public material describes detection and governance views, not policy rollout; its AI Governance section has no public guide.

What to take from each, as patterns rather than integrations:
- **Styra:** replay a draft against recorded decisions before commit, and show the decisions that change (#361).
- **AWS Verified Permissions:** strict schema validation as a property of the store, not of each client (#356).
- **CrowdStrike:** detect-only first, then promotion per setting on a pilot group, with ordered precedence (#360, #364).
- **Bitdefender:** forced inheritance down a group and company tree is the MSP baseline (#357, #370).

## Findings

Severity:
- **Critical:** a change can break or silently fail to protect machines, and cannot be undone or verified.
- **High:** a control a customer needs to change policy safely is missing or bypassable.
- **Medium:** a capability or refinement a customer will ask for next.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | Critical | All | Every console edit is live for every device and cannot be undone; no revisions, no history, no rollback; version stays 1.0.0 | #358 |
| 2 | Critical | All | Devices report no active policy; the server and endpoint gave different verdicts; an empty pack list never clears device rules | #359 |
| 3 | High | All | Three copies of Essentials with different rule ids; the signed packs and the other default packs are never enforced | #356 |
| 4 | High | Enterprise, MSP, OEM | No layers: customer rules go into the vendor pack, vendor rules are edited in place, and only vendor rules can be locked | #357 |
| 5 | High | All | The Watch-first gate is advisory: create in Ask, Off to Block, edit into Block, and "(replay verified)" with no replay | #360 |
| 6 | High | All | Replay previews only a live rule, over all history labelled "Last 7 days", against a recomputed baseline, one rule at a time | #361 |
| 7 | High | All | The Tester records real receipts, counts in replay and hit totals, and can spend a real approval | #362 |
| 8 | High | Enterprise | Two write paths: direct console edits with no review, and PR #180's reviewed change records | #363 |
| 9 | High | Enterprise, MSP | No staged rollout by group or ring and no automatic halt | #364 |
| 10 | High | Standalone | No `grdr policy` commands; no local change, test, replay or undo | #366 |
| 11 | High | Standalone | The desktop Mode switch reports success and sends nothing | #367 |
| 12 | Medium | Enterprise | The audit trail names everyone "console-operator" and stores no before or after content | #365 |
| 13 | Medium | Air-gapped | The organisation's own policy cannot be exported as a signed bundle or imported offline | #368 |
| 14 | Medium | OEM | No host policy API with partner-locked settings | #369 |
| 15 | Medium | MSP | The provider workbench shows seeded, made-up customers, and "advance ring" moves no policy | #370 |
| 16 | Medium | Enterprise | The rule form allows one action class and one substring with no diff before save, and the Code view shows Cedar rendered in the browser, not the enforced rule | #371 |

Existing issues extended rather than duplicated:
- #314 (daemon check-in): policy delivery to devices depends on it; the check-in should carry the desired revision of #359.
- #209 (pushed device commands): a policy change should wake devices through the same channel.
- #346 (daemon status fields): the active pack ids and the stale flag are the device-local half of #359.
- #144 / PR #180: notes on the ring, `promotion_ready` default, `watch_days` and the open console write path, linked to #361, #363 and #364.

Suggested order:
1. #356, so one signed source is enforced.
2. #358, #359 and #363, so changes are recorded, verifiable and reviewed.
3. #360, #361 and #362, so promotion rests on a correct replay.
4. #357 and #364, for layers and staged rollout.
5. Then #365 and #371 for enterprise refinements, #366 and #367 for standalone users, #368 for air-gapped sites, #369 for OEM partners and #370 for MSPs.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section with its functional requirements, design parameters and design matrix. The cross-cutting cases:

**Hard-coded or compile-time-only behaviour that should be data on a general mechanism**

| What | Where | Should be | Issue |
|---|---|---|---|
| Essentials rules written as Rust structs | `crates/grdr-model/src/eval_rules.rs` | The signed `packs/essentials/` directory | #356 |
| Pack id `pack-essentials-slice0`, with three aliases in the compiler | `crates/grdr-model/src/eval.rs`, `crates/grdr-core/src/policy/compiler.rs` | The pack manifest id | #356 |
| Default target pack for new rules | `programs/grdr-server/src/store/policy_ops.rs::create_rule` | The layer that owns the change | #357 |
| `locked` as a boolean on vendor rules | `eval_rules.rs` | `default` or `locked` per setting per layer | #357 |
| `window_label: "Last 7 days"`, `MIN_REPLAY_WATCH_DAYS`, `MAX_REPLAY_SAMPLES`, `MAX_REPLAY_EVALS` | `crates/grdr-core/src/policy/replay.rs` | Organisation settings with bounds in `contracts/limits.toml` | #361 |
| `REPLAY_DEFAULT_DAYS = 7`, `promotion_ready: true` (PR #180) | `programs/grdr-server/src/gitops/simulate.rs` | Computed from the window and the gate | #361 |
| Default min grade `G1` for console rules | `policy_ops.rs` | The rule class table of design 12 | #357 |
| Tester defaults `sess-live-eval`, `dev-demo-01`, `console-tester` | `programs/grdr-server/src/store/session_ops.rs` | No device for a dry run | #362 |
| Actor `"console-operator"` | `policy_ops.rs` | The authenticated principal | #365 |
| `rollout_ring = Some(1)` (PR #180) | `programs/grdr-server/src/gitops/lifecycle.rs` | Ring definitions as organisation data | #364 |
| Seeded provider organisations, coverage and floor versions | `programs/grdr-server/src/store/surfaces_provider.rs` | Tenancy records and reported device state | #370 |

**Duplicated sources of truth**
- Essentials: `eval_rules.rs`, `packs/essentials/rules/essentials.cedar` and `packs/rules/essentials-parity.cedar`, with different rule ids (#356).
- Rule text: the stored `cedar` field the engine enforces, and the console's own TypeScript projection in the Code view (#371).
- Rule identity: receipts and grants use one set of ids, and the signed pack another (#356).
- Write paths: direct console methods, and PR #180's `PolicyChange` (#363).
- Mode changes: `UpdateRuleMode` and the `mode` field of `UpdateRule` (#360).
- Ring models: the provider workbench's seeded rings, PR #180's `rollout_ring`, and document 22's update rings (#364, #370).
- Effective policy: the server's pack list, the device's last check-in, and `grdr check`'s built-in Essentials, with no shared hash (#359).

**Coupled designs**
- Saving a rule and enforcing it are one step, so replay cannot precede enforcement (#360, #361).
- Testing an action and recording an action are one code path (#362).
- Customer content lives inside vendor content, so a vendor update and a customer edit collide (#357).
- Device delivery is coupled to a local reload command (#314), and "no packs" is coupled to "no change" (#359).

### Out of scope, noted for other audits

- How check-ins and pushes carry data in general belongs to the propagation audit (#219); #314 and #209 cover the delivery trigger.
- Groups, roles, `policy-approver` and proof of a person belong to the identity audit (#220). #357 and #363 consume them.
- Updating vendor packs across rings belongs to the update audit (#214). #364 asks for one ring model shared with it.
- Detection rules and tuning belong to the detection audit (#218).
