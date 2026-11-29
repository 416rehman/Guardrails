---
id: audit-inventory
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
  - inventory
  - discovery
  - skills
owner_squad: discovery
stability: beta
title: Audit - inventory of skills, MCP servers and agents, with usage analytics
---

# Audit: inventory of skills, MCP servers and agents, with usage analytics

Flow 13 of the audit epic (#202), audit issue #224. Standing instructions: `docs/product/MANDATE.md`.

The question was whether an organisation can see, in one place, which AI agents, skills, rules, plugins and MCP servers are installed across its machines, which of them are used, by whom and how often, which are risky or unapproved, and act on that. The short answer for this version is **no**:

- **Endpoints never report.** Discovery works when run by hand (`grdr scan`). The endpoint service never runs it, never reports it, and the console fills only when a report is posted to the server directly.
- **The inventory is a list of rows, not records.** Once data is there, it is one row per item per machine. Skills are identified by name only, so a skill can hide another one. No record per item, no history, no approval, no usage, no export.
- **"Pinned" is not a decision.** An MCP server counts as pinned when its own config file says so. A skill unknown to Guardrails reads as approved in policy.

Skill usage analytics from real invocations are already planned in #244. This audit does not duplicate it: it files the inventory foundations #244 depends on (identity, roll-up, history, approval), extends the same analytics to MCP servers and agents, and files what customers will ask for beyond usage counts (catalogue and ownership, quality signals, friction reports, export, MSP and OEM access).

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash |
| Toolchain | cargo 1.99.1, Python 3.11, Node with pnpm 10.6.1 |
| Commit | `grdr` and `grdr-server` were built at `b05a441`; `grdr-daemon`, `grdr-uplink` and `grdr-engine` at `ac2f3b7`. The branch is based on `origin/main` at `ac2f3b7`, which changed discovery libraries (new `abom_formats`, `triage`, `importers`, `cred_inventory`) and hook dialects. `git diff b05a441 ac2f3b7` touches none of the code paths the run exercised (`programs/grdr-daemon/`, `artifacts.rs`, `artifacts_scan.rs`, `parse.rs`, the server inventory RPCs and store). The new libraries were checked for callers in `programs/`; there are none. |
| Docker, WSL | Available, not needed: all binaries are native Windows builds. Disk space on the host was nearly exhausted by parallel builds, which ruled out a Linux build in WSL. |

Steps run for real:

1. **Discovery on four endpoint setups.** `grdr scan --json` ran against three fixture home folders and against this workstation's real home folder:
   - dev-a: Claude Code with two skills, one with a script and `allowed-tools: *`; a rule, a command and a subagent; a plugin-provided skill; three MCP servers, one carrying a canary token in `env` and one in a URL query, and one with a `sha256` key.
   - dev-b: Codex and Cursor sharing a `github` MCP server, a Cursor rule, a Codex `pr-review` skill and a drifted copy of the Claude `pr-review` skill.
   - dev-c: an identical copy of dev-a's `pr-review`.
   - The real home folder: 4 agents, 26 artifacts, 6 MCP servers.

   `grdr scan` without `--json` was also run on dev-a.
2. **Server roll-up.** A debug `grdr-server` ran in the `embedded` profile on disk, with generated test tokens kept in scratch files. A Python client posted each scan as a `DeviceCheckin`, standing in for the missing daemon transport (step 4). It then queried `ListDevices`, `ListAgents`, `ListMcpServers`, `ListArtifacts` with filters, and probed for item, export and approval methods.
3. **Change and integrity.** One fixture skill was edited and another deleted, then dev-a was rescanned and checked in again. `ListAuditEvents` was read afterwards. A check-in naming dev-a's device id from a different "host" was sent with the shared enrolment token, then reverted.
4. **Endpoint service.** `grdr-daemon` ran for 120 s against the same server, with these settings:
   - `--server`, `--uplink-bin` and `--engine-bin`;
   - its home and working folder set to the dev-a fixture;
   - isolated state and data folders and its own pipe names.

   It started cleanly and logged no error. The server's device list was unchanged afterwards: no new device and no check-in.
5. **Web console.** The console bundle came from a sibling audit worktree's build of the same web sources: a docs-only branch, with `web/` unchanged since 2026-11-28. The local `pnpm install` did not finish on the nearly full disk. The bundle was served by `grdr-server --web-dir` and driven in the desktop app's built-in browser at `http://127.0.0.1:18924`, with the test token in session storage. The run covered the Endpoints, MCP servers and Skills & rules views, the risk filter, and DOM reads of row counts. No screenshots are committed (repository rule).

Everything else below comes from reading the code, and is marked as such.

## Walkthrough

### 1. Discover agents, skills and MCP servers on endpoints with different setups

What works (run): catalogue-driven routes found Claude Code, Codex, Cursor, Continue and OpenCode. Skills, rules, commands and subagents were hashed as Merkle trees, and `has-scripts` and `requests-broad-tools` were flagged correctly. Neither canary token appeared anywhere in the output: URL queries are stripped and `env` values are not read.

What does not (run):

- **One skill hides another.** The artifact id is `art_<kind>_<scope>_<name>` and the scan ends with `dedup_by(id)`. On dev-b the Codex `pr-review` skill disappeared behind the Claude Code one. (#315)
- **Double counting.** With the workspace equal to the home folder, every artifact is reported twice (`usr` and `ws`), and MCP servers from the same file twice per agent. (#315)
- **Plugins.** In `.claude/plugins`, the scan lists the plugin store's internal folders (`cache`, `.install-manifests`, `marketplaces`, `store`, `synced`) as plugins. It skips `cache`, `data` and `marketplaces` as over the size limit. Skills delivered by plugins are never inventoried. (#328)
- **Missing scopes.** Managed scope is never produced, and project scope is the scanning process's current folder only. (#328, code)
- **Attribution.** On the real host, 15 skills were attributed to Gemini CLI, which the agent list did not include. (#321)
- **MCP identity.** An MCP server is reduced to the basename of its command: `npx`, `docker`, and `Program` for a server under `C:\Program Files`. The same `github` server appears as five unrelated rows. (#320)
- **Self-asserted pin.** An MCP entry with `"sha256": "deadbeef"` in its config is reported `pinned: true`. (#318)
- **Absolute paths.** Every path is absolute, including the account name in `C:/Users/<name>/...`. (#334)
- **Standalone output.** `grdr scan` without `--json` printed agents and MCP servers but none of the 8 artifacts or their warnings. (#333)

Hard-coded behaviour (code): broad-tool patterns, script extensions, the three-value risk-flag enum, the scan mode chosen by path suffix (`.cursor/rules`), and the MCP config keys tried in order (`mcpServers`, `servers`, `mcp`, `context_servers`) (#327, #320). The catalogue itself is compiled into the binary with `include_str!` (#329).

### 2. Roll the results up into an organisation-wide inventory

Run: four check-ins gave 42 artifact rows (36 distinct ids), 13 MCP rows and 8 agent rows.

- **No roll-up.** Nothing groups the rows. There is no `Get` method for an item and no per-item page. `art_skl_usr_pr-review` showed on three devices with two different digests and nothing to say the copies differ. (#316)
- **Server filters.** `content_digest`, `risk_flags` and `usage_count` are not filterable on the server. (#326)

Console (run):

- **Totals and filters.** The summary tiles are counted in the browser from at most 200 devices. With "Clean only", the list header kept "(40)" and "Showing 1-15 of 40". (#326)
- **Protection breakdown.** It read "0 Sandboxed · 8 Hook only" while no agent had a hook and every device row said "Discovery only". (#326)
- **Paths.** Full home paths with the account name are shown for every artifact. (#334)

### 3. Usage analytics: who uses what, how often, trends, unused and risky

- **No real usage counts.** `usage_count` is `0` for every real row: the scanner hard-codes it at `crates/grdr-agents/src/artifacts_scan.rs` (`usage_count: 0`). Non-zero values come only from `programs/grdr-server/src/demo_devices.rs`, which #293 confines to development builds. #244 covers skill invocation capture and per-skill metrics.
- **Skill invocations are not recognised.** On this commit the hook classifies tools from `packs/catalogue/hook-dialects.yaml`. A skill invocation (Claude Code's `Skill` tool) matches no class and falls through to `Exec`, and `ActionAttempt.skill_used` is set nowhere in the endpoint path. Noted on #244.
- **Nothing for MCP servers or agents.** There are no usage metrics per MCP server, per tool or per agent, and no "installed but unused" list for either. (#322)
- **Beyond counts.** Customers who run internal skill programmes want quality signals per skill version (#323) and agent-filed friction reports routed to owners (#324). #244 left both out of scope for this audit to assess.

### 4. Risk and trust signals per item, and acting on them

- **Endpoints never report (run and code).** The daemon, with its uplink and engine built at `ac2f3b7`, ran for 120 s pointed at the server with a fixture home, and no device or check-in reached the server. The code explains why (#314):
  - `DaemonData.discovery` is created empty, with hostname `"localhost"`, and the daemon never calls discovery.
  - A check-in is attempted only on a local `Reload` frame, and nothing sends one. A search of `programs/`, `crates/` and `desktop/` found the frame handled only by the daemon and the proxy.
  - The uplink worker parses the payload as a different type (`CheckInDirective`) and makes no HTTP call.
- **The privacy check would block real reports (code).** The uplink's privacy check rejects a whole check-in when any path contains a home folder. Every real report on Windows and macOS would therefore fail once it is sent. (#334)
- **No change history (run).** After a skill was edited and another removed, the server held only the new state. The audit log still showed four `device.enrolled` entries and nothing else: no history, no drift Finding, no live event. (#317)
- **Anyone with the enrolment token can rewrite a device (run).** With the shared enrolment token, a check-in naming dev-a's device id replaced dev-a's hostname, inventory and key, with no audit entry. (#332)
- **Approval is not a decision (code).** No approve, reject or review action exists (404 for `PinArtifact` and `ApproveArtifact`), and there are three disagreeing sources of "pinned" (#318):
  - the config-file heuristic;
  - `grdr-mcp`'s own `PinRegistry`;
  - the policy default, where an unknown skill is `digest_pinned: true` and `skill_meta` is never set.
- **No approved catalogue.** There is no approved catalogue or internal marketplace to steer people to sanctioned items, and no owner per item. (#319)

Earlier attempts with stale engine and uplink builds from an older commit failed the child handshake (`GRDR-WIRE-0024`). The daemon gives no hint that a child binary does not match its version. That belongs to the update audit (#214).

### 5. Export and reporting

- No inventory export, ABOM endpoint or scheduled report exists (404 for `ExportInventory` and `GetAgentBom`). `abom_formats.rs` on main can render CycloneDX, but nothing calls it. (#325)
- Agent versions, declared-versus-observed state, the shadow-agent report and the triage queue exist only as library code. (#321)

## Perspectives

| Perspective | What they get today | What they need next | Issues |
|---|---|---|---|
| Enterprise | An empty console unless someone posts scans by hand; per-device rows when they do | Endpoints that report on their own; one record per item; approval as a real decision with an approved catalogue and owners; history and drift alerts; usage for skills, MCP servers and agents; quality and friction signals; export and leadership reports; nothing that reveals user names | #314, #316, #318, #319, #317, #244, #322, #323, #324, #325, #334 |
| Air-gapped | Discovery works offline; the catalogue only changes with a new binary | Catalogue and inspection rules as signed packs carried by the mirror; everything built on site, with no cloud dependency | #329, #327 |
| Standalone developer | `grdr scan` lists agents and MCP servers only | Skills, rules, plugins and warnings in plain words; what changed since the last scan; the same view in the desktop app | #333, #328, #315 |
| Embedded / OEM | Console list RPCs with console tokens | A stable inventory API with a stability class; change webhooks; scoped host credentials; an on-device inventory query | #331 |
| MSP | One hard-coded organisation (`org-default` on enrolment) | Inventory per customer and across customers; a provider catalogue that customers inherit | #330 (inventory), #260 (traces) |

## Competitor comparison (reference only)

Sources were read on 2026-11-29. This is reference only: we build our own capabilities.

| Capability | Uber (internal) | Origin | Bitdefender AIVC | Wiz AI-SPM | Snyk agent-scan, Socket | Push Security | Guardrails today |
|---|---|---|---|---|---|---|---|
| Endpoint inventory of agents, MCP servers and skills | Own tooling | Yes, with agent versions | Yes (Windows); 50+ agents, 70,000+ skills | Cloud AI-BOM; endpoint not documented | Snyk: CLI and MDM mode; Socket: skills registry | SaaS apps through the browser | Library only; endpoints do not report (#314) |
| One record per item, per-item page | Skill Workshop page per skill | Not documented publicly | Per AI service, with details and guidance | Per AI service | Per scan | Per app, with filters and owner | No (#316) |
| Versions and drift | Version on every invocation event | Versions | Not found | New usage flagged | Socket rescans on update | Not applicable | Digest only; no history (#317) |
| Unused items | Ablation, loosely | Usage frequency | Not found | Not found | No | Last used | No (#244, #322) |
| Approved or unapproved | Tiered marketplace | Unapproved tab; push approved skills | Approved marking | Approved, unwanted, unreviewed | Socket blocks malicious installs | Approved, Not approved, Under review, Not reviewed | Config heuristic only (#318) |
| Catalogue or marketplace | Git marketplace with tiers and an installer | Push skills from the console | No | No | skills.sh verdicts | Banners point to approved alternatives | No (#319) |
| Ownership | Team per domain or core skill | Not found | Not found | Not found | No | One owner per app | No (#319) |
| Quality and evals | Suites, LLM judges, ablation, lint | Not found | Risk score | Not found | Risk scores | No | No (#323) |
| Friction reports from agents | `log-papercut` skill and dashboard | No | No | No | No | Justification on a banner | No (#324) |
| MCP detail | Not stated | Who installed it | Launch command, args, config file; broad file access flagged | MCP servers in the AI-BOM | Tools, prompts, toxic flows | Not applicable | Name and command basename only (#320) |
| Usage and cost | 12 metrics per skill, including cost | Tokens and cost per session | Not found | Not found | No | Last used, users | `usage_count` always 0 (#244, #322) |
| MSP | Not applicable | Single tenant | MSP packages | Not found | Not found | Not found | One organisation (#330) |

Sources:
- Uber: https://www.uber.com/us/en/blog/optimizing-ubers-agent-skills/
- Origin: https://www.originhq.com/platform, https://www.originhq.com/solutions/ai-governance, https://docs.originhq.com/getting-started/key-concepts
- Bitdefender: https://techzone.bitdefender.com/en/security-layers/prevention/risk-management/ai-visibility-and-control--aivc-.html
- Wiz: https://www.wiz.io/blog/ai-security-posture-management
- Snyk: https://github.com/snyk/agent-scan
- Socket: https://socket.dev/blog/socket-brings-supply-chain-security-to-skills
- Push Security: https://pushsecurity.com/solution/achieve-security-outcomes/secure-shadow-saas
- Agent-native catalogues: https://code.claude.com/docs/en/plugin-marketplaces, https://github.blog/changelog/2026-05-06-enterprise-managed-plugins-in-github-copilot-cli-are-now-in-public-preview/

Push's help pages did not render; its approval states come from search excerpts of its documentation. Snyk's removal of hash-based tool pinning is reported by a third party and was not verified.

What to take from each, as patterns rather than integrations:
- **Uber:** the per-skill page, versions on every event, ablation and friction reports.
- **Push:** the four approval states, "not approved but recently used" as the triage view, and one owner per item.
- **Origin and Bitdefender:** per-item MCP detail and approved-item distribution.
- **The agents' own managed settings:** approved items reach machines through each agent's managed settings, declared per agent in our catalogue.

## Findings

Severity: **Critical** means the inventory is empty, wrong or unsafe to trust. **High** means a capability a customer needs to act on the inventory is missing. **Medium** means a control or refinement a customer will ask for next.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | Critical | All | Endpoints never run discovery or report their inventory: an empty report named "localhost", sent only on a reload nobody sends, in a payload the uplink rejects | #314 |
| 2 | Critical | All | Items are identified by name only, so a same-named skill from another agent is silently dropped; items are double counted when workspace equals home | #315 |
| 3 | Critical | Enterprise, privacy | Paths carry the user's account name, which the server stores and shows; the endpoint privacy check would reject every real report | #334 |
| 4 | Critical | Enterprise, security | "Pinned" comes from the config file itself; unknown skills read as pinned in policy; three sources of truth for approval; no approve action | #318 |
| 5 | High | Enterprise, security | Anyone with the shared enrolment token can overwrite any device's inventory and key without an audit entry | #332 |
| 6 | High | Enterprise, OEM | No organisation-wide record per item and no per-item page; only per-device rows | #316 |
| 7 | High | Enterprise, SOC | No history: add, remove and change are lost, with no drift Finding, first seen or last seen | #317 |
| 8 | High | Enterprise, standalone | Plugin-delivered skills are invisible; plugin store internals are listed as plugins; managed and project scopes are missed | #328 |
| 9 | High | Enterprise | No approved catalogue, internal marketplace or ownership; no request flow | #319 |
| 10 | High | Enterprise | No usage analytics for MCP servers, tools or agents (skills: #244) | #322 |
| 11 | Medium | Enterprise | MCP servers lack package identity, version, tools, auth and credential references; the `command` field is cut at spaces; fallback config keys are hard-coded | #320 |
| 12 | Medium | Enterprise | No agent versions, owners or declared-versus-observed state; four-pass discovery, ABOM and triage are unused library code | #321 |
| 13 | Medium | Enterprise | No per-skill quality signals (evals, ablation, regressions per version) | #323 |
| 14 | Medium | Enterprise | No agent-filed friction reports per skill or MCP server | #324 |
| 15 | Medium | Enterprise, air-gapped | No inventory export, CycloneDX ABOM, SIEM inventory events or scheduled report | #325 |
| 16 | Medium | All | Console totals come from the first 200 devices; the risk filter runs after paging; the protection breakdown is wrong; key fields are not filterable | #326 |
| 17 | Medium | Air-gapped, all | Inspection rules and risk flags are hard-coded, with a closed enum of three flags | #327 |
| 18 | Medium | Air-gapped | The agent catalogue is compiled into the binary; there is no runtime pack or organisation layer | #329 |
| 19 | Medium | MSP | No per-customer or cross-customer inventory | #330 |
| 20 | Medium | OEM | No stable host inventory API, change webhooks, scoped credentials or on-device query | #331 |
| 21 | Medium | Standalone | `grdr scan` hides skills, rules and warnings, and has no "changed since last scan" | #333 |

Existing issues extended rather than duplicated:
- #244 (skill usage): comment with the invocation-classification gap, the dependency on stable identity and roll-up (#315, #316), and the issues that own MCP and agent usage, quality and friction (#322, #323, #324).
- #293 (demo seed): the demo `usage_count` values are the only non-zero usage in the product.
- #201 (`grdr scan skill`): should consume the inspection pack of #327 rather than add more hard-coded flags.
- #230 (osquery inventory tables): depends on #314, because the daemon has no inventory to serve.

Suggested order:
1. #314, #315 and #334, so endpoints report correct, private data.
2. #332 and #318, so the data and the decisions on it can be trusted.
3. #316 and #317, so there is one record per item with history.
4. Then #244 and #322 for usage; #319, #323 and #324 for the catalogue and quality loop; and #325, #330 and #331 for reporting and other consumers.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section with its functional requirements, design parameters and design matrix. The cross-cutting cases:

**Hard-coded or compile-time-only behaviour that should be data on a general mechanism**

| What | Where | Should be | Issue |
|---|---|---|---|
| Agent catalogue compiled in with `include_str!` and `OnceLock` | `crates/grdr-agents/src/catalogue.rs`, `discover.rs`, `artifacts.rs` | Signed catalogue pack loaded at run time, plus an organisation layer | #329 |
| Scan mode by path suffix (`.cursor/rules`, `.md`, dotfile `rules`), an agent-specific layout in code | `crates/grdr-agents/src/artifacts.rs::push_template_route` | Mode declared per route in the catalogue entry | #327, #328 |
| Plugin layout assumed to be "each child folder is a plugin" | `RouteScanMode::PluginDirs` | Plugin layout declared per agent | #328 |
| `BROAD_TOOL_PATTERNS`, `SCRIPT_EXTENSIONS`, size bounds, kind and scope tag tables | `crates/grdr-agents/src/artifacts_scan.rs` | Inspection rules pack; bounds from `contracts/limits.toml` | #327 |
| `ArtifactRiskFlag`, a closed enum of three values | `contracts/proto/grdr/common/v1alpha1/enums.proto` | Rule ids with severity from the pack | #327 |
| MCP config keys tried in order | `crates/grdr-agents/src/parse.rs::extract_mcp_servers_by_key` | The catalogue's `mcp_config_key` only | #320 |
| `pinned` from the presence of a `digest` or `sha256` key | `crates/grdr-agents/src/parse.rs` | Administrator approval record | #318 |
| `digest_pinned: true` default for unknown skills | `crates/grdr-core/src/policy/entities.rs::push_skill_entity` | Fail-closed `not_reviewed` from approval data | #318 |
| `usage_count: 0` | `crates/grdr-agents/src/artifacts_scan.rs` | Computed from invocation events | #244 |
| Device name `"localhost"` | `programs/grdr-daemon/src/state.rs` | Real hostname under the capture level | #314 |
| `P8_FORBIDDEN_MARKERS` | `programs/grdr-uplink/src/worker_verify.rs` | Shared privacy and secret-indicator pack | #334 |
| `tenant_id: "org-default"` for every enrolment | `programs/grdr-server/src/auth.rs` | Tenant from the enrolment credential | #330, #332 |
| `page_size: 200` "all devices" fetch used for totals | `web/packages/api/src/client.ts::getDevices` | Server-side totals | #326 |
| `"Shared"` as a source agent | `crates/grdr-agents/src/artifacts.rs` | A list of source agents | #315 |

**Duplicated sources of truth**
- Approval: config heuristic, `grdr-mcp` `PinRegistry`, and the Cedar default (#318).
- Inventory totals: the browser's 200-device array and the server's paged lists (#326).
- Filterable fields: proto `(filterable)` options and the hand-written `*_FILTERS` lists in `aip/collections.rs` (#326).
- Privacy rules: uplink marker list and the secret-indicator spec, with no server-side rule at all (#334).
- Risk flag spelling: the model serialises `has-scripts` and the proto wire name is `has_scripts`. The audit's own client dropped flags until it mapped one to the other (#327).
- Two discovery pipelines: single-pass `discover_local_agents` (used) and `discover_four_pass` (unused) (#321).
- Artifact discovery and agent discovery disagree on which agents exist (#321).

**Coupled designs**
- One name slug serves identity, version and de-duplication (#315).
- One shared enrolment token admits machines and authenticates every report (#332).
- One privacy check both protects data and decides whether the whole report is accepted (#334).
- The check-in is coupled to a local reload command, with two payload types for one action (#314).
- The catalogue's content is coupled to the binary's release (#329).

### Out of scope, noted for other audits

- How a new agent, skill or MCP server is added and governed step by step belongs to the lifecycle audit (#216). This audit's issues provide the inventory side it needs.
- Device enrolment beyond inventory integrity (SSO, SCIM, revocation) belongs to the identity audit (#220). #332 covers only check-in authenticity.
- Endpoint-to-server transport in general (spool, retries, lanes) belongs to the propagation audit (#219). #314 covers only the inventory check-in.
