---
id: audit-adding-entities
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
  - agents
  - mcp
  - skills
  - enrolment
owner_squad: adapters
stability: beta
title: Audit - adding an agent, skill, MCP server, user or endpoint
---

# Audit: adding an agent, skill, MCP server, user or endpoint

Flow 5 of the audit epic (#202), audit issue #216. Standing instructions: `docs/product/MANDATE.md`.

The question was whether each new thing a team adds is recognised, protected and visible right away, without hand-written configuration or support tickets. The new things are a coding agent, a new version of one, a skill, an MCP server, a person and a machine. The short answer for this version is **no**:

- **Nothing is protected on arrival.** A new agent, skill or MCP server shows up only when someone runs `grdr scan` by hand. Hooks need one manual command per agent. MCP servers are never routed through the broker unless someone rewrites each entry by hand.
- **An agent is declared in about a dozen places.** The catalogue is the intended single source. Around it, hook formats, icons, protected paths, process lists, support tiers and code branches repeat per-agent facts, and several copies already disagree.
- **People and machines have no lifecycle.** The console has one shared token and no members. SCIM users never become console users, and removing one changes nothing. A machine cannot join from start to finish, and it cannot be retired.

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash |
| Toolchain | cargo 1.99.1, Python 3.11 |
| Commit | `origin/main` at `89a6ae5`; `grdr`, `grdr-server`, `grdr-hook` and `grdr-mcp` built from it (debug, no debug info) |
| Docker, WSL | Available. Not needed, because every step ran against native Windows builds. The host disks were 95 to 97% full, which ruled out building the daemon, engine and web bundle as well. |

Steps run for real. Test tokens were generated into scratch files, and nothing was committed.

1. **Agent.** A fixture home folder held Claude Code plus `.foo/config.json` for an agent Guardrails does not know, with an MCP server in it. `grdr scan --json` ran with `HOME`/`USERPROFILE` pointed at that folder. Then `grdr hook install` and `grdr hook status` ran:
   - for `claude-code`;
   - for `foo`;
   - for `roo-code`, `pi` and `amazon-q`, which are catalogued agents with no hook format.
2. **Hook replies.** `grdr-hook` was fed PreToolUse payloads as `claude-code`, `roo-code` and `foo`, including a Claude Code `Skill` call. No daemon was running, so every call was denied. The reply shape was observed.
3. **Skill.** A skill with a script was added under `.claude/skills/` and the fixture was rescanned.
4. **MCP server.** A local stdio server (`npx @modelcontextprotocol/server-filesystem`) and a remote HTTP server were added to `.claude.json` and the fixture was rescanned. The file was then checked for any rewrite.
5. **People.** A `grdr-server` ran on `127.0.0.1:28216` with a disk data folder. A Python client then:
   - created a SCIM user;
   - read `ListUsers`;
   - probed member, invite and role RPCs;
   - deactivated and deleted the SCIM user;
   - checked that the console token still worked.
6. **Machines.** Against the same server, the client:
   - read `GetConnectConfig`;
   - created two deployment keys with the same label;
   - tried admission with the device header and then as an administrator;
   - checked in with the shared enrolment token;
   - probed retire RPCs;
   - revoked the key and checked in again.

   `grdr join` was run against the local server over `http://` and over `https://`.

The daemon, engine and web console were not run: there was not enough disk for those builds. Their behaviour below comes from reading the code and is marked as such. The sibling inventory audit (`docs/audits/inventory.md`) ran the daemon at `ac2f3b7` and saw that it never reports discovery. That code path is unchanged on this commit.

## Walkthrough

### 1. Add a new coding agent or harness

What works (run): the catalogue entry drives discovery routes, hook install, the hook config shape and the MDM ids. Claude Code was found, and `grdr hook install --agent claude-code` produced a correct dry run.

What does not:

- **An unknown agent is invisible (run).** The `foo` agent and its MCP server did not appear at all. There is no way to declare it without changing the compiled-in catalogue: #329 for organisations, #386 for host products.
- **An agent is declared in about a dozen places (code).** To add an agent you edit these, and the copies already drift (#372):
  - `catalogue.yaml` and an exact copy in `agents/*.yaml`.
  - `hook-dialects.yaml`. Its ids are `gemini` and `copilot`/`copilot-cli` where the catalogue has `gemini-cli` and `github-copilot`. Five dialects have no agent, and three agents have no dialect.
  - `icons.toml`.
  - Four protected-path or signal lists.
  - `l0-agent-images.yaml`, the macOS sandbox overrides, and `support.toml`, whose `copilot-cli` is not a catalogue id.
- **Some behaviour is only for Claude Code and Codex (code).** Native sandbox choice, compile-down renderers, model credential handoff, display names, process-ancestor names and CLI defaults all branch on agent ids in Rust and TypeScript (#373).
- **A missing hook format is guessed (run).** `grdr hook install` succeeded for `roo-code`, `pi` and `amazon-q`, which have no hook format. `grdr-hook --agent foo` and `--agent roo-code` both answered in Claude Code's `hookSpecificOutput` shape, because an unknown id falls back to the first dialect. The dialect file is read by a hand-written line parser, and the 250 ms catalogue timeout is installed as `"timeout": 1` with no notice (#374).
- **Two parsers (code).** The hook and the compatibility canary use different payload parsers and tool classifiers, and name Gemini differently (#375).
- **No automatic protection (run and code).** `grdr hook status` stays `not-configured` until someone runs `grdr hook install --agent <id> --apply` on that machine. The daemon never installs hooks, and never discovers agents (#314). The catalogue's managed-settings paths are not used to install hooks (#376).
- **New versions (code).** There is no tested-version field, no version detection and no Watch drop for an unknown version. Commented on #239 and #321.

### 2. Add a skill

- **Found by a manual scan only (run).** The new skill appeared in the next `grdr scan` (`art_skl_usr_deploy-prod`, `has-scripts`). Nothing on the endpoint noticed it on its own (#314, commented).
- **Not seen when used (code).** The installed Claude Code matcher does not include the `Skill` tool, and the classifier has no skill class. `skill_used` is filled with MCP tool names by three programs, and policy falls back to it for the skill id (#377). Usage analytics build on this (#244, commented).
- **Not governed (code).** No Cedar rule uses `Grdr::Skill`. An unknown skill evaluates as pinned, and there is no approval decision (#318, commented).

### 3. Add an MCP server (local and remote)

- **Found by a manual scan only (run).** Both servers were listed after a manual scan. The remote one had its query string stripped. Discovery calls the stdio server `npx` (#320).
- **Not routed through the broker (run).** `.claude.json` was byte-identical after the scan, and nothing offers to wrap it. Manual wrapping means typing `grdr-mcp --server-name X stdio <cmd>` per server. Without that flag the defaults are literals: `mcp-server`, `mcp-client`, `sess-mcp`, `dev-local` and `local-host`. `grdr-acp` injects `grdr-mcp --stdio`, a flag that does not exist (#378).
- **Four brokers (code).** `grdr-mcp`, `grdr mcp-proxy`, the `grdr-proxy` relay and the unused `grdr-broker` pin map each mediate or pin differently. The one that runs keeps its pins in memory, so a changed tool list is caught only within one process (#379).
- **Policy cannot tell servers apart (code).** Every MCP call reaches the engine as server `default` with no approval. The MCP pack is loaded only in tests, and its declared reads do not match its rules. The allow-list rules from design 17 do not exist (#380).

### 4. Add a user by invite, SSO and SCIM; remove one

Run against the local server:

- **SCIM users are not members.** A SCIM user was created (200), and `ListUsers` was then empty. SCIM users are stored as agent sponsors only.
- **No invite, member or role actions.** `InviteUser`, `CreateUser`, `AddMember`, `ListMembers`, `AssignRole` and `RemoveUser` return 404. There is no console login route; sign-in work is tracked in #143.
- **Removal does not end access.** Deactivating and deleting the SCIM user returned 200 with nothing revoked, and the console token kept working. It is the only console credential, mapped to `console-admin` in `org-default` with scope `*`. Users are stored in three places (#381; roles and service accounts in #352).

### 5. Add an endpoint and retire one

Run against the local server:

- **Deployment keys.** Two keys with the label `wave one` got the same id, `key-wave-one`. A key created with `INSTALL_PROFILE_USER` could not admit a device, because admission understands only other spellings. Actors are the literal `console-operator` (#384).
- **Admission is admin-only.** Admission called with the device header returned 401: the RPC needs a console token. `grdr join` refuses `http://` and loopback servers, never contacts the server, and invents its own organisation id. The Tanium template calls `grdr enroll`, which does not exist. The proto's `EnrolService.Enrol` is not served (#383).
- **The Connect page is hard-coded.** `GetConnectConfig` returned the built-in origin `https://guardrails.internal:8443`, installer version `0.4.2`, and the SHA-256 of an empty file (#385).
- **No retire.** `RetireDevice`, `DeleteDevice`, `DecommissionDevice`, `RevokeDevice` and `GetDevice` return 404. Devices are stored in two places, and silent machines never become stale (#382).
- **Shared token check-ins.** A device checked in with the shared enrolment token and no key, and appeared in `ListDevices`. Check-in authentication is #332.

### 6. Where each new thing is declared

| New thing | Where it must be declared today | Places | Should be |
|---|---|---|---|
| Agent | Catalogue (twice), hook dialects, icons, four path or signal lists, L0 images, macOS overrides, support tiers, code branches | About 12 plus code | One catalogue entry, with an organisation, provider and host layer (#372, #373, #329, #386) |
| Agent version | Nowhere (no field) | 0 | A tested range in the signed per-agent contract (#239) |
| Skill | Nothing; it is found if its folder matches a catalogue route | 0 | Found automatically, with approval in one record (#314, #318) |
| MCP server | The agent's own config, then a hand-written `grdr-mcp` wrapper per server | 2 per server | Found automatically and routed by a setting, with approval in one record (#378, #318) |
| User | A shared token on the server command line; SCIM stores sponsors | 1 shared | A member record by invite, SCIM or SSO (#381) |
| Endpoint | A deployment key, then an admin-only admission or the shared token | 2 stores | One enrolment call and one device record with a lifecycle (#383, #382) |

## Perspectives

| Perspective | What they get today | What they need next | Issues |
|---|---|---|---|
| Enterprise | Manual scans, manual hooks, no MCP brokering, one shared console token, no member removal, machines that cannot be retired | Automatic protection under an organisation setting; allow-lists for agents, skills and MCP servers that policy enforces; approval queues; SCIM members with roles; removal that ends access within a minute; endpoint retire and stale states | #376, #378, #380, #377, #318, #321, #381, #382 |
| Air-gapped | Discovery works offline, but a new agent needs a new binary. `grdr join` refuses lab and private servers. The Connect page points at a made-up origin | Catalogue entries carried by the mirror; enrolment against a server trusted by fingerprint; installers from the local mirror | #329, #383, #385 |
| Standalone developer | Must know to run `grdr hook install` for each agent; MCP servers unprotected; unknown agents silently treated as Claude Code | Every supported agent and MCP server protected on arrival; a clear "not protected" state for anything else | #376, #378, #374 |
| Embedded / OEM | Agents only through Guardrails' compiled-in catalogue | A signed host declaration or embedding call for the host's own agents and tool servers | #386, #331 |
| MSP | One hard-coded organisation; no way to share catalogue entries across customers | A provider catalogue layer that customers inherit; enrolment keys per customer tenant | #329 (commented), #330, #383 |

## Competitor comparison (reference only)

Sources were read on 2026-11-29. This is reference only: we build our own capabilities.

| Capability | Origin | Bitdefender GravityZone | Okta / Entra SCIM | Docker MCP catalog | MCP Registry | Claude Code managed settings | Guardrails today |
|---|---|---|---|---|---|---|---|
| New endpoint gets protection automatically | Agent reports on install | Default policy on install; tag and assignment rules for new endpoints | Not applicable | Not applicable | Not applicable | Not applicable | No: manual hooks, no daemon discovery (#376, #314) |
| Built-in agent coverage | Detection rules for common agents | Not applicable | Not applicable | Not applicable | Not applicable | Not applicable | Catalogue of 17, compiled in (#329) |
| Organisation-approved MCP servers | Inventory of MCP servers | Not applicable | Not applicable | Custom catalogues pushed and pulled through an OCI registry | Subregistries that mirror and add policy | `allowedMcpServers`, `deniedMcpServers`, `managed-mcp.json` | No allow-list in policy (#380); no routing (#378) |
| Server identity | Not documented | Not applicable | Not applicable | Image and version | Reverse-DNS namespace, verified | Name, URL or command | Command basename (#320) |
| User provisioning | Entra mapping for identities | Not applicable | Create, update and deactivate on assignment; Entra every ~40 min; deactivate means `active: false` | Not applicable | Not applicable | Not applicable | SCIM stores sponsors only; no members (#381) |
| Endpoint lifecycle | Endpoint inventory with agent health | Policy inheritance per group | Not applicable | Not applicable | Not applicable | Not applicable | No retire or stale (#382) |

Sources:
- Origin: https://docs.originhq.com/product/registered-endpoints, https://docs.originhq.com/getting-started/what-is-origin
- Bitdefender: https://www.bitdefender.com/business/support/en/77209-215436-assigning-policies.html, https://www.bitdefender.com/business/support/en/77209-245738-using-endpoint-tags.html
- Okta and Entra SCIM: https://docs.sim.ai/platform/enterprise/scim/okta, https://learn.microsoft.com/en-us/entra/identity/app-provisioning/how-provisioning-works, https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups
- Docker MCP: https://docs.docker.com/ai/mcp-catalog-and-toolkit/, https://www.docker.com/blog/build-custom-mcp-catalog/
- MCP Registry: https://modelcontextprotocol.io/registry/about
- Claude Code: https://code.claude.com/docs/en/server-managed-settings

The Claude Code MCP allow-list keys are confirmed by the official page. Some of the matching details came from third-party guides and were not checked against the vendor's docs.

What to take from each, as patterns rather than integrations:
- **Bitdefender:** the default policy on install, plus ordered assignment rules by tag. This is the model for the `hook_install` and `mcp_broker` settings in #376 and #378.
- **Okta and Entra:** treat `active: false` as the leaver signal, and expect a delay of up to 40 minutes. Revocation on our side must be immediate once the signal arrives (#381).
- **Docker and the MCP Registry:** an approved MCP server is a catalogue record with a verified identity and a version, distributed as signed data (#320, #318).
- **Claude Code managed settings:** where an agent offers managed MCP and hook settings, use them in the Protected profile, declared per agent in our catalogue (#376, #378).

## Findings

Severity: **Critical** means the new thing is not protected or not controllable at all. **High** means a control a customer needs is missing or broken. **Medium** means a duplication, rigidity or refinement customers will hit next.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | Critical | All | New agents are not protected until someone installs hooks by hand on each machine | #376 |
| 2 | Critical | All | MCP servers are never routed through the broker; wrapping is manual and `grdr-acp` injects a flag that does not exist | #378 |
| 3 | Critical | Enterprise | Policy cannot tell MCP servers apart, the MCP pack is not loaded, and there is no server allow-list | #380 |
| 4 | Critical | Enterprise | No console members: no invite, SCIM users are not members, removal does not end access | #381 |
| 5 | High | All | Skill invocations are not seen or governed; MCP tool names leak into the skill field | #377 |
| 6 | High | All | An agent with no hook format, or an unknown agent, is answered as Claude Code | #374 |
| 7 | High | Enterprise, air-gapped | `grdr join` never contacts the server and refuses lab servers; admission is admin-only; a template calls a missing command | #383 |
| 8 | High | Enterprise, MSP | Endpoints cannot be retired; two device stores; no stale state | #382 |
| 9 | High | All | An agent is declared in about a dozen files that already disagree | #372 |
| 10 | Medium | All | Agent-specific branches in code for sandbox, compile-down, credentials, names and defaults | #373 |
| 11 | Medium | All | Four MCP broker implementations; the one that runs keeps its pins in memory | #379 |
| 12 | Medium | All | Two hook payload parsers and classifiers; the canary tests the wrong one | #375 |
| 13 | Medium | Enterprise | Deployment keys share ids by label; the install profile has two spellings, so API-created keys cannot admit devices | #384 |
| 14 | Medium | All, air-gapped | The Connect page shows a built-in origin, a fixed version and an empty-file checksum | #385 |
| 15 | Medium | OEM | A host product cannot register its own agents or tool servers | #386 |

Existing issues extended rather than duplicated:
- #329 (catalogue as a runtime pack): it needs the single declaration from #372 and a provider layer for MSPs.
- #314 (daemon discovery): new skills and MCP servers were found only by a hand-run scan. #376 and #378 run off its result.
- #318 (approval decision): it is read by #377, #379 and #380.
- #239 (per-agent contracts and canary): it has no tested-version field and no Watch drop for an unknown version.
- #321 (agent versions and shadow agents): the approval queue for new agents, built from the unused triage code.
- #143 (sign-in): member lifecycle is in #381.
- #244 (skill usage): capture comes from #377.

Suggested order:
1. #314 and #372, so endpoints see new things and each agent is declared once.
2. #374, #375 and #376, so every supported agent is protected correctly on arrival.
3. #378, #379 and #380, so every MCP server is brokered and governed.
4. #377, with #318, so skills are governed when they run.
5. #383, #384, #382 and #385 for machines, and #381 for people.
6. #386 for OEM hosts.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section with its functional requirements, design parameters and design matrix. The cross-cutting cases:

**Hard-coded or compile-time-only behaviour that should be data on a general mechanism**

| What | Where | Should be | Issue |
|---|---|---|---|
| Native sandbox for `codex` and `claude-code` | `programs/grdr-run/src/planner.rs:367` | Catalogue field | #373 |
| Compile-down by `profile.id == "claude-code"` / `"codex"` | `crates/grdr-core/src/policy/compile_down*.rs` | Declared target kind and format renderers | #373 |
| Credential handoff for `claude` / `codex` | `crates/grdr-identity/src/model_cred.rs:110` | Catalogue field | #373 |
| `AGENT_ANCESTOR_NAMES` | `programs/grdr-daemon/src/dir_guard.rs:22` | Catalogue binaries | #373 |
| Display names by `.replace` | `programs/grdr-server/src/store/surfaces_why.rs:42` | Catalogue display name | #373 |
| `--agent` default `claude-code` | `programs/grdr/src/main.rs` | Auto-detect | #373 |
| Default dialect is the first entry (Claude Code) | `programs/grdr-hook/src/dialect_pack.rs:200` | No default; fail closed with a health event | #374 |
| Unknown response format maps to `HookSpecificOutput` | `dialect_pack.rs:69` | Load error | #374 |
| Hand-written matcher regex without `Skill` | `packs/catalogue/catalogue.yaml:47` | Generated from declared action classes | #377 |
| Tool-name `match` in the canary codec | `crates/grdr-agents/src/hook_codec.rs:225` | Shared classifier | #375 |
| `mcp-server`, `mcp-client`, `sess-mcp`, `dev-local`, `local-host` | `programs/grdr-mcp/src/main.rs`, `transport.rs:148` | Daemon session identity | #378 |
| `--stdio` broker args | `programs/grdr-acp/src/conductor.rs:77` | Real CLI shape | #378 |
| Engine boots Essentials only | `programs/grdr-engine/src/main.rs:92` | The bundle's pack list | #380 |
| `console-admin`, `org-default`, scope `*` | `programs/grdr-server/src/auth.rs:342` | Member record and role bindings | #381 |
| `key-{slug(label)}`, `console-operator` | `programs/grdr-server/src/store/connect.rs` | Generated id; acting principal | #384 |
| `DEMO_ORIGIN`, installer list | `programs/grdr-server/src/store/connect_mdm.rs:14` | Server configuration and release manifest | #385 |
| HTTPS-only, no loopback in `grdr join` | `programs/grdr/src/enrol_state.rs:48` | Trust by pinned fingerprint or signed enrolment file | #383 |

**Duplicated sources of truth**
- Per-agent facts in the catalogue (twice), hook dialects, icons, path lists, L0 images, the macOS overrides and support tiers (#372).
- Hook parsing and classification in `grdr-hook` and `hook_codec` (#375).
- MCP pins in four implementations (#379).
- Users in `user_directory`, `scim_users` and check-in ids (#381).
- Devices in `store.devices` and `federation.enrolled_devices` (#382).
- Install profile as an enum and as free strings with aliases (#384).
- Native sandbox choice in `planner.rs` and `macos_sandbox_overrides.toml` (#373).

**Coupled designs**
- A hook format is coupled to Claude Code by the default dialect: any agent without a format inherits Claude's (#374).
- Agent identity is coupled to release: the catalogue is compiled in (#329).
- Console access is coupled to the server process, because one start-up token stands for every person (#381).
- Enrolment is coupled to console authority: only an administrator call admits a device (#383).
- A key's identity is coupled to its label (#384).

### Out of scope, noted for other audits

- Check-in authentication and the shared enrolment token are #332, from the inventory audit.
- Sign-in, roles and tenancy in general belong to the identity audit (#220).
- Installer packaging and the release manifest behind #385 belong to the deployment audit (#212).
- How policy changes reach endpoints after an approval belongs to the propagation audit (#219).
