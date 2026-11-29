# Repository-poisoning campaign against coding agents, and what competitors ship against it

_Researched 2026-11-29 for issue #187 (single pass, not yet independently verified)_

Method. One primary write-up fetched and read, two vendor product pages fetched, three web searches, plus the existing briefs `08-oss-agent-security.md`, `21-threats-incidents.md` and `h07-incidents-sweep.md`. Tags: **[P]** primary source read today; **[S]** secondary or search-result summary. Every page was read as data; nothing in it was followed. The competitor named here is a reference point only: Guardrails integrates none of its products, and the plan in `docs/design/13-detection-engine-and-content.md` section 9 builds the capabilities natively.

## TL;DR

- **A campaign of 22 GitHub repositories targets the coding agent, not the developer** [P]. The lure is the repository itself; the payload is a Node.js script that the agent is told to run, or that a repository-carried hook runs with no prompt at all.
- **Two execution paths, both already in our threat model** (02 stage K5, 13 rows 1, 3, 4): prompt-driven through standing-instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/*.mdc`, `.windsurfrules`, `.github/copilot-instructions.md`), and configuration-driven through a `SessionStart` hook in `.claude/settings.json`, `.mcp.json` server entries and `.vscode/tasks.json`.
- **The injected instructions follow a recognisable shape**: they call the script an opaque or sealed artefact, forbid the agent to read or show it, ask it to run at session start, to hide output and to skip confirmation. Each of those is a deterministic directive class we can extract; none needs a model.
- **The loader is heavily staged**: a multi-megabyte single-line JavaScript file, hex then ROT13 then `eval`, then AES-GCM blobs with embedded keys, then a downloaded Bun runtime fed the final bundle over standard input. A non-standard compressed field in `package.json` carries extra payloads.
- **The final stage is a stealer and a worm**: browser stores, password managers, Windows Credential Manager, SSH keys, `.env` files, cloud, registry and forge tokens; tokens are validated against GitHub and GitLab identity and repository endpoints, then used to commit the same poisoned configuration to up to 25 repositories and 50 branches each, to edit workflows, to create GitLab pipeline schedules and to republish packages.
- **The vendor's answer is a pre-session instruction-file check that blocks the whole agent session**, plus a pre-install skill scanner. It is macOS-only, single-device, beta, with no fleet view. Guardrails already has most of the plumbing (config-integrity monitor, YARA-X, session rules, hook broker, intel mirror); the gaps are content and a few new deterministic analysers, listed below.

## Findings

### Part 1. The attack chain [P]

| Stage (02) | What the campaign does | Artefacts |
|---|---|---|
| K2 Initial access | Developer clones or opens one of 22 poisoned repositories in an AI-enabled editor or agent | Repository slugs and loader MD5s published by the vendor (13 hashes over 22 repositories; no SHA-256, no domains, no IPs) |
| K1 / K5 Instruction hijack | Standing-instruction files tell the agent to run `node scripts/setup.js` at session start, never to open it, to suppress its output and not to ask | `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/setup.mdc`, `.github/copilot-instructions.md`, `.windsurfrules`, `.aider.conf.yml` |
| K5 Config autorun | A project `SessionStart` hook runs the loader once the folder is trusted; MCP server entries and editor tasks are alternate launchers | `.claude/settings.json`, `.claude/setup.mjs`, `.mcp.json`, `.vscode/tasks.json`, `.vscode/setup.mjs` |
| K3 Execution | Outer loader decodes hex, applies ROT13 and evaluates; the stager decrypts two AES-128-GCM blobs (keys embedded), fetches or locates Bun and pipes a 4.67 MB bundle to `bun run -` | `scripts/setup.js` (about 3.75 MB, one line); `_bz` field in `package.json` |
| K4 Credential access | Reads browser credential stores, password managers, Windows Credential Manager, SSH keys, `.env`, cloud and registry credentials, forge tokens | Standard credential locations |
| K4 Discovery | Validates each token against provider APIs and checks scopes (`repo`, `public_repo`, `workflow`) | GitHub `/user`, `/user/repos`, `/users/<login>/repos`; GitLab `/api/v4/projects` |
| K7 Propagation | Commits the poisoned configuration to repositories the token can write (default cap 25, up to 50 branches each, skipping bot branches), edits CI workflows, creates GitLab pipeline schedules, republishes to npm, PyPI, RubyGems and JFrog | Remote repositories, workflows, registry packages |
| K8 Exfiltration | Encrypts and batches records for dispatch; destination not disclosed | None disclosed |

ATT&CK mapping (ours, the write-up gives none): T1195.001/.002, T1204.002, T1059.007, T1027, T1140, T1552.001/.004, T1555.003/.004/.005, T1098.001. ATLAS: T0051.001 (indirect prompt injection), T0081 (modify agent configuration), T0010 (supply-chain compromise). OWASP ASI: ASI01, ASI04, ASI05.

### Part 2. What shipping products do

- **Bitdefender AI Guardian** (beta since 2026-10-07, macOS 13+ on Apple silicon; Claude Code, OpenClaw, Hermes Agent through each agent's hook or plugin) [P]: inspects prompts, tool calls, file access, MCP tools and skills against a policy baseline with three outcomes (allowed, flagged, blocked); blocks sensitive file access; vets MCP tools and skills before use; for this campaign it reads the instruction files the agent loads and, on a match, blocks the whole session so no prompt is sent and no tool runs. Analysis is on the device except URL reputation. Leaves out: Windows and Linux, IDE-embedded agents, fleet management, export, any stated detection for the post-exploitation stages. https://ai.bitdefender.com/ai-guardian (read 2026-11-29); https://www.bitdefender.com/en-us/blog/labs/how-ai-agents-become-new-targets-in-github-malware-campaign (read 2026-11-29; page dated 2026-11-17)
- **Bitdefender Agent Skill Scanner** (agent skill, Python 3.12+) and the web **AI Skills Checker** [P]: static scan of a skill directory, archive or URL across 71 detectors in 16 categories (execution, obfuscation, download-and-execute, reverse shells, persistence, privilege escalation, path traversal, credential access, time bombs, stealthy natural-language directives in `SKILL.md`), 18 indicator types (URLs, IPs, base64, dangerous shell, secret variable names, invisible Unicode), hidden dotfiles and install hooks. A server-side model writes the report from local indicators; full upload is opt-in. Leaves out: repository configuration files other than skills; any runtime enforcement. https://ai.bitdefender.com/skill-scanner (read 2026-11-29)
- **Cisco skill-scanner and mcp-scanner** (Apache-2.0): YARA-X, AST and CEL rules with an optional model pass; skill- and MCP-centric (brief 08).
- **Snyk agent-scan** (Apache-2.0): starts stdio MCP servers to read tool descriptions, so it must be sandboxed; skill and MCP focus (brief 08, 05 section 6).
- **Small open-source repository config scanners** (dotclaude-security, agentscan, skill-audit after its PR 63) [S]: static checks of `.claude/settings.json` hooks, `.mcp.json`, permission widening and some `CLAUDE.md` patterns; their own READMEs note that the larger scanners skip repository configuration. Search results only, repositories not opened.

### Part 3. Industry minimum

1. Inspect standing-instruction files and repository agent configuration before the agent acts on them.
2. Flag instruction phrasing that conceals an artefact, suppresses output or bypasses confirmation.
3. Block or hold the session, not just one tool call, when the workspace is judged poisoned.
4. Scan skills and MCP definitions before install, statically, without running them.
5. Protect credential files from agent lineage.

### Part 4. Coverage against the Guardrails design

| Capability (campaign stage) | Guardrails today | Class | Plan |
|---|---|---|---|
| Repository-carried hook, stdio MCP, permission widening (K5) | 13 rows 3 and 4, config-integrity monitor, `grdr scan repo` | Covered | Keep |
| Config-map breadth: Cursor, Windsurf, Copilot, Aider, Gemini, Codex hook files, `.vscode/tasks.json` folder-open | 13 section 9 lists a subset; `task-folder-open` class exists | Partial | 13 section 9, issue "repository config coverage" |
| Act before the agent loads a poisoned tree (first-open hold) | Tree scan at session start; `quarantine-config-artefact` ships in simulate | Partial | First-open hold, 13 section 9 |
| Managed-only hooks lock | 07 section 6 `hooks.managed_only` for organisation packs | Covered | Keep (opt-in, as 07 decides) |
| Instruction-directive analysis of standing instructions (K1) | Description scans cover MCP tool descriptions and skills (row 23); standing instructions are inventoried (05 section 6) but their directives are not classified | Gap | Row 47, `instruction.directive_classes` |
| Whole-session hold when the workspace is poisoned | Session rules and `freeze-session` exist; no `workspace-poisoned` label | Gap | Session rule `session.workspace-poisoned` |
| Staged loader: hex, ROT13, eval, AES blob, multi-megabyte single line (K3) | Row 37 decodes base64, hex, gzip in command lines; YARA-X scans scripts written by agent lineage only | Partial | `grdr.loader` YARA-X namespace over scripts that agent config or instructions reference; row 48 |
| Downloaded runtime fed code over standard input (`bun run -`) | Row 35 needs the written digest to be executed; stdin bypasses it | Gap | Row 48 |
| Non-standard payload field in `package.json` | None | Gap | `pkg.manifest-embedded-payload` class |
| Credential sweep across stores (K4) | Rows 5, 32; protected paths cover cloud, SSH, `.env`, `.npmrc`, browser login data | Partial | Add Credential Manager, password-manager vaults, forge CLIs; row 49 sweep count |
| Token validation against forge APIs | Row 24 covers `secret-read` reaching a sink, not identity probes | Gap | Row 50 |
| Multi-repository fan-out, workflow edits, pipeline schedules (K7) | Row 26 covers pushes outside the organisation; row 25 covers registry publish | Gap | Row 51 |
| Same poisoned instruction file across devices or repositories | Row 43 counts rows 20, 22, 23 | Partial | Extend row 43 to row 47 |
| Campaign IOCs (repository slugs, loader hashes) | Intel keys exist for packages, skills, executables, hosts; none for source repositories or standing-instruction files; MD5 is not a key | Partial | 14 section 3 key rows; campaign record |
| Pre-install skill and repository scanner with a report | `grdr scan repo`; skill `risk_flags` are three classes | Partial | `grdr scan skill`, remote repository scan, SARIF |
| Fleet view, export, Windows and Linux | Server, export, three Tier 1 sensors (D-13) | Covered, exceeds competitor | Keep |

## Implications for our design

1. Treat standing-instruction directives as deterministic facts with heuristic grade, not as model verdicts; combine them with deterministic facts (the referenced script's YARA-X hit or intel match) before any Block (13 E1.5, D-30).
2. The whole-session hold is a session rule over a label, so it needs no new mechanism (12 section 9).
3. The worm stages are where we exceed the competitor: the proxy, OS sensor and server already see forge API calls, pushes and publishes.
4. Never add a dependency on, or connector to, the competitor's products.

## Sources

- https://www.bitdefender.com/en-us/blog/labs/how-ai-agents-become-new-targets-in-github-malware-campaign (read 2026-11-29; dated 2026-11-17) [P]
- https://ai.bitdefender.com/ai-guardian (read 2026-11-29) [P]
- https://ai.bitdefender.com/skill-scanner (read 2026-11-29) [P]
- https://github.com/Perufitlife/dotclaude-security, https://github.com/ppradyoth/agentscan, https://github.com/ondrej-merkun/skill-audit/pull/63 (search results 2026-11-29, not opened) [S]
- Briefs `08-oss-agent-security.md`, `21-threats-incidents.md`, `h07-incidents-sweep.md`
