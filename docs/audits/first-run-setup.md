---
id: audit-first-run-setup
type: explanation
personas:
  - developer
  - operator
  - extender
shapes:
  - self-hosted
  - standalone
  - embedded
  - msp
covers:
  - audit
  - onboarding
  - first-run
  - defaults
owner_squad: interfaces
stability: beta
title: Audit - first-run setup for every customer type
---

# Audit: first-run setup for every customer type

Flow 2 of the audit epic (#202), audit issue #213. Standing instructions: `docs/product/MANDATE.md`. Governing designs: `docs/design/28-desktop-and-developer-experience.md` (section 9, the first five minutes), `docs/design/27-web-console-ux.md` (section 6, first run by persona), `docs/design/21-tenancy-keys-and-access.md`, `docs/design/26-embedding-oem-and-white-label.md`.

The question was whether each kind of customer gets through the first hour without getting stuck, facing an empty screen or guessing. The short answer for this version is **no first run exists yet that does what it says**:

- **A developer has no setup command.** `grdr init` is declared in the CLI contract but does not exist. Setup is `grdr scan`, then one `grdr hook install` per agent (Claude Code unless told otherwise), then `grdr protect`, and `grdr protect` only rewrites a word in a file in the home folder.
- **Every checklist ticks itself.** The server, the console and the desktop each carry their own setup list. On a server with no machines, the console's list opens with three steps done, and its "Confirm protection" button reports protection "activated across" every endpoint without sending anything. The home page's list tells customers to run `cargo run` against a fixed port.
- **The first block reads like a debug log.** When the service is not running, every agent action is refused, even `ls`, with internal pipe names. When it is running without its engine, blocks say "floor fallback matched ... under overload (overload)" and point to a `grdr approve` command that does not exist.
- **There is no organisation, provider or partner first run.** No organisation setup list, no starting baseline in Watch, no customer templates, no way for a host product to drive or skip setup, and the starting values (mode, capture, retention) are literals that disagree across files.

Earlier audits filed most of the foundations this flow stands on: organisations as records (#441), human sign-in (#143), members and invitations (#381), HTTPS and `grdr join` end to end (#472, #383), silent installs reading an install settings file (#474), `grdr doctor` (#477), the real Connect page (#385), the default packs enforced at all (#356), and live desktop and tray (#150). This audit files what sits on top of them: the first-run flows themselves.

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash, Python 3.11 |
| Commit | `origin/main` at `42da98a`, rebased to `ad344c1` (README-only change) before writing |
| Build | `cargo build --locked -p grdr -p grdr-server -p grdr-daemon -p grdr-tray`, then `-p grdr-hook` and `-p grdr-engine`, debug, `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0` (24 minutes cold) |
| Developer machine | A throwaway home folder (`HOME`, `USERPROFILE`, `LOCALAPPDATA`, `APPDATA` redirected) with `~/.claude/settings.json` and `~/.cursor/mcp.json` holding one stdio MCP server |
| Agent | Claude Code `PreToolUse` payloads (Write to `.claude/settings.json`, Read of `~/.ssh/id_ed25519`, Bash `ls`) piped into `grdr-hook`, the way Claude Code calls it after hook install |
| Server | `grdr-server --bind 127.0.0.1:18787 --operator-bind 127.0.0.1:18788 --data-dir <fresh>` with generated local test tokens, embedded SQLite profile, no demo seed; driven with `curl` over the Connect JSON protocol, `X-Grdr-Confirm: confirmed` where required |
| Web console | Not rendered. `pnpm --dir web install --frozen-lockfile` stalled at 179 of 182 packages for over 30 minutes on this host and was stopped; the console and operator pages were read in code, and every value they show was fetched from the same server calls |
| Desktop app | Not built (`desktop/grdr-desktop` is a separate workspace); read in code |
| Docker, WSL, VMs | Available, not needed: every step above runs natively on Windows; macOS and Linux first runs and the MSI were not exercised (the MSI is not built by CI, #478) |

Steps run for real, in order:

1. **Developer: discover.** `grdr --help` lists 21 commands with no `init`. `grdr init` exits 2 (`unrecognized subcommand`). `grdr scan` lists Claude Code and Cursor with `hook=false` and the MCP server, then stops with no next step.
2. **Developer: check readiness.** `grdr doctor` prints one line per running coding-agent process (26 on this host) and no verdict. `grdr status` with no service running prints `GRDR-CLI-0005: grdr-daemon unreachable over OS IPC: ... \\.\pipe\grdr-user-S-1-5-21-...-local ...`.
3. **Developer: install hooks.** `grdr hook install` previews Claude Code only and prints the whole resulting JSON; `--agent cursor` is a second command. The hook command written is the bare name `grdr-hook` with a one-second timeout. `grdr hook install --apply` was refused with `GRDR-CLI-0006: hook install --apply refused from agent lineage (D-31 / 23-24)`, because this audit ran inside a coding-agent session; that refusal is correct and was not bypassed, so the apply step was read in code.
4. **Developer: turn on protection.** `grdr protect --apply` exits 0 and prints a Rust debug dump (`Standalone { profile: Protected, ... }`). The only file written is `~/.local/share/grdr/state/enrolment-state.json` (a Linux-style path on Windows).
5. **Developer: start the service.** `grdr-daemon` (user profile) started; `grdr status` then reported `Guardrails daemon status (user)`, `Engine: stopped`, `Packs: 0`, `degradedReason: overload`. With `--engine-bin` pointing at the build folder the daemon refused to start the engine because the folder grants write access to all signed-in users, which is correct for a development folder; a packaged install puts it under a protected folder.
6. **Developer: first block and ask.** With the service stopped, all three hook calls were denied, including `ls`, with the raw IPC error and a local path. With the service running and the engine stopped: the settings write was denied with "floor fallback matched essentials.agent-control-files under overload (overload)", the key read with "... approve via grdr approve before retrying", and `ls` allowed. `grdr check` for the same write, offline, gave the intended plain text and a receipt.
7. **Developer: first look at the tray.** `grdr-tray --status` printed `Guardrails tray: Protected (1 pending, Full tier)` with no service and no hooks.
8. **Enterprise: fresh server.** `GetComplianceWorkspace` returned the first-run list with 3 of 6 done and "0 local AI harnesses discovered". `CompleteFirstRun` (`profile=user, confirmProtection=true, stepUpEnabled=true`) with no devices returned 5 of 6 done. `GetOverview` returned a second list of five `setupSteps` containing `cargo run -p grdr-daemon -- --server http://127.0.0.1:8787` and `cargo run -p grdr -- install-hook --agent claude-code`, and the tile "Coverage is 100%: 0 of 0 agent instances". `ListPacks` returned one pack of 7 rules with no Mode. `CreateDeploymentKey` with only a label failed (`max_uses must be between 1 and 50000`). `GetConnectConfig` returned installers for `https://guardrails.internal:8443`, version 0.4.2.
9. **Operator: defaults.** `GetOperatorState` returned `captureLevel: metadata-only`, `retentionPreset: default`, `hotDays 30, activityDays 184, decisionDays 396, auditDays 396`.
10. **MSP.** `GetProviderWorkspace` returned three built-in companies and rings on a server that has none.
11. **Air-gapped.** `grdr egress` reported `mode=Standard, destinations=0`; no first-run step reached the network. `grdr protect` without `--from` "succeeded" with no package at all.

The server and daemon were stopped and the throwaway home and data folders deleted after the run.

## Walkthrough

### 1. Standalone developer: install, first protected session, first block or ask, tray and desktop

The design's first five minutes (docs/design/28 section 9): a read-only scan, value shown before any change, a setup list opening at 3 of 6, one "Turn on protection" choice with Protected pre-selected and every changed file shown, then the canary of the next session.

- **Install and scan (run).** Discovery works and is fast. What is missing is everything after it: no `grdr init`, no recent sessions, no "would have blocked", no statement of what is watched and what leaves the machine, no next step. The CLI contract (`contracts/interface/cli.toml`) declares `init`, `why`, `uninstall` and `login`, none of which exist. (#506, value in #513)
- **Turn on protection (run).** One command per agent, a default agent of Claude Code, a full-JSON preview instead of a diff, duplicate `install-hook` and `hook install` commands, a bare `grdr-hook` command name that depends on `PATH`, and an error that cites decision ids. (#506)
- **Protected mode (run).** `grdr protect` rewrites a label; the service's mode is its own `--profile` flag, so the CLI and the service disagree immediately. The fresh default is User while every first-run screen pre-selects Protected. (#507, defaults in #509)
- **First block or ask (run).** The plain message exists in `grdr check` but not on the hook path. With no service, the agent is stopped from doing anything and nothing has started the service or says how to. (#515)
- **Tray and desktop (run and code).** Both render the built-in demo state; the desktop's "Confirm protection" changes nothing. Filed in #150; this audit commented there with the first-run specifics, and the first-run screen should render the list from #508.
- **What is watched and why (run).** The developer is never told the capture level (metadata) or that nothing leaves the machine, though `grdr egress` already knows. Part of #506.

### 2. Enterprise tenant: create tenant, connect SSO, invite admins, starting policy, first endpoints

The design (docs/design/27 section 6): six organisation steps, Organisation created, First device joined, Invite teammates, Baseline selected (Essentials plus Watch packs, pre-ticked), Propose one promotion after replay; the IT administrator lands on Coverage with a minted key and the MDM snippet.

- **Create tenant, SSO, invite (filed).** The organisation is a literal (#441), there is no human sign-in (#143) and no invitations (#381). Nothing here to add except the flow that strings them together.
- **The setup list (run).** The server shows a developer-device list and a second home list, neither with organisation steps, both ticking steps that did not happen. (#508 for the lists, #512 for the organisation flow)
- **Starting policy (run).** One 7-rule pack, no Mode, no baseline to choose, no Watch-before-Block start. (#510)
- **First endpoints (run).** A deployment key cannot be minted without guessing a limit; the installer commands point at a placeholder host (#385); silent installs carry no settings (#474); `grdr join` does not reach the server (#383). (#512 for the key default)
- **Proof of value on day one (code).** Nothing reads the agents' existing logs or summarises the first day of Watch. (#513)

### 3. MSP tenant: provider account, first customer, delegated access

- **Provider and customers (run).** The workbench shows built-in companies (#370); there is no create-customer call (#441) or provisioning API (#489); delegation is a label (#448).
- **Tenth customer in seconds (code).** No customer template: each customer is a hand-filled form, and the form outputs a `grdrctl` command for a program that does not exist. (#516; comment on #441)

### 4. OEM-embedded: the host brings Guardrails up with its own branding and defaults

- **Host-driven or skipped setup (code).** The brand file has no first-run keys, the first-run screens are English literals, the host contract has no setup operation and docs/design/26 does not say how a host drives first run. (#517)
- **Partner defaults (code).** No file a partner can ship to set the starting mode, capture, retention or baseline. (#509, consumed by #517)
- **Branding of the remaining screens.** Rebuild branding is #484 and #485; runtime co-branding is #488.

### 5. Defaults chosen at first run, and changing them later

| Default | Where it is decided today | Value | Disagreement |
|---|---|---|---|
| Install mode | `programs/grdr/src/enrol_state.rs`; `grdr-daemon --profile`; first-run screens | User; user; Protected pre-selected | Three places, two values |
| Capture level | `enrol_state.rs`; `surfaces_operator_ops.rs` | Metadata; `metadata-only` | Two spellings |
| Retention | `surfaces_operator_ops.rs`; `contracts/plans.toml`; `contracts/limits.toml` | 30/184/396/396 days; 30 or 184 / 395 / unlimited; 184 | Decision records 396 against 395 |
| Retention presets | `surfaces_comply_helpers.rs`; `surfaces_operator_helpers.rs`; `OperatorOrgsView.tsx` | `default`, `eu-works-council`, `regulated` | Two parsers and a typed-in list |
| Network mode | flags on `grdr egress` (two spellings), `grdr join`, `grdr-daemon` | standard | Never saved (#514) |
| Packs | the server's seeded Essentials slice | 7 rules, no Mode | No baseline choice (#510) |
| Deployment key | `CreateDeploymentKey` | none | No default (#512, #509) |

Changing them later: the operator plane can stage and apply a runtime config revision (capture, privacy, retention days), which is the right shape, but its starting point is literals, the console shows no source per value, and the endpoint values cannot be changed except by flags. (#509)

## Perspectives

| Perspective | What they get today | What they need next | Issues |
|---|---|---|---|
| Standalone developer | A good scan, then four manual commands, a label-only Protected mode, a debug-style first block, a tray that says Protected when it is not | `grdr init` with diff and one confirmation; real Protected; plain block messages; value from past sessions | #506, #507, #515, #513, #150 |
| Enterprise | A developer-device checklist on the server that ticks itself; one 7-rule pack; no key defaults | Organisation setup list; Watch-first baseline; first-day summary; sign-in and invites underneath | #508, #512, #510, #513, plus #441, #143, #381, #474 |
| Air-gapped | No network use at first run, which is right; but offline is a per-command flag and `grdr protect` claims success with no package | Offline chosen once; protect from a verified bundle that really installs | #514, #507 |
| Embedded / OEM | Fixed English setup screens, no host control, no partner defaults | Host-driven or skipped first run with an answers file; partner defaults; branded screens | #517, #509, plus #484, #488 |
| MSP | Built-in demo customers and a form that prints a command for a missing tool | Customer templates with drift; provisioning API underneath | #516, plus #441, #489, #370 |

## Competitor comparison (reference only)

Sources were read on 2026-11-29. This is reference only: we build our own capabilities, we do not integrate theirs.

| Capability | Origin (Origin HQ) | Bitdefender GravityZone | Tailscale | Snyk | Guardrails today |
|---|---|---|---|---|---|
| First command or screen | Install the agent; activity starts flowing | On-premises: browser opens a configuration wizard on the appliance (admin account, licence, company details) | Install, sign in once; or none with an auth key policy | `snyk auth` opens the browser, then `snyk test` | None for a developer (#506); a self-ticking list for a server (#508) |
| Proof it works | Tray colour plus a diagnostic report where every line reads OK; tagged test prompts that appear in the console in 1 to 2 minutes | Endpoint status on the Network page; run a full scan right after install | Device appears in the admin console | First scan prints results | `grdr doctor` lists processes; tray shows demo state (#150, #477); canary not wired |
| Default policy | Observability first, no blocking | A default policy applies automatically; extra modules off until the admin copies and enables them | Default access rules | Not applicable | One 7-rule pack, no baseline choice (#510) |
| Unattended or MDM first run | Published installers with checksums; rollout schedule per organisation | Installation package with chosen modules; download links sent by email | `AuthKey` and `UnattendedMode` system policies; on Linux a JSON policy file; Android `OnboardingFlow` skips first-launch screens | `SNYK_TOKEN` in CI | Install settings file unread (#474); no answers file or skip (#517) |
| Offline | Not stated | On-premises appliance must download and publish install kits from Bitdefender's servers first | Not applicable | Not applicable | No network at first run; offline not remembered (#514) |
| Multi-tenant start | Organisations with their own rollout schedule | Companies created per customer | Tailnets | Organisations | No customers or templates (#516, #441) |

Sources:
- Origin: https://docs.originhq.com/getting-started/what-is-origin , https://docs.originhq.com/getting-started/verifying-installation , https://www.originhq.com/changelog
- Bitdefender GravityZone: https://www.bitdefender.com/business/support/en/77212-358013-onboarding.html , https://www.bitdefender.com/business/support/en/77209-87502-gravityzone-platform.html
- Tailscale: https://tailscale.com/docs/features/tailscale-system-policies , https://tailscale.com/docs/integrations/mdm/linux
- Snyk: https://docs.snyk.io/getting-started , https://snyk.io/platform/snyk-cli/

Bitdefender's agent protection product publishes nothing specific on first run beyond the GravityZone material above.

What to take from each, as patterns rather than integrations:
- **Origin:** "proof it works" is a product feature: a tray colour, a diagnostic report of OK lines, and a test action that shows up in the console within minutes. That is our canary step and `grdr doctor`'s verdict line.
- **GravityZone:** a default policy is on from the first minute and stronger features are opt-in by copying it. That is our baseline choice, with Essentials always on and the rest in Watch.
- **Tailscale:** a system-policy file is the unattended first run, and a separate policy hides first-launch screens. That is our install settings file plus the partner's first-run mode.
- **Snyk:** two commands from install to first result. That is `grdr init`.

## Findings

Severity: **High** means a customer type gets stuck or is told something untrue in the first hour. **Medium** means a control, duplication or default they will ask for next.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | High | Standalone | No `grdr init`: four manual commands, a default agent, full-JSON previews, duplicate commands, bare `grdr-hook` path, decision ids in errors; `cli.toml` declares commands the CLI lacks | #506 |
| 2 | High | Standalone, air-gapped | `grdr protect` rewrites a label and installs nothing; the service keeps its own mode flag; the fresh default is User | #507 |
| 3 | High | All | Three setup lists; three steps always ticked; "Confirm protection" edits every device record and claims activation; step-up ticked by a checkbox; `cargo run` commands and a fixed port on Home; "Coverage 100%: 0 of 0" | #508 |
| 4 | High | Enterprise | No organisation setup list from empty server to first machine; deployment key has no default | #512 |
| 5 | High | Standalone, enterprise | No proof of value: agents' own logs are never read and no first-day Watch summary exists | #513 |
| 6 | High | Standalone | First block and ask messages are internal text; every action refused with IPC paths when the service is down; nothing starts the service; points to a missing `grdr approve` | #515 |
| 7 | Medium | Enterprise, standalone | No starting baseline to choose; no Watch-before-Block start; presets are an enum | #510 |
| 8 | Medium | All, OEM, air-gapped | Starting defaults are literals in several places that disagree (395 against 396 days, User against Protected); two preset parsers; option lists typed into pages | #509 |
| 9 | Medium | Air-gapped | Offline mode is a per-command flag in two spellings, never saved | #514 |
| 10 | Medium | MSP | No customer templates; the new-customer form prints a command for a missing tool | #516 |
| 11 | Medium | OEM | A host cannot drive or skip first run or ship answers; setup screens are fixed English text; design 26 is silent | #517 |

Existing issues extended rather than duplicated (each has a comment from this audit):
- #150: the tray reports Protected with one pending item on a machine with nothing running; the desktop "Confirm protection" has no effect; render #508's list and call #507.
- #441: the operator form's `grdrctl` command; templates in #516; option lists in #509.
- #477: doctor should open with one verdict line instead of 26 process lines.

Suggested order:
1. #508 and #509, because every first-run surface reads the list and the defaults.
2. #506 and #507 together with #515, so a developer's first run is true end to end; #513 on top of #506.
3. After #441, #143 and #381: #510, then #512.
4. #514 and #517 on #509; #516 after #489.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section with its functional requirements, design parameters and design matrix. The cross-cutting cases:

**Hard-coded or compile-time-only behaviour that should be data on a general mechanism**

| What | Where | Should be | Issue |
|---|---|---|---|
| Default agent `claude-code` for hook install, status and uninstall | `programs/grdr/src/main.rs` | Discovered agents and catalogue entries | #506 |
| Setup steps and their done state | `programs/grdr-server/src/store/surfaces_comply_helpers.rs`, `store/overview.rs`, `crates/grdr-ui-model/src/demo.rs` | One declared list in `contracts/interface/`, done from records | #508 |
| Customer-facing `cargo run` commands and port 8787 | `programs/grdr-server/src/store/overview.rs` | Real origin and installed program names | #508 |
| Starting mode, capture, retention days, org id | `enrol_state.rs`, `grdr-daemon` flag default, `surfaces_operator_ops.rs` | `contracts/defaults.toml` with override layers | #509 |
| Retention, privacy and residency option lists | `web/apps/operator/src/OperatorOrgsView.tsx` | Allowed values served by the server | #509 |
| Rule presets | `RulePreset` in `crates/grdr-ui-model` | Baseline declarations under `packs/baselines/` | #510 |
| Agent transcript locations | none yet | Reader declarations in the agent catalogue | #513 |
| First-run screen text | `desktop/grdr-desktop/src/screens/first_run.rs`, `web/apps/console/src/pages/FirstRunPage.tsx` | Language tokens and brand values | #517 |
| Next-step command names in block messages | `programs/grdr-hook/src/floor_fallback.rs` and siblings | Checked against `contracts/interface/cli.toml` | #515 |

**Duplicated sources of truth**
- Install mode: the CLI's enrolment state, the daemon's `--profile` flag, and the server's per-device field set by `CompleteFirstRun` (#507, #508).
- Setup lists: three lists with different ids (#508).
- Retention days: `plans.toml`, `limits.toml` and server literals, with 395 against 396 (#509); two retention preset parsers (#509).
- Network mode: `--isolated` and `--network-mode` on `egress`, `--network-mode` on `join`, `--isolated` on the daemon (#514).
- The command list: `contracts/interface/cli.toml` against the clap definitions (#506).
- Decision text: `grdr check` uses the message builder, the hook fallback paths write their own strings (#515).

**Coupled designs**
- "Confirm protection" in the console couples the organisation's target mode with each device's reported mode by writing one into the other, so the console can no longer tell what a device really runs (#508).
- `grdr protect` couples "the person chose Protected" with "the machine is Protected" in one field, so the choice reads as the fact (#507).
- The hook's daemon-down path couples fail-closed enforcement with the explanation, so being safe produces an unreadable message; the fix keeps the denial and separates the message (#515).

### Out of scope, noted for other audits

- The engine refusing a user-writable folder (step 5) is correct; how the user archive lays out its folders belongs to the deployment audit (#212) and #457.
- The console routes are flat (`/home`, `/first-run`) instead of the design's `/l`, `/o/$org`, `/p/$provider` scopes; that belongs to the desktop and console audits (#221, #215).
- Linux and macOS first runs and the MSI were not exercised here; packaging is #478.
