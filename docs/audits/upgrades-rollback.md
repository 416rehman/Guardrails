---
id: audit-upgrades-rollback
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
  - updates
  - rollout
  - air-gap
owner_squad: fleet
stability: beta
title: Audit - upgrades and rollback for endpoints, server and content
---

# Audit: upgrades and rollback for endpoints, server and content

Flow 3 of the audit epic (#202), audit issue #214. Standing instructions: `docs/product/MANDATE.md`. Governing design: `docs/design/22-transport-fleet-and-updates.md` (sections 6 to 8) and `docs/design/24-deployment-and-packaging.md`.

The question was whether a customer can move the endpoint agent, the server and the content to a new version, in stages and offline, and go back when a release is bad. For this version the short answer is **no**:

- **Endpoint updates never arrive.** Nothing fetches, offers or installs a new agent version. The update helper refuses every update because no package gives it the release root, and it records a 19-byte placeholder as version `0.1.0`.
- **The HA server cannot create or upgrade its database.** A fresh PostgreSQL install stops at start. An older server runs "healthy" on a schema a newer release has changed.
- **There is no rollout mechanism** for any channel: no rings, windows, pause, pin, gates or reports. The console's "Release channel" setting is stored and never read.
- **The operator upgrade check shows made-up data**, and it calls an 18-minor jump "ready for rolling promotion".
- **The upgrade rules live in four files that disagree**, and the runbook names the wrong command.
- **Version skew between server and endpoints is neither checked nor shown.**

Earlier audits own the neighbouring flows. Getting the software installed is the deployment audit (#212, with #469 to #479). Policy revisions and rollout are the policy lifecycle audit (#217, with #358 and #364). Detection content rollout is the rules audit (#435). The partner content channel is the OEM audit (#486). Offline bundles and mirrors are #154, #392 and #453. This audit covers moving between versions.

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash |
| Commit | `origin/main` at `42da98a` |
| Native build | `cargo build --locked -p grdr -p grdr-updater -p grdr-server -p grdr-uplink -p grdr-daemon` with `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0` (debug) |
| Binaries | Copied to a folder in the user profile that only the owner can write to, because the daemon refuses child programs under `target/debug`, which Authenticated Users can write to (`GRDR-PEER-0002`). This is correct behaviour. |
| Database | `postgres:17` in Docker Desktop 29.1.3, loopback port only, random password from `openssl rand` |
| Tokens | Random console, operator, step-up and enrolment tokens in the environment of one script, never on a command line |
| Competitor research | Web search; sources at the end |
| Not available | A second released version, macOS, a Kubernetes cluster. No second release exists to upgrade between, so upgrades were simulated at the database and slot level (below). |

Steps run for real:

1. **Endpoint.** `grdr --help`, `grdr --version`, `grdr-updater --version`, `grdr-updater self-test`, `grdr-updater inspect-authority --authority managed`. Ran `grdr-daemon --profile user --updater-bin ...`, then `grdr status` and `grdr status --json`, and read `state/updater-slots/`.
2. **Server, HA.** Embedded server first start, then `grdr-server --profile ha` on an empty database. Then `grdr server migrate --dry-run --json`, `grdr server migrate --json` and an HA restart.
3. **Server, rollback.** Added a `schema_migrations` row for version 99 and renamed `device.hostname`, restarted the same binary, and called `GetHealth` and `ListDevices`. Did the same for the embedded store with a version 42 row, then ran `grdr server preflight --profile ha --json`.
4. **Operator plane.** `GetOperatorState` on a fresh embedded server, `RunUpgradePreflight` for `0.1.1`, `1.9.0` and `7.0.0`, and `RunBackupDrill`.
5. **Air gap.** `grdr airgap build` with `--ephemeral-dev-keys`, then twice with one `--key-dir` and versions `0.2.0` and `0.1.0`. Listed the tar, ran `grdr airgap verify` without and with `--expected-fingerprint`, `--accept-terms`, `--state-dir` and `--extract`, then ran `grdr protect --from`.
6. **Tests.** `cargo test --locked -p grdr-update -p grdr-updater -p grdr-compat`: all passed, none failed. They cover verification and slot logic, not delivery.
7. Removed the database container and the scratch folders afterwards.

Read only in code: Helm and Compose upgrade settings, the rollout and channel search, the version skew path, and content delivery in the check-in.

## Walkthrough

### 1. Endpoint self-update, rings, pause and rollback

What works:
- The verification side of the helper exists and has tests: TUF metadata, DSSE envelopes, A/B slots, a signed slot journal and start-crash rollback.
- The daemon supervises the helper (`updater: running`).

What does not work:
- **No update command.** `grdr --help` has no update command and `grdr --version` errors. `grdr-updater` offers only `prepare-handover`, `inspect-authority`, `self-test` and `daemon-worker`.
- **Nothing delivers an update.** No program sends `verify_and_activate`. The daemon sends only `query_slots`, during `grdr status`, and drops the answer, so `grdr status` shows no version, slot, channel or pending update.
- **No root.** The helper refuses any update without a pinned project root. The daemon passes one only if `project-root.json` is in the data folder, and no package writes it.
- **Fixed authority.** The daemon always passes `--authority self`, so MDM, image and host-product installs cannot say "updates are managed elsewhere".
- **Fake first slot.** The first slot is `slot_a.bin`, containing the 19 bytes `grdr-initial-slot-a`, recorded as `0.1.0` in `slots.journal.json`, whatever version is installed.
- **No manual undo.** Rollback happens only after start crashes. There is no command to roll back, pause or pin.

Filed: #519. Rings and pause: #521.

### 2. Server upgrade on Compose and Helm, migrations, zero downtime

- **Fresh HA install fails.** `--profile ha` on an empty database stopped with `GRDR-PG-0005 ... relation "tenant_kv" does not exist`. Only `grdr server migrate`, the embedded-to-HA copy, runs migrations, and it needs an embedded data folder to copy from. Helm (profile `ha`, 2 replicas, `RollingUpdate`) and `ha.yml` have no migration step, so a new HA install cannot start and no upgrade applies new migrations.
- **No room for old and new together.** After the copy, `schema_migrations` was `1:expand,2:expand,3:contract`. A contract step ships with its expand steps, so N and N+1 cannot overlap during a rolling update.
- **No migration lock.** Nothing stops two replicas from migrating at once.
- **Unsafe rollback.** An older binary on a newer schema reported `SERVER_HEALTH_HEALTHY` and served requests, on PostgreSQL with a renamed column and on SQLite with an unknown version.
- **Preflight is silent on the schema.** `grdr server preflight` counts the program's migrations but does not compare them with the database. It failed here only on `sslmode`.
- **Two mechanisms.** SQLite has its own single hard-wired migration. A third copy of the schema (`OFFLINE_SCHEMA_SQL`) marks every migration applied.
- **Wrong health report.** `GetHealth` on HA reports `STORAGE_KIND_SQLITE`.
- **Wrong runbook.** RB-02 tells operators to run the embedded-to-HA copy for a schema change.

Filed: #520.

### 3. Packs and content updates and their rollback

- **Nothing to deliver to.** The check-in reply defines `desired_bundle_digests` "for the device's rollout ring", and the server never fills it.
- **Signer fixed at build.** Content trust is the compiled-in `packs/trust-roots.toml` with one signer (#486 owns this).
- **Overlap.** Policy revisions and undo are #358. Detection content rings and rollback are #435. The intel mirror is #427.
- **Shared mechanism.** No rollout code exists for any channel, so this audit filed one shared mechanism (#521) and commented on #364, #435 and #486 to build on it.

### 4. Air-gap mirror: import a bundle and fan it out

What works:
- `grdr airgap build` and `verify` work.
- Verify fails closed without a trust anchor (`GRDR-UPD-0006`).
- `grdr protect --from` previews a verified bundle.

What does not work (all covered by #154; details added there):
- **Content only.** The bundle holds content and its test folders, with no packages, image, `rollout.json` or freshness statement.
- **Unstable fingerprint.** Two builds from one `--key-dir` gave different root fingerprints, so a site must re-check the fingerprint by hand for every bundle.
- **Nothing reads the result.** `--extract` writes a folder that nothing reads. There is no server import and no fan-out to endpoints.
- **No import record.** `--state-dir` stayed empty after a verify, so nothing records what was imported.
- **Free-form version.** `--version` is a flag defaulting to `0.1.0`.

### 5. Version skew

- **Version stored, never judged.** The server stores the version the daemon reports. Nothing compares it with `sensor_skew_behind = 2` and `sensor_skew_ahead = 1`.
- **Preflight only.** `negotiate_compatibility` runs only in the operator preflight.
- **Not shown.** No console page shows a device's version.

Filed: #524.

### 6. Operator upgrade screen

On a fresh server, `GetOperatorState` returned:
- a `0.2.0` target;
- a `PASSED` backup drill with 24 records, a digest of the bytes `grdr-seed-backup-drill`;
- health targets with latencies of 4, 11 and 84 ms and an OTLP failure count of 2;
- `otlpEnabled: true` with no exporter configured.

`RunUpgradePreflight` passed `1.9.0` ("Ready for rolling promotion") and the unreleased `0.1.1`. It judges the target against the running binary's matrix and uses the first device's version only.

Filed: #522. #143 has a comment pointing to it.

### 7. Release rules and upgrade path files

The same rules are in four files:
- `lifecycle.toml`: line `0.1`, channel `edge`.
- `upgrade-path.json`: `v1alpha1`, says "generated from lifecycle.toml" but is written by hand.
- `contracts/upgrade-path.json`: `v1`, a 1.x series that does not exist.
- `contracts/support.toml`: the hop limit and the skew window again.

No program reads the upgrade path files. Channel names are `edge`, `stable`/`canary` and `broad` in three places.

Filed: #523.

## Perspectives

| Customer | What they hit in this version | What they will want next | Issues |
|---|---|---|---|
| Standalone developer | No updates at all; no `grdr --version`; no undo | Quiet automatic updates, a version line in `grdr status`, `grdr update rollback` | #519 |
| Enterprise | HA server cannot start on a new database; upgrade preflight shows invented data; no rings or windows; no fleet version view | Rings by group, maintenance windows, approval before broad rollout, health-gated halt, a version and skew report before and after a server upgrade | #520, #521, #522, #524 |
| Air-gapped | Content-only bundle; fingerprint changes per bundle; nothing imports or fans out | One signed bundle with packages and image, a stable root, server import, local rings from import time, an import record | #154, #519, #521 |
| OEM, embedded | Update authority fixed to `self`; no host control | The host product owns when and from where updates come, under its own channel and key | #519, #486, #521 |
| MSP | No per-customer schedules or holds; no cross-tenant pause | A maintenance window and ring plan per customer, a provider-wide pause, a report per customer | #521, #370 |

## Competitor comparison (reference only)

| Capability | CrowdStrike Falcon | Microsoft Defender | Bitdefender GravityZone | Elastic Fleet | Google Omaha | Guardrails today |
|---|---|---|---|---|---|---|
| Version choice | Auto N, N-1, N-2 or pinned per policy; N-1 and N-2 do not move when a build is pulled | Beta, Preview, Staged, Broad and Critical Time Delay channels per device | Fast and slow rings, plus customer test rings 1 and 2 and production | Pick a version per bulk upgrade; auto-upgrade a share of a policy's agents | `targetversionprefix` pins a prefix | None (#519, #521) |
| Staging | Canary group via policy order | Pilot on Preview, most on Staged | Customer rings, per OS; a version assigned per ring | Rollout period spreads upgrades evenly | `cohort` per app | None (#521) |
| Maintenance window | Scheduler in the policy | Through Intune or GPO | Per policy | Rollout period and scheduled start time | Server side | None (#521) |
| Opt-out or hold | Pinned version, updates off | Delayed channel | Hold a ring on a version | Do not upgrade a policy | `updatedisabled` | None (#519, #521) |
| Offline and relay | Not covered here | WSUS or file share | Relay and on-premises update server with staging | Self-hosted artifact registry | Server can be self-hosted | Content-only bundle, no import (#154) |
| Server first | n/a (SaaS) | n/a (SaaS) | Update the console first | Fleet Server must be at least the agent's minor | n/a | Not enforced (#524) |

To adopt: a version policy per group with pin and N-minus choices (CrowdStrike); customer-owned test rings ahead of production, per OS (Bitdefender); an even spread across a window with a scheduled start (Elastic); cohort and pin fields in the update request (Omaha). To avoid: Elastic's reported case where agents that receive an upgrade at check-in ignore the rollout period. Admission time must be computed on the server for every delivery path (#521 scope 3).

## Findings

Severity: **Critical** means the step does not work at all for this customer. **High** means a capability needed before adoption is missing or misleading. **Medium** means a duplicated source or a control they will ask for next.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | Critical | All | Endpoint updates are never fetched or offered; no release root is shipped; authority fixed to `self`; placeholder first slot; no update, rollback, pause or pin command; status shows no version | #519 |
| 2 | Critical | Enterprise, MSP, air-gapped | HA server cannot create or upgrade its database; contract step ships with expand; no lock; older binary runs on newer schema; two migration mechanisms; wrong storage kind in health | #520 |
| 3 | High | Enterprise, MSP, OEM, air-gapped | No rollout mechanism for any channel: no rings, ramps, windows, pause, pin, gates, version view or report; "Release channel" unused | #521 |
| 4 | High | Enterprise, MSP | Operator upgrade screen shows seeded health, a backup drill that never ran and a fixed target; preflight passes an 18-minor jump and unreleased versions | #522 |
| 5 | Medium | All | Upgrade path and release rules in four disagreeing files, none read at run time; runbook names the wrong command; three channel vocabularies | #523 |
| 6 | Medium | Enterprise, MSP | Device version never checked against the skew window or shown in the console | #524 |

Existing issues extended instead of duplicated (each has a comment):
- #154: air-gap observations from section 4.
- #364 and #435: build rings on #521.
- #486: its channel declarations are #521's input; #519 makes the update authority a setting.
- #143: seeded operator state split out as #522.

Suggested order:
1. #520, because no HA install or upgrade works without it.
2. #523, then #519. The update client needs the single lifecycle source and a release root.
3. #521, with #524 feeding its version view. Then #364, #435 and #486 on top.
4. #522 once #523 and #521 give it real data.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section. The cross-cutting cases:

**Hard-coded or compile-time-only behaviour that should be data**
- The update authority `self`, typed into the daemon's argument builder (#519).
- The first slot's version `0.1.0` and image bytes, written into the helper (#519).
- The operator plane's target `0.2.0`, health targets and backup drill, written into `ensure_operator_seeded` (#522).
- Content trust as a compiled-in signer list (#486).

**Duplicated sources of truth**
- Hop limit, rollback window and skew window in `lifecycle.toml`, `upgrade-path.json`, `contracts/upgrade-path.json` and `contracts/support.toml` (#523).
- Channel names in `lifecycle.toml`, the operator console and `dist.toml` (#523, #521).
- The PostgreSQL schema in the migration list and in `OFFLINE_SCHEMA_SQL`, with a separate SQLite mechanism (#520).

**Coupled designs**
- Schema creation and upgrade are tied to the embedded-to-HA copy command (#520).
- Four per-channel ring designs (#364, #435, #486, #154) would each repeat rings, windows and gates. One mechanism with channels as data decouples them (#521).
- The upgrade preflight judges a target with the current binary's matrix, so its result depends on the wrong release (#522).

## Out of scope

- Install and first start belong to #212. The plain HTTP listener and the console secret are #472 and #470.
- Check-in signing and delivery of policy and kill switch belong to #219 (#407, #408).
- Partner re-signing and overlays: #486.

## Sources

- Elastic, [Upgrade Fleet-managed Elastic Agents](https://www.elastic.co/docs/reference/fleet/upgrade-elastic-agent), and [fleet-server issue 8371](https://github.com/elastic/fleet-server/issues/8371).
- CrowdStrike, [Sensor Update Policy API](https://developer.crowdstrike.com/api-reference/collections/sensor-update-policy/), and [sensor version management](https://inventivehq.com/knowledge-base/crowdstrike/how-to-manage-crowdstrike-sensor-versions).
- Microsoft, [Manage the gradual rollout process for Microsoft Defender updates](https://learn.microsoft.com/en-us/defender-endpoint/manage-gradual-rollout).
- Bitdefender, [Update staging](https://www.bitdefender.com/business/support/en/77209-952349-update-staging.html), [Relay](https://www.bitdefender.com/business/support/en/77212-342973-relay.html) and [Update GravityZone](https://www.bitdefender.com/business/support/en/77212-90377-update-gravityzone.html).
- Google, [Omaha server protocol v3](https://github.com/google/omaha/blob/main/doc/ServerProtocolV3.md).
