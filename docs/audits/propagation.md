---
id: audit-propagation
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
  - propagation
  - fleet
  - telemetry
  - integrations
owner_squad: fleet
stability: beta
title: Audit - propagation of config, telemetry and integration events
---

# Audit: propagation of config, telemetry and integration events

Flow 8 of the audit epic (#202), audit issue #219. Standing instructions: `docs/product/MANDATE.md`. Governing design: `docs/design/04-event-model-and-schemas.md`, `docs/design/20-server-platform-and-storage.md`, `docs/design/22-transport-fleet-and-updates.md` and `docs/design/25-integrations-imports-exports.md`.

The question was whether a change made on the server reaches the console and the machines quickly and reliably, whether a machine's activity reaches the server completely, and whether events reach a customer's SIEM, chat and paging tools. The short answer for this version is **only the console path works, and only until the connection first drops**:

- **Server to console works, but does not recover.** Changes appeared on the console's live stream 13 to 33 ms after the API call. The stream's ticket is single-use, so the browser's automatic reconnect gets a 401 and live updates stop until the page is reloaded.
- **Server to endpoint does not work at all.** Packaged machines never start the uplink, and the uplink makes no network calls. Even if it did, the daemon refuses every check-in reply because the server never signs it.
- **The emergency stop has one slot.** Freezing a second machine ended the freeze on the first, and a freeze aimed at one machine was sent to every machine. No machine confirms it.
- **Endpoint to server does not work at all.** No endpoint code sends activity, and the local spool never drains. The server's ingest call has no sequence numbers, so gaps would be invisible anyway.
- **Machines never go offline.** A machine stays "online" forever after its first check-in.
- **Integrations out send almost nothing.** Only GRC evidence pushes use the outbox (#292). Chat and paging alerts are given up on at the first 429 or 5xx. "Last delivered" is not the last delivery.

The policy lifecycle audit (#217) covered policy content and its rollout. This audit covers the transport underneath it, containment, telemetry, live updates and outgoing delivery.

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash |
| Toolchain | cargo debug build with `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0`, Python 3.11 |
| Commit | `grdr-server`, `grdr-daemon` and `grdr` built at `7121672` (origin/main when the audit started) |
| Server | `grdr-server` in the `embedded` profile on disk, `127.0.0.1:18941`, test tokens generated into scratch files |
| Docker, WSL | Available, not needed: every binary is a native Windows build and no step needed a second OS |

Steps run for real:

1. **Console live stream.**
   - Took a ticket from `IssueLiveTicket` and opened `OverviewService/LiveEvents` with a plain HTTP client, making the same request `EventSource` makes.
   - Made three changes (`UpdateRuleMode` to Watch, `SetKillSwitch` freezing one device, `UpdateRuleMode` back to Ask), recording the time from each API call to its event.
   - Reopened the stream with the same URL, as the browser's automatic retry does.
2. **Check-in.** Two `DeviceCheckin` calls with the enrolment token, for `audit-host-a` and `audit-host-b`. Read each reply's fields and looked for a signature.
3. **Containment.**
   - Compared the kill switch in both check-in replies with the target of the freeze.
   - Froze a second device, then read `GetKillSwitch`.
4. **Online state.** `ListDevices` straight after the check-ins, and again 16 minutes later.
5. **Telemetry ingest.** `VerdictService/IngestBatch` with an empty batch, then `IngestService/PushBatch`, `FleetService/Wait` and `FleetService/PendingCommands`.
6. **Packaged daemon.** `grdr-daemon --profile protected --server http://127.0.0.1:18941`, the profile every package uses.

Not run, read in code only:

- **Outgoing delivery.** Destinations come only from a trusted server file with secrets in the OS keystore, and no real server event enqueues anything. The retry, status and health behaviour was read in `programs/grdr-server/src/outbox*.rs`, `crates/grdr-integrations` and `crates/grdr-export`.
- **The console in a browser.** The reconnect failure was reproduced at the HTTP level; the browser part (an `EventSource` that gets a non-200 answer stops for good) follows the SSE specification. The sidebar text comes from `SidebarNav.tsx`.
- **The daemon and uplink running together.** The inventory audit (#224) ran them and found that no device arrived (#314). This audit read the check-in verification path that would run next.

## Walkthrough

### 1. Server to web console: live updates, stale views, reconnects

What works (run): every change produced an SSE event named after its topic. Delays from the API call were 12.7 ms (`policy.changed`), 32.6 ms (`kill_switch.updated`) and 25.0 ms (`policy.changed`) on localhost. The console invalidates the matching queries and refetches.

What does not:

- **Reconnect fails (run).**
  - Reopening the stream with the same ticket returned 401 "Console bearer token required". The ticket is removed on first use (`store/mod.rs::consume_live_ticket`), and the browser's automatic retry reuses the URL it was given.
  - `useConsoleStream.ts` only sets "reconnecting" on error, so the sidebar says "Live updates paused, reconnecting" until a reload. (#413)
- **No resume (run and code).**
  - The stream writes no `id:` line, so the browser has no `Last-Event-ID` to send.
  - A subscriber that falls more than 256 events behind is dropped silently (`Err(_) => None` in `rpc/overview.rs::live_stream`).
  - Changes made while disconnected are never fetched. (#413)
- **Gaps in coverage (code).**
  - `response.action` and `scim.sponsor.deprovisioned` are emitted but not listened for.
  - The compliance live-sessions query is outside the refreshed key scope.
  - The operator console has no stream at all. (#413)
- **Three topic lists (code).** Topic names are server string literals, `ConsoleStreamEventName` in `queries.ts` and `STREAM_EVENTS` in `useConsoleStream.ts`. (#413)
- **Events carry little (run).** `kill_switch.updated` said only "Kill switch state updated", with no target. (#411)

### 2. Server to endpoint: policy, packs, kill switch, and confirmation

- **Packaged machines never connect (run).** `grdr-daemon --profile protected --server ...` exits with `GRDR-DAEM-0001 ... Protected profile prohibits CLI directory, binary, server, or endpoint overrides`.
  - Every package starts the daemon with `--profile protected` and nothing else.
  - The daemon starts the uplink only when given `--uplink-bin`.
  - The WiX package also registers the uplink as its own service, a second launch definition. (#408)
- **The uplink never dials (code).** It answers daemon commands, but makes no HTTP request (#314, #135).
- **Every reply would be refused (run and code).**
  - The check-in reply has `device`, `grants`, `killSwitch`, `packs`, `serverTime` and `trustedKeys`, and no signature.
  - The daemon refuses unsigned replies ("refusing unsigned check-in response") and verifies under `grdr.checkin.v1\0`, which nothing on the server signs.
  - The daemon also passes the uplink's payload hash as the signature.
  - A second copy of the verifier sits in the uplink. (#407)
  - Status after #407: the server signs every reply with a certified response key; the uplink and the daemon share one verifier in `grdr-wire`; the signature has its own uplink event field; a refused reply is stored with its code in daemon status and reported on the next check-in (design 22 section 4.4).
- **No push channel.** `fleet.proto` defines Wait, Subscribe and PendingCommands; the server serves none (run: 404). Urgent changes wait for a check-in. (#209)
- **No confirmation.**
  - The check-in request carries no applied revision or acknowledgement, so the server cannot know a device applied anything (#359 for policy, #411 for containment).
  - The limits file sets `kill_delivery_target_s = 10`, `kill_delivery_max_s = 60` and `policy_rollout_p99_s = 60`, but nothing reads or measures them. (#418)
- **The emergency stop has one slot (run).**
  - The freeze aimed at `dev-audit-1` arrived in the replies to `dev-audit-host-a` and `dev-audit-host-b`. The daemon filters by target, but every device receives every target.
  - Freezing `dev-audit-host-b` then removed the first freeze, and `GetKillSwitch` showed only the second. (#411)
- **Cadence in two places (code).** The heartbeat, evidence and bulk intervals and the jitter are constants in `grdr-uplink/src/schedule.rs`; the heartbeat is also `heartbeat_interval_s` in `contracts/limits.toml`. The Subscribe timings are literals in `control.rs`. (#418)

### 3. Endpoint to server: telemetry, offline spooling, gaps

- **Nothing is sent (code).**
  - No endpoint code calls an ingest route.
  - Nothing calls `flush_spool` or `acknowledge_durable_through`.
  - The 512 MiB spool fills up and then sheds bulk, evidence, spine and decision records in that order, writing `spool-full` gaps that no server reads. (#410)
- **Standalone machines lose records (code).** Without a server, shedding is the steady state once the cap is reached. A standalone machine needs a retention period, not a queue that is never drained. (#410)
- **Ingest cannot see gaps (run).**
  - `IngestBatch` takes `deviceId`, `attempts` and `receipts` only: no epoch, sequence or gap field. Its dedup is a linear scan by id.
  - `IngestService/PushBatch` has all of those in `ingest.proto`, but returns 404. Two contracts exist for one job. (#409)
- **Machines never go dark (run).**
  - 16 minutes after their last check-in, three heartbeat intervals, both devices still read `online: true`.
  - The check-in writes `true` and nothing writes `false`. There is no dark-endpoint alert. (#412)

### 4. Integrations out: SIEM, paging, chat, webhooks, retries

- **Almost nothing is sent (code).** The only production enqueue is `push_grc_evidence`. Decisions, findings, approvals and audit events reach no destination (#292, #396).
- **Destinations can only be set in a server file (code).** They come from `GRDR_OUTBOX_DESTINATIONS_FILE`, and secrets from `--provision-outbox-secret`. There is no console or API (#291).
- **Paging and chat give up at once (code).**
  - Any non-2xx from Slack, Teams, PagerDuty or Alertmanager, 429 and 5xx included, becomes a permanent error and goes to dead letters on the first attempt. PagerDuty documents both as "retry after some time".
  - Export sinks classify the same statuses correctly, so there are two classifiers. (#414)
- **Health cannot be seen (code).**
  - `last_delivery_at` is set to "now" on every drain once anything has ever been delivered.
  - There is no backlog age, no dead-letter count, no metrics and no alert when a destination keeps failing. (#415)
- **OCSF is built three ways (code).**
  - The console download maps attempts to class 6003 with the product name written in code.
  - The stream mapping (`ocsf-1.9.0.yaml`) maps receipts to 2004 with different activity ids.
  - The inventory writer has a third mapping. (#416)
- **Two delivery transports (code).** `grdr-export` and `grdr-integrations` each have their own egress rules, 10 s timeout literal and `DeliveryOutcome`. (#417)
- **No host feed (code).** `feed.proto` defines records with no service, and `ExportCursor` is unused. (#419)

### 5. Latency and what the user sees

| Path | Target (limits) | Measured | What the user sees when it is slow or broken |
|---|---|---|---|
| Server change to console | Not set | 13-33 ms on localhost | "Live updates paused, reconnecting", permanently after the first drop (#413) |
| Policy change to endpoint | `policy_rollout_p99_s = 60` | Never arrives | Console says the rule applies; the endpoint keeps the old rule (#359, #407, #408) |
| Kill switch to endpoint | `kill_delivery_target_s = 10`, max 60 | Never arrives | "Kill switch state updated"; no pending or confirmed state (#411, #209) |
| Endpoint activity to server | Not set | Never sent | Nothing; the device reads "online" forever (#409, #410, #412) |
| Event to SIEM, chat or paging | Retry budget in limits | Only GRC evidence is sent | A "last delivered" time that is always "now" (#292, #414, #415) |

Nothing measures any of these in production (#418).

## Perspectives

| Perspective | What they get today | What they need next | Issues |
|---|---|---|---|
| Enterprise | A console that updates until the first network drop; no endpoint connectivity; no SIEM stream of real events | Guaranteed, confirmed delivery of policy and containment with measured delay; complete telemetry with visible gaps; dark-endpoint alerts; SIEM formats that agree; paging that survives provider rate limits; delivery health | #407, #408, #409, #410, #411, #412, #413, #414, #415, #416, #418 |
| Air-gapped | Destinations can be set to internal hosts only; no default points to the internet | Store-and-forward that works, with gaps reported when a link is down for days; delivery only to on-site tools, with internal ranges allowed explicitly by the administrator | #409, #410, #417 |
| Standalone developer | Local enforcement with nothing waiting on a server, but a spool that fills and sheds records | Local retention by age; status that says "standalone" rather than "reconnecting" | #410, #408 |
| Embedded / OEM | One-off console downloads and a console-only live stream | A stable, resumable event feed with gap records; branding in OCSF output | #419, #416 |
| MSP | Destinations per organisation in a server file only | Per-customer destinations and a provider default, managed through the API; per-customer delivery health | #291, #415 |

## Competitor comparison

Reference only: patterns to learn from, not products to integrate.

| Capability | Elastic Fleet | FleetDM / osquery | CrowdStrike Falcon | OpenTelemetry Collector | Splunk HEC | PagerDuty Events v2 | Bitdefender GravityZone | Origin | Guardrails today |
|---|---|---|---|---|---|---|---|---|---|
| Endpoint online state | Offline after 5 minutes without check-in; inactive after a policy timeout | Online if seen within the shorter of `distributed_interval` and `config_tls_refresh`, plus 60 s | Host last seen | Not applicable | Not applicable | Not applicable | Online and offline status; filter "offline more than 24 hours" | Not documented | Online forever (#412) |
| Applied-policy confirmation | Policy revision per agent; Defend "policy status" | Not applicable | Not checked | Not applicable | Not applicable | Not applicable | Policy status: active, applied or pending | Not documented | None (#359) |
| Containment state | Not applicable | Not applicable | `containment_pending`, `contained`, `lift_containment_pending` per host | Not applicable | Not applicable | Not applicable | Not checked | Not documented | One org-wide slot, no confirmation (#411) |
| Delivery retries | Not applicable | Not applicable | Not applicable | `retry_on_failure` with intervals and a persistent `sending_queue` | Indexer acknowledgement per channel | Retry on 429 and 5xx | Not applicable | Not documented | Exports retry; paging and chat do not (#414) |
| Delivery health | Agent status metrics and status-change data stream | Not applicable | Not applicable | Queue size and failed-send metrics per exporter | `ackId` status | Not applicable | Not applicable | Not documented | Wrong last-delivery time; no metrics (#415) |
| Real-time stream from endpoints | Fleet Server check-in long-poll | Live queries | Real-time response | OTLP push | HEC push | Not applicable | Not checked | Agent streams events to the tenant in real time | Not sent (#409, #410) |

Sources:
- Elastic Fleet: https://www.elastic.co/docs/reference/fleet/monitor-elastic-agent, https://github.com/elastic/kibana/issues/299260
- FleetDM: https://fleetdm.com/docs/using-fleet/faq, https://github.com/fleetdm/fleet/issues/52486
- CrowdStrike: https://developer.crowdstrike.com/api-reference/collections/hosts/, https://crowdstrike.github.io/ansible_collection_falcon/host_contain_module.html
- OpenTelemetry Collector: https://opentelemetry.io/docs/collector/resiliency/
- Splunk HEC: https://help.splunk.com/en/splunk-enterprise/get-data-in/collect-http-event-data/about-http-event-collector-indexer-acknowledgment
- PagerDuty: https://docs.pagerduty.com/developer/events-api-v2-overview
- Bitdefender: https://www.bitdefender.com/business/support/en/77211-155147-viewing-endpoint-details.html, https://www.bitdefender.com/business/support/en/77209-88549-report-types.html
- Origin: https://docs.originhq.com/getting-started/what-is-origin

Caveats:
- Elastic's older 8.19 documentation defines "offline" differently from the current page. The table uses the current page.
- Origin's public material describes real-time streaming to its tenant, but no outbound SIEM or webhook export was found.
- CrowdStrike's containment times are not documented; only the state names come from its API reference.

What to take from each, as patterns rather than integrations:
- **FleetDM and Elastic:** derive online state from last seen and the check-in interval, with a grace period (#412).
- **CrowdStrike:** containment states include "pending", so an operator can see that a command has not yet landed (#411).
- **OpenTelemetry Collector:** a persistent queue with bounded retries and per-exporter queue metrics (#410, #415).
- **Splunk HEC:** an acknowledgement id per delivery, which is the model for the spool acknowledgement (#410) and the host feed cursor (#419).
- **PagerDuty:** 429 and 5xx mean "retry later" (#414).

## Findings

Severity:
- **Critical:** a change or an event never reaches where it must, and nobody is told.
- **High:** delivery happens but cannot be trusted or seen, or fails on a common condition.
- **Medium:** a duplicated source, a missing measurement, or a capability a customer will ask for next.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | Critical | All | The server never signs check-in replies, so the daemon refuses every reply; the daemon passes a hash as the signature, and there are two verifiers (fixed by #407) | #407 |
| 2 | Critical | Enterprise, MSP, air-gapped | Packaged installs never start the uplink: the protected profile refuses the server address and the uplink binary, and nothing else provides them | #408 |
| 3 | Critical | All | Telemetry ingest has no sequence numbers or gap detection; `PushBatch` is defined but not served | #409 |
| 4 | Critical | All, standalone | The endpoint spool never drains; a standalone machine fills it and starts dropping records | #410 |
| 5 | High | Enterprise, MSP | The kill switch is one org-wide slot: a second freeze removes the first, every device receives every target, and nothing confirms delivery | #411 |
| 6 | High | Enterprise, MSP | Endpoints stay "online" forever; nobody is alerted when one goes dark | #412 |
| 7 | High | All | Console live updates stop for good on the first reconnect (single-use ticket), have no resume, drop lagged events silently and miss two topics; the operator console has none | #413 |
| 8 | High | Enterprise, MSP | Chat and paging alerts are dead-lettered on the first 429 or 5xx | #414 |
| 9 | Medium | Enterprise, MSP | No delivery health: wrong last-delivery time, no backlog age, no metrics, no alert on a failing destination | #415 |
| 10 | Medium | Enterprise, OEM | OCSF built three ways with different classes and a fixed product name | #416 |
| 11 | Medium | Air-gapped, enterprise | Two outbound delivery transports with separate egress rules, timeouts and outcome types | #417 |
| 12 | Medium | All | Check-in cadence defined twice; propagation targets in limits are never read or measured | #418 |
| 13 | Medium | OEM | The host event feed is defined but not served and has no cursor | #419 |

Existing issues extended rather than duplicated:
- #314 (daemon check-in): depends on #407 and #408; a reload without an uplink still reports success.
- #209 (pushed commands): should carry the containment record ids of #411; its timings move to limits in #418.
- #359 (applied policy per device): same acknowledgement shape as #411.
- #291 (manage destinations): MSP per-customer destinations and a provider default; health split out to #415.
- #292 and #396 (real events to destinations): confirmed that only GRC evidence is enqueued.
- #135 (daemon umbrella): its uplink and spool items are split into #407 to #410.

Suggested order:
1. #407 and #408, so a machine can receive anything at all, together with #314.
2. #409 and #410, so activity reaches the server and gaps are visible.
3. #411 and #412, so containment and machine state can be trusted.
4. #413 and #414, so the console and alerting recover from ordinary failures.
5. Then #415, #416, #417 and #418 for health, consistency and measurement, and #419 for OEM partners.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section with its functional requirements, design parameters and design matrix. The cross-cutting cases:

**Hard-coded or compile-time-only behaviour that should be data on a general mechanism**

| What | Where | Should be | Issue |
|---|---|---|---|
| Heartbeat, evidence and bulk intervals, jitter, backoff caps | `programs/grdr-uplink/src/schedule.rs` | `contracts/limits.toml` with organisation overrides | #418 |
| Subscribe and Wait timings 25 s and 55 s | `programs/grdr-uplink/src/control.rs` | `contracts/limits.toml` | #418 |
| Lane limits 16384 records, 8 MiB, 4096 unacknowledged | `programs/grdr-uplink/src/lanes.rs` | `contracts/limits.toml` | #410 |
| Live channel 256, keepalive 15 s, ticket 30 s, 1024 tickets | `programs/grdr-server/src/store/mod.rs`, `rpc/overview.rs` | `contracts/limits.toml` | #413 |
| `online: true` written on every check-in | `programs/grdr-server/src/store/session_ops.rs` | Derived from last seen and the heartbeat interval | #412 |
| A single `kill_switch` value | `programs/grdr-server/src/store/mod.rs`, `crates/grdr-model/src/domain.rs` | A record per scope and target | #411 |
| HTTP timeout 10 s (twice), SMTP timeout, backoff cap 86400 s, exponent cap 30 | `grdr-export/src/egress.rs`, `grdr-integrations/src/transport.rs`, `mailer_wire.rs`, `outbox_tuning.rs` | `contracts/limits.toml` | #417 |
| OCSF product name `"Guardrails ADR"` | `programs/grdr-server/src/exports.rs` | Brand manifest | #416 |
| Notification status handling (any non-2xx is permanent) | `crates/grdr-integrations/src/notifications.rs` | One shared status classifier | #414 |
| Uplink launch arguments only on the command line | `programs/grdr-daemon/src/main.rs` | The enrolment record | #408 |

**Duplicated sources of truth**
- Check-in verification: `grdr-daemon/src/uplink.rs` and `grdr-uplink/src/worker_verify.rs` (#407, now one verifier in `grdr-wire`).
- Heartbeat interval: `schedule.rs` and `contracts/limits.toml` (#418, #412).
- Ingest contracts: `VerdictService/IngestBatch` and `IngestService/PushBatch` (#409).
- Uplink launch: the daemon's child spec and a separate WiX service (#408).
- Live topic names: server literals, `ConsoleStreamEventName` and `STREAM_EVENTS` (#413).
- HTTP status classification: export sinks and notifications (#414).
- OCSF mappings: `exports.rs`, `ocsf-1.9.0.yaml` and `abom_formats.rs` (#416).
- Outbound transport: `grdr-export/src/egress.rs` and `grdr-integrations/src/{egress,transport}.rs`; two `DeliveryOutcome` enums; three export envelope types (#417, #416).
- Export cursor: the proto `ExportCursor` and a different Rust `ExportCursor` (#419).
- Device liveness: the stored `online` flag and `lastSeen` (#412).

**Coupled designs**
- Device check-in is coupled to a local reload command (#314), and the uplink's start is coupled to command-line flags that the production profile forbids (#408).
- The kill switch couples every target to one slot, so containing one machine releases another (#411).
- The live stream couples authentication of the first connection to every later reconnect through a single-use ticket (#413).
- Freeing spool space is coupled to an acknowledgement that no code path produces, so space can only be recovered by dropping records (#410).

### Out of scope, noted for other audits

- Policy content, revisions and rollout belong to the policy lifecycle audit (#217). #359 and #364 cover them.
- Enrolment and device identity belong to the onboarding and identity audits (#213, #220). #383 and #332 cover them.
- Updating packs and binaries across rings belongs to the update audit (#214).
- Which events become Findings belongs to the detection audit (#218).
