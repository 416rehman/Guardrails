---
id: audit-daily-use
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
  - approvals
  - review-queue
  - hunting
  - cli
owner_squad: server
stability: beta
title: Audit - daily use by developers, approvers, SOC analysts and admins
---

# Audit: daily use by developers, approvers, SOC analysts and admins

Flow 4 of the audit epic (#202), audit issue #215. Standing instructions: `docs/product/MANDATE.md`.

The question was what a normal working day looks like for each person who touches Guardrails:

- a developer whose agent hits asks and blocks;
- the person who approves;
- the analyst working the queue;
- the admin who keeps it running.

The short answer for this version: **the decisions are right, but the work around them is missing.**

- **Developer.** A block or ask is decided correctly and quickly, and then the developer is stuck. The message is jargon and points to a command that does not exist (#515). There is no local way to answer, see history, take back an approval or snooze (#537, GUI in #150). An Exception request writes a file nobody reads (#536).
- **Approver.** Every retry opens a new request (#533). Cards lack the context needed to decide (#534). Approvals are exact-match only, with lengths fixed in code, and nobody can list or revoke them (#535). Nothing routes or notifies (#538).
- **Analyst.** Real alerts drop out of the review queue under routine load, and routine work is not grouped (#541). Hunting is a 25-row text match with no screen (#540). The server takes about four actions a second (#543).
- **Admin.** Audit history keeps the last 500 entries and names nobody (#542). No report shows whether rules cost more friction than they are worth (#544). List filters silently return nothing for values copied from a response (#539).

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash, Python 3.11 |
| Commit | `origin/main` at `ad344c1` |
| Binaries | `grdr`, `grdr-server`, `grdr-daemon`, `grdr-hook`, `grdr-engine`, `grdr-uplink`, `grdr-approve`, `grdr-tray`, debug profile, built with `cargo build --locked` |
| Web | `pnpm --dir web install --frozen-lockfile` and `pnpm --dir web run build`, served by `grdr-server --web-dir web/dist` |
| Docker, WSL | Available, not needed: every binary under test is a native Windows build |

The daemon refused a state folder under the system temp folder (`GRDR-PEER-0001`, foreign owner) and one under a folder that grants write access to Authenticated Users (`GRDR-PEER-0002`). The CLI refused to talk to a daemon whose binary lived under the temp folder (`GRDR-WIRE-0018`). The run therefore used isolated folders under the user's local app data. Those checks work as intended; the cost is that the error codes do not tell a user which folder to move.

Steps run for real:

1. **Developer, endpoint.** `grdr-daemon --profile user` ran with isolated state and data folders, its own pipe names and `--engine-bin`. Claude Code `PreToolUse` and Cursor `beforeShellExecution` payloads were piped into `grdr-hook`: `ls`, a source read, `rm -rf build/` twice, `sudo apt install jq`, a read of `~/.ssh/id_ed25519`, a write to `.claude/settings.json`, `git commit --no-verify` and a `curl` to `webhook.site`. Then:
   - `grdr status` and `grdr status --json`;
   - `grdr check`;
   - `grdr exceptions request`;
   - `grdr install-hook --agent cursor` (dry run);
   - `grdr-approve --preview --json` and `grdr-approve` without arguments.
2. **Server.** `grdr-server`, `embedded` profile on disk, with test tokens generated into scratch files. Two devices checked in with the enrolment token and user names. A Python client drove the Connect JSON API with the console token and `X-Grdr-Confirm: confirmed`, as the console does.
3. **Developer day on the server.** Eight actions per device went through `VerdictService/Evaluate`, the gateway path, twice: tests, a read, `rm -rf`, an SSH key read, an agent settings write, `sudo`, a `webhook.site` request and `git push --no-verify`. Endpoint receipts do not reach the server on main (#314, #407, #408, #410), so the server-side evaluate path stood in for the endpoint.
4. **Approver.** Steps on the approval queue:
   - `ListApprovals`, with and without filters;
   - `DecideApproval` with each grant scope on fresh sessions, followed by retries of the same and of a similar command;
   - approving one card of a duplicated pair.
5. **Analyst.** `ListFindings`, `ListIncidents`, `ListReviewQueue`, `ListSessions`, `GetQueryEntities` and `SampleQuery` (text and structured filters), then `ExportOcsf` and `ExportAuditJsonl`.
6. **Scale.** 2,000 allowed actions over 50 sessions through `Evaluate`, timed, then the review queue, the exports and `SampleQuery` again.
7. **Console.** The built console was driven in the desktop app's browser at `http://127.0.0.1:18931`: Respond at 1280 px and at 375 px (mobile emulation), and Review queue after the load. Screenshots are not committed (repository rule).

Everything else below comes from reading the code, and is marked as such.

## Walkthrough

### Developer: normal work, a block, understanding why, asking for an exception

What works (run): ordinary actions were allowed in 160 to 270 ms per hook call on a debug build, the first call 830 ms. Blocks and asks matched the right Essentials rule on both Claude Code and Cursor payloads. A session that had tried a credential read had its later outbound request raised to an ask by the session rules.

What does not:

- **The explanation is jargon (run).** Every ask and block read `floor non-weakening override (floor fallback matched essentials.<rule> under overload)`, although `grdr status` showed `Engine: running` and no degraded cause. The engine had answered; the daemon replaces its reason with the floor's text whenever the floor also matches (`programs/grdr-daemon/src/receipt_audit.rs`). `grdr check` for the same action printed the plain reason. Added to #515, which already covers the wording and the non-existent `grdr approve`.
- **No request reference (run).** The developer is never told which request is waiting, and a retry is answered with the same text. (#533)
- **No way to answer locally (run).** `grdr-approve` prints one built-in sample request (`apr-demo-01`, an SSH key read by Claude Code) whatever it is given; `grdr-tray` shows sample data. Both are #150. The terminal has no `activity`, `why`, `approvals`, `grants` or `snooze` command, although the daemon already answers `ListReceipts`, `QueryHistory`, `IssueGrant` and `RevokeGrant`. (#537)
- **Exception requests go nowhere (run).** `grdr exceptions request` printed "Recorded proposal ... person approval required" and exited 3. It only wrote a JSON file under the user's local app data. Nothing reads that folder, and no server call or console screen handles Exceptions. (#536)
- **Asks become denies (run).** In Cursor, an ask is returned as `"permission":"deny"` with the same text for `user_message` and `agent_message`. This follows design 18 (the agent's own prompt is never an approval). Without a working local approval surface, though, an ask is a block in practice. (#537, #150)
- **Small inconsistency (run).** `grdr status` printed `Packs: 0` while listing seven enforced rules. (#537)

### Approver: receiving a request, deciding with context, granting time-boxed access

- **Duplicates (run).** Two devices times eight actions times two passes produced 18 pending cards for 9 questions. More retries raised `rm -rf target/` on one device to 6 cards. Approving one card left the others pending. (#533)
- **Thin context (run).** A card shows device, agent, target, rule and reason. It does not show:
  - the user;
  - the task or repository;
  - the steps that led to the request (the `webhook.site` card did not mention the SSH key read that caused it);
  - first-contact flags;
  - who else can answer.

  Session rules show their id as the title. The console sends a fixed note and offers no note field. (#534)
- **Exact-match approvals with fixed lengths (run and code).** "This session" and "one hour" covered only the identical command; `restart postgres` asked again right after `restart nginx` was approved. The lengths are literals in `response_ops.rs`, as is the 30-minute request expiry in `session_ops.rs`:

  | Choice | Today | Design 18 |
  |---|---|---|
  | Once | 5 min | 10 min |
  | Session | 4 h | session end or 8 h |
  | One hour | 1 h | 1 h |
  | Request wait (routed) | 30 min | 4 h |

  After a one-time approval of `rm -rf target/`, the retry was asked again by a session rule, and the next retry asked again under the original rule. (#535)
- **No grant list or revoke (run).** No RPC, console screen or CLI command lists or revokes active approvals. (#535)
- **Nobody is routed or told (run and code).**
  - All requests go to one list visible to every console caller, with no route, assignee or timer.
  - No `approval.request` notification is produced.
  - A console approval reaches the endpoint only in a check-in reply, which does not work on main (#314, #407).
  - The agent is never told the answer.

  (#538)
- **Mobile (run).** At 375 px the first card starts below the emergency controls and four summary tiles. There is no per-request page for a notification to link to. (#538)
- **Step-up (code).** Approving needs only the console token and `X-Grdr-Confirm`; passkey step-up is #397, endpoint verification of approver proofs #296.

### SOC analyst: review queue, Findings, Incidents, hunting, export, scale

- **Every approval request is a High Finding (run).** All 38 Findings were "Approval requested for exec" and similar, one per ask, and stayed open after the request was approved. Covered by #421. Incidents are rebuilt per session on every read, with no owner or close; covered by #430.
- **The review queue loses its alerts (run).** Before the load, blocks and asks were "worth a look" at score 92 to 99. After 2,000 allowed actions, the console showed "0 worth a look, 0 routine, 500 noise". Each `cargo test #N` was its own one-hit card offering "Promote to off". There is no assignee or saved view. (#541; the 500-event ring is #249)
- **Hunting (run).**
  - `SampleQuery` capped a text search at 25 rows and a structured filter at 10, and the structured filter returned nothing.
  - `attempts` has no verdict, rule, device or time column, and only 5 entities exist.
  - Nothing in the console or CLI calls it.

  (#540; in-session search is #252, cross-session trace joins #267)
- **Export (run).** Both downloads take no parameters and returned the ring only (538 OCSF events, 512 JSONL lines) as one string. Comment on #416; streaming to SIEMs is #292.
- **Scale (run and code).** 4.1 evaluations per second, p50 249 ms, p95 312 ms, on a debug build. Every evaluate rewrites every Finding, device, user and session summary, plus approvals, grants, audit, attempts and receipts as whole JSON values. Approvals, grants and Findings are never trimmed, so the cost grows. A million events would take about three days at that rate. (#543; lake work is #246 to #250)
- **Filters (run).** `status = APPROVAL_STATUS_PENDING`, the exact value the list returns, matched nothing with HTTP 200; `status = pending` worked. (#539)

### Admin: fleet health, settings, Receipts and audit history, reports

- **Audit history (run and code).** Console approvals are recorded as `console-operator` and Finding changes always are. The history is truncated to 500 entries on every ingest. It cannot be filtered by date, and its export has no range. (#542; policy change detail is #365)
- **Reports (run).** The home page counts what is open now. On an empty server it says "Coverage is 100%: 0 of 0" in a success tone. Nothing measures prompts per developer, approval rate or decision time per rule, timeouts or overturned blocks, and no digest is sent. (#544)
- **Fleet health, adding things, policy propagation.** These were audited in #212, #216, #217 and #219 (offline endpoints #412, hook repair #528, policy on each device #359, inventory #314 to #334). Not repeated here.

### Notifications across tray, desktop, web, email and chat

- On main, the tray and desktop show sample data (#150).
- The server emits live events only. Delivery transports are #292 and webhooks #396.
- What is missing for daily use is the *who* (routing, assignee, timers, deep links) and the developer-facing outcome. (#538)

## Perspectives

| Perspective | What they get today | What they need next | Issues |
|---|---|---|---|
| Enterprise | One shared queue with duplicates and thin cards; audit names nobody and keeps 500 entries; no reports | Routes per team with timers and separation of duties; context-rich cards; pattern approvals with configurable lengths; grant list and revoke; assigned queues and saved views; full audit; friction report and digest | #533, #534, #535, #538, #541, #542, #544 |
| Air-gapped | Endpoint decisions work offline; nothing to answer an ask locally on main | Local approve, history and snooze from the terminal; Exceptions queued in the daemon spool; digest written to a file; hunting over local history | #537, #536, #544, #540 |
| Standalone | One person in every role, but no local surface to answer, see history or request an Exception | `grdr activity`, `why`, `approvals`, `grants`, `snooze`; self route as the default for the User profile | #537, #538 |
| Embedded / OEM | No way for a host product to receive or answer approval requests | A host route: request and decision events on the host feed, and a decide call for the host's own users | #538, #419, #396 |
| MSP | No provider route; every customer's requests would mix in one list | Provider-queue route with per-customer instructions and timers; branded digest per customer | #538, #544, #370 |

## Competitor comparison (reference only)

Sources were read on 2026-11-29. They are references only: we build our own capabilities.

| Capability | Microsoft Defender XDR | CrowdStrike Falcon Fusion | Bitdefender GravityZone | Origin | Guardrails today |
|---|---|---|---|---|---|
| Assign to me, unassigned view | Yes, "Incident assignment" filter, assign to user or group, "Me" first | Not found publicly | Bulk status change on incidents | Not documented | No (#541, #538) |
| Saved views or shareable filters | "Copy list link" with filters; saved filter sets | FQL filters on executions | Report templates | Explore views | No (#541) |
| Human approval step with timeout | Not in the incident queue | "Request Human Input" with options and an SLA timeout, logged | Not found | No approval feature found | Yes, but no routing, timers or notification (#538) |
| Scheduled reports | Not reviewed | Not reviewed | Hourly, daily or weekly, emailed PDF and CSV | Dashboard | No (#544) |
| Investigation and hunting | Advanced hunting | Event search | Incident graph and filtering | Session replay, signals linked to traces | 25-row sample query, no screen (#540) |

Sources:
- https://learn.microsoft.com/en-us/defender-xdr/manage-incidents
- https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/assign-incidents-and-alerts-to-someone-else/2806912
- https://www.crowdstrike.com/en-us/blog/new-falcon-fusion-features-refine-workflow-automation/
- https://help.gravityzone.bitdefender.com/en/77209-80014-reports.html
- https://techzone.bitdefender.com/en/security-layers/response/threat-response.html
- https://docs.originhq.com/walkthroughs/how-origin-is-organized
- https://www.originhq.com/changelog

CrowdStrike's own documentation needs a sign-in; its approval step comes from its public blog.

What to take from each, as patterns rather than integrations:
- **Defender:** "Me" first in the assign list, and the unassigned view as the manager's starting point.
- **Fusion:** an approval with declared options and an SLA timeout, recorded in a log.
- **GravityZone:** scheduled reports with no analyst input.
- **Origin:** every signal links straight to the trace behind it.

## Findings

Severity:
- **Critical:** a role cannot do its daily job.
- **High:** a daily task is possible but slow, error-prone or untrustworthy.
- **Medium:** a control or measure a customer will ask for next.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | Critical | Enterprise, MSP | Every retry opens a new approval request; approving one leaves its copies pending; the developer gets no request reference | #533 |
| 2 | Critical | Developer, standalone, air-gapped | No terminal commands to see activity, explain a decision, answer or revoke approvals, or snooze | #537 |
| 3 | Critical | Enterprise, MSP, OEM | Requests are not routed, assigned, timed or notified; the developer never learns the answer; no per-request link for mobile | #538 |
| 4 | High | Developer, enterprise | Exception requests write a local file nobody reads; no Exception records, approval or expiry | #536 |
| 5 | High | Approver | Approval cards lack the user, task, preceding steps, first-contact flags and route; session rules show raw ids | #534 |
| 6 | High | Approver, admin | Approvals match the exact command only; lengths and request timeouts are fixed in code; no grant list or revoke | #535 |
| 7 | High | SOC | Review queue drops real alerts under routine load; no clustering of routine work; no assignment or saved views | #541 |
| 8 | High | SOC | No hunting across sessions: 25-row text sample, no time range, pivots, saved hunts or screen | #540 |
| 9 | High | All | Server records about four actions a second and rewrites its whole state on every action | #543 |
| 10 | High | Admin, enterprise | Audit history keeps 500 entries, names nobody, cannot be searched or exported by date | #542 |
| 11 | Medium | Admin, enterprise, MSP | No operating report, rule friction flags or weekly digest; empty server reports 100% coverage | #544 |
| 12 | Medium | SOC, integrators | List filters silently return nothing for values copied from a response | #539 |

Existing issues extended rather than duplicated:
- #515: the engine-answered floor override also produces "under overload" text.
- #416: downloads need a time range, cursor and streaming.
- #249: the ring also empties the review queue; links to #541, #542, #543.
- #150: local approval GUI still demo on main; terminal side split to #537.
- #293: two more demo defaults (`sess-demo-refactor`, `apr-demo-01`).

Already covered elsewhere and not re-filed:
- Every ask raising a High Finding (#421).
- Incidents with owner and close reason (#430).
- Suppressions (#425).
- Passkey step-up (#397) and approver proof verification (#296).
- Notification transports (#292) and webhooks (#396).
- Endpoint check-in and spool (#314, #407, #408, #410).
- Policy change audit detail (#365).

Suggested order:
1. #533 and #538, so each question reaches the right person once.
2. #537 and #536, so developers can act without leaving the terminal.
3. #534 and #535, so approvers decide well and can undo.
4. #543, #541 and #542, so the analyst and admin data survives a busy day.
5. #540, #544 and #539.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section with its functional requirements, design parameters and design matrix. The cross-cutting cases follow.

**Hard-coded or compile-time-only behaviour that should be data**

| What | Where | Should be | Issue |
|---|---|---|---|
| Grant lifetimes `300`, `14_400`, `3_600` s | `programs/grdr-server/src/store/response_ops.rs` | Organisation settings bounded by `contracts/limits.toml` | #535 |
| Request expiry `1800` s for every route | `programs/grdr-server/src/store/session_ops.rs` | Per-route timer | #535, #538 |
| `target_pattern` = the literal target | `response_ops.rs` | Rule-declared pattern fields | #535 |
| Actor `"console-operator"` | `response_ops.rs` (`decide_approval` default, `update_finding`) | Authenticated principal | #542 |
| `MAX_RETAINED_EVENTS = 500` for audit | `programs/grdr-server/src/store/mod.rs`, `persistence.rs` | Retention setting | #542, #249 |
| `SampleQuery` row caps 25 and 10 | server query sample | Limit from `contracts/limits.toml`, paging | #540 |
| Review cluster key over the full target | review queue builder | Declared normalisers per action class | #541 |
| Fixed approval note "Approved via Respond console" | `web/apps/console/src/pages/RespondPage.tsx` | Approver input | #534 |
| `apr-demo-01`, `sess-demo-refactor`, `AppVm::demo()` | `programs/grdr-approve`, `RespondPage.tsx`, `programs/grdr-tray` | Live data | #293, #150 |
| Approver for every request = any console caller | `ResponseService` | Declarative route table | #538 |

**Duplicated sources of truth**
- Approval requests: one per retry instead of one per question (#533).
- Enum values: response encoder and filter parser spell them differently (#539, and the inventory audit's risk flags).
- Rule wording: the engine's reason and the floor's text for the same rule; the hook shows the floor's (#515).
- Rule count: `grdr status` "Packs: 0" against the enforced rule list (#537).
- Exceptions: a CLI proposals folder, the design's grant model and the approval dialog's `RequestException` kind, none connected (#536).

**Coupled designs**
- One `persist_store` call serves durability, read models and history size, so intake rate depends on history size (#543).
- The review queue, hunting, exports and audit history all read the same 500-event ring, so routine volume decides what an analyst or auditor can see (#541, #540, #542, #249).
- Approval visibility and approval authority are the same thing (any console caller sees and decides everything) (#538).

### Out of scope, noted for other audits

- The desktop app, tray and approval dialog belong to the desktop audit (#221) and #150.
- Detection content, Findings and Incidents belong to the detection audit (#218): #421, #430, #425.
- Endpoint-to-server transport belongs to the propagation audit (#219).
