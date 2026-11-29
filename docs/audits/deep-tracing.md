---
id: audit-deep-tracing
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
  - tracing
  - lake
  - sessions
owner_squad: server
stability: beta
title: Audit - deep agent-session traces at million-line scale
---

# Audit: deep agent-session traces at million-line scale

Flow 12 of the audit epic (#202), audit issue #223. Standing instructions: `docs/product/MANDATE.md`.

The question was whether a team can capture a full agent session (prompts, tool calls, file, process and network activity, decisions), ingest a million lines or more per session and many sessions a day, store and keep it at a sane cost, find any step quickly, and explore it in fast, interactive views. The short answer for this version is **no**. The design documents describe a capable system: a DataFusion and Parquet lake on object storage, session summaries, a virtualised timeline, cursor pagination and per-session content keys. The shipped code does not yet connect those parts. Traces are capped at 500 steps for the whole organisation. The lake is written to memory and never to disk. At one million rows it writes segments it cannot read back.

The owner added a second, sharper requirement during the audit (2026-11-29): "we need full detailed drilled traces like originhq does, our current view is too high level". The next section answers it directly. The rest of the audit covers the pipeline that a full drill-down depends on.

## Why the current trace view is too high level, compared with Origin

### What Origin's trace experience shows

Sources: Origin's public product pages, viewed in a browser on 2026-11-29 (non-essential cookies declined), its published investigations and its documentation. Origin's console is not public, so everything below comes from its own screenshots and write-ups.

- **Session overview ("Inside the trace").**
  - One lane per kind of activity: Files, Git, Runs, Infra, Live, State, Batched, Transfers, Waits and Unclassified, each with a count.
  - The lanes run across a turn axis that reaches 1,000 turns.
  - Marks are coloured Changed, Consulted or Errored.
  - Filter tabs: All activity, Changes, Errors. There is a "Zoom in" control.
  - A header such as "36 lanes · 527 of 1,024 turns active".
  - Drill-down into a lane, for example "Files · 23 / All activity".
- **Trace investigation.**
  - Rows for Findings, User prompts, Tools calls, Handoffs (to named sub-agents such as `reviewer` and `codex`), and Context tokens. Context tokens are drawn as a bar per turn, with a "Compacted" marker.
  - A playhead at "Turn 12 of 41", and tabs for Shell call, File change, Handoff and Context.
  - Selecting a turn shows the exact shell command. Origin splits it into its actions: an Edit of `refreshToken.ts`, a Test with "212 passed", and Git with "2 files staged", captioned "One tool call ran three actions."
- **Session replay.**
  - The prompt at the top.
  - Elapsed time, files, commands and sub-agents counted.
  - A time axis in hours, with lanes and milestones such as "Opened a pull request for review".
- **Findings tied to turns.**
  - A Finding card links to "Source turn 316", with "5 occurrences · T23–T316" and labels for behaviour and content sensitivity.
  - Review lists link "Open the session at turn 12" and quote the evidence (E1 at T1, E2 at T12) with the exact prompt and command.
- **Cross-session links.**
  - "Joins" shows "201 sessions share content", with a join count per session on a turns axis, plus a related-sessions panel.
  - Its investigation of Codex launching Claude Code ties the parent agent, the child process and the permission flags into one job.
  - Its investigation of stale peer ids compares two traces and tabulates calls, cache-read and cache-write tokens, and cost per recipient.
- **Exploration and access.**
  - Scoping by agent, endpoint, identity, model, session, tool, MCP server or skill, with a filter builder.
  - Log search with field filters and wildcards.
  - Token and cost totals per scope.
  - Raw prompt text and event payloads are visible only to roles holding a dedicated content permission. Queries on those columns are refused before planning.
- **Not documented publicly:** keyboard shortcuts, diff rendering and the exact span tree. The audit does not claim parity on those points either way.

### What our console shows today

Read in `web/apps/console/src/pages/` and confirmed against the server responses of the ingest run:
- **Data per step.** A trace step (`TraceWaterfall.tsx`) shows a turn tag, span-kind badge, action label, verdict, skill link, `target` as one quoted string, a one-line `summary`, provenance and `duration ms`. Compound shell commands list their secondary actions.
- **Missing data.** There is no prompt, model reply, tool input or result, command output, exit code, file diff, token count or cost anywhere. None of it reaches the server: `ActionAttempt` has none of these fields. The canonical proto carries only previews (`argv_redacted`, `arguments_preview`, `prompt_excerpt`, one `content_digest`, `input_tokens`).
- **Layout.** The waterfall bars are offset by list position (`index * 9` percent), not by time. Every step is a DOM card. The graph samples down to 100 nodes. There is no activity overview by kind, no error or change marking along an axis, no jump-to-error, no handoff lanes, no joins and no walk-back from a Finding to its source turn.
- **Capacity.** The server returns at most the last 500 steps for the whole organisation (run: a 5,000-step session came back with 500 steps and 3 of its 25 turns).

Run in a browser (see step 3 below): a 450-step session in the Trace view rendered 450 cards and 10,162 DOM nodes, about 22 nodes per step. At that rate a million-step session would need about 22 million. The bar offsets read 0%, 9%, 18% and so on up to 72%, then stayed at 72% for every later step, whatever its timing. All 450 steps showed "Observed OS" even though the sender stated no origin. The earlier 600-step session showed only "50 calls · 1 turn" after the newer session pushed the rest out of the 500-step ring.

### Issues that deliver the drill-down

| Layer | Issue |
|---|---|
| Endpoint capture of full step data, under data classes, redaction and capture levels set per tenant, group or device | #263 |
| Storage for large step payloads (logs, diffs, replies), range-readable and sealed | #264 |
| Storage and indexing of steps | #245, #246, #247, #248 |
| Query APIs: paged, seekable timeline, histograms and span tree | #250, #249 |
| Step inspector: prompt, reply, tool I/O, log viewer, diff viewer, cost, keyboard | #265 |
| Session activity map: lanes, playhead, changed, consulted and errored marks, jump-to-error | #266 |
| Waterfall and timeline on a true time axis, virtualised | #251 |
| Search, facets and pivots inside a trace | #252 |
| Cross-session joins, handoff lanes, walk-back from Findings | #267 |
| Compare and replay | #253 |
| Who may see content, and audit of every view | #254, #255 |

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash |
| Toolchain | cargo 1.99.1, Python 3.11, Node with pnpm 10.6.1 |
| Commit | `origin/main` at `320c03c` |
| Docker | Not usable: the Docker Desktop engine pipe was absent (`dockerDesktopLinuxEngine` not found). Everything ran natively on Windows. |

Steps run for real:

1. **Lake at scale.** A scratch Rust program, kept outside the repository, linked `grdr-lake`, `grdr-blob`, `grdr-ports` and `grdr-crypto` by path and was built in release mode. It wrote one session of N records plus 20 sessions of 500 records into `LakeStore` on a `FilesystemBlobStore`. Records were activity rows with tool, target, span, parent span and duration fields, one host observable each, and 10 percent content rows carrying about 260 bytes of tool output. The program then flushed and ran `Timeline`, `Lookup` and `Scan` queries. It was run with N = 100,000 and N = 1,000,000.
2. **Server ingest and read-back.** A debug `grdr-server` ran in the `embedded` profile on disk, with a generated test token kept in a scratch file. A Python client sent Connect-JSON `IngestBatch` calls and then `GetSession` and `ListSessions`. It sent sessions of 5,000 steps (batches of 500), 600 steps, and one 5,000-step batch. The server was killed, restarted and queried again. The server's SQLite files (bus, lake catalogue) were then inspected with Python's `sqlite3`.
3. **Web console.**
   - Built with `pnpm exec vite --config apps/console/vite.config.ts build`, served by `grdr-server --web-dir web/dist`, and driven in the desktop app's built-in browser at `http://127.0.0.1:18787`, with the test token set in session storage.
   - Opened the Sessions list and the Trace view of a 450-step session ingested through the API, then measured DOM size and bar offsets with a script in the page.
   - No screenshots are committed (repository rule). The UI issues require real screenshots in their own PRs.
4. **Origin HQ.** Viewed `originhq.com` and `originhq.com/platform` in the same browser, with non-essential cookies declined, and read its docs and investigations through web fetch.

Everything else below comes from reading the code, and is marked as such.

## Walkthrough

### 1. Capture a full session

- **Device (code read).** The daemon's flight recorder (`crates/grdr-store-local/src/recorder.rs`) is written in exactly one place: `programs/grdr-daemon/src/receipt_audit.rs`, with kind `receipt`. Tool output, file writes, process trees and network flows are not kept locally. The default TTL is 72 h. The local history query hard-codes its own `72 * 3600` look-back (`local_dispatch.rs`), so a longer TTL would not be readable.
- **Capture levels.** There are three definitions. `capture.toml` has four levels, `RecorderCaptureLevel` has three, and `grdr` `enrol.rs::CaptureLevel` has `Metadata` and `Structural`, where `structural` is not a capture level at all.
- **Server.** Ingest stores `ActionAttempt.target` (proto data class content, argument) and `summary` (content, body) as received, and returns them to any console caller. Only the user display name is pseudonymised. The organisation capture level set in the compliance workspace is never read on ingest.

### 2. Generate and ingest a million-line session

- **Ingest path (run).** One `IngestBatch` JSON body is capped at 1 MiB, so a 5,000-step batch was refused with `400 BODY_TOO_LARGE`. Batches of 500 went through quickly: 5,000 steps took 1.0 s.
- **Bus to lake (run and code).** Each batch goes onto the SQLite bus and into the lake memtable. In `lake_ops.rs::build_record_from_payload` the whole batch becomes **one** lake record. Its session is `sess-<device>`, because a batch has no top-level `session_id`. Its lane is `decision`, its epoch is 1, and its content is empty. The bus held 11 messages (2.8 MB) whose payload keys are `device_id, attempts, receipts`.
- **Durability (run).** The bus consumer offset was committed through message 10 while the lake catalogue held 0 segments, 0 archive segments and 0 manifests, and the `blobs/` directory was empty. Flush, compaction, retention and query on the lake are `#[cfg(test)]` in the server. After a restart, everything that existed only in the lake memtable was gone.
- **The canonical model is unused.** The proto envelope and `grdr.ingest.v1alpha1.PushBatch` (lane acks, flow control) exist, but the server serves neither. Two schemas describe one event.

### 3. Storage and retention cost at that scale

Lake measurements (release build, filesystem blobs):

| Records | Append | Memory after append | Flush | Blobs | Catalogue | Bytes per record |
|---|---|---|---|---|---|---|
| 110,000 | 1.3 s | 171 MB | 5.0 s | 148 MB | 25.5 MB | about 1,350 (blobs) |
| 1,010,000 | 10.7 s | 1,524 MB | 33.2 s | 1.44 GB | 234 MB | about 1,420 (blobs) |

Causes found in the code:
- The Parquet is hand-written: PLAIN encoding, uncompressed, one row group per file, no statistics, no page index and no bloom filters. Every attribute goes into one `fields_json` column.
- The archive stores each event three times: as JSON records, plus the raw batch in base64.
- The design calls for zstd, 128k-row groups, statistics, page indexes and bloom filters through DataFusion (design 20 section 5.3).
- Retention is a `const fn` per class: 13 months, 184 days and 30 days. The compliance screen's retention setting is stored and written to the audit log, but it never reaches the lake.

### 4. Query: find a step, filter, jump, compare

| Query (after flush) | 110k rows | 1.01M rows |
|---|---|---|
| Timeline of a 500-row session | 6.1 s | **error** |
| Timeline, first 1,000 rows of the big session | 7.1 s | **error** |
| Timeline, `limit` 100,000 | 7.2 s, 361 MB memory | **error** |
| Timeline, `limit` 2,000,000 | 100,000 rows, `next_cursor = None` | **error** |
| Lookup by host observable | 4.9 s | **error** |
| Scan `tool = WebFetch` | 5.5 s | **error** |
| Scan content `contains` | 0.7 s | 4.0 s |
| Timeline answered from memtable only (before flush) | 5.9 s | 42.6 s |

At 1.01M rows, every activity-class query failed with `GRDR-LAKE-0001 Parquet codec error: PARE column chunk length out of bounds`. The writer emitted one segment per class and day with a column chunk above the reader's 64 MiB `MAX_PARE_COL_CHUNK_BYTES`. The writer accepts data that the reader rejects. The `limits.toml` budget is `timeline_p95_s = 2`; the measured timelines took 6 to 7 s at a tenth of the target scale.

The query IR has no time window. `Timeline` has no cursor, no seek and no filters, and it sorts by device first, so a session that spans two devices is not shown in time order. `Scan` decodes every segment of a class. The content key is looked up once per row.

On the server, `GetSession` returns a whole session (no paging), but only from the 500-attempt in-memory ring. A run of 5,000 steps returned 500 attempts and 3 of 25 turns. A following 600-step session removed the first session from `ListSessions` entirely. There is no search within a session, no pivot and no compare.

### 5. Visualisation

Run in the browser: the Trace view of a 450-step session rendered 450 cards and 10,162 DOM nodes. Bar offsets climbed from 0% to 72% in 9% steps and then stayed at 72%.

Read in code:
- `TraceWaterfall.tsx` renders one DOM card per attempt. Each bar is offset by `index * 9` percent, not by start time, and `receipts.find` runs inside the loop.
- The timeline and stream views render every row, with no virtualisation.
- The graph view samples down to 100 nodes (`LARGE_GRAPH_NODE_LIMIT`) or shows phase clusters.
- There is no minimap, zoom, flame view, replay or diff.

Design 27 asks for a virtualised timeline with fixed rows, virtualised tables with cursor pagination, and Playwright budgets on a 10,000-event session and a 5,000-node tree. None of that is in place.

### 6. Export and sharing for an Incident

The only exports are organisation-wide OCSF and audit JSONL. `LakeQueryIr::Export` and `export_segment_as_par1` exist, but no route calls them. There is no per-Incident or per-session trace package, no share link and no audit of who viewed a trace.

## Perspectives

| Perspective | What they need | State today | Issues |
|---|---|---|---|
| Enterprise | Retention they control; capture limits enforced; trace content behind grants; every view audited; SIEM and analysis export | Retention setting has no effect; capture level not enforced on the server; content visible to any console token; no view audit | #247, #254, #255, #259 |
| Air-gapped | Full tracing on local disk or a site S3-compatible store, no cloud; export to removable media | Lake stays in memory; object storage not wired; `ha` keeps its catalogue and bus on local SQLite | #247, #258, #257, #256 |
| Standalone developer | A local trace viewer for their own agent: CLI and local console, searchable, kept as long as they choose, with the same step detail as the server | Recorder keeps receipts only, 72 h, no viewer or CLI | #257, #263, #265 |
| Embedded / OEM | A stable, paged trace API with scoped host credentials; an embeddable, brandable trace viewer | Whole-session response, console token only, viewer tied to console routing | #261 |
| MSP | Storage and ingest usage per customer, quotas, metering for billing, provider defaults for retention and capture | Server hard-codes one organisation (`org-embedded`); no usage or quota surface | #260 |

## Competitor comparison (reference only)

| Capability | Origin HQ | LangSmith | Langfuse | Arize Phoenix | Honeycomb | Grafana Tempo / Jaeger | Perfetto | Guardrails today |
|---|---|---|---|---|---|---|---|---|
| Endpoint-observed steps linked to intent | Yes: user, agent and process chain; turns, tools, sub-agents, files, system activity | No (SDK traces) | No (SDK traces) | No (SDK traces) | No | No | No | Designed, but only decision receipts reach the server |
| Storage engine | Not public | Not public; Parquet bulk export | ClickHouse wide observations table; large payloads in S3 | SQL database with retention policies | Columnar store | Tempo: vParquet in object storage | In-memory columnar trace processor | Hand-written uncompressed Parquet; never flushed in the server |
| Large-trace handling | Not described publicly | Not described publicly | Observation-first model; table loads in tens of ms | Not described publicly | Shows 32,000 spans nearest the root, loads the rest on demand | Jaeger UI supports about 80k spans, with known freezes; Tempo limits spans per spanset | Multi-GB traces; native back end for larger ones | 500 steps per organisation; DOM per step |
| Navigation | Walk back from a signal to the turn and intent; joins across sessions sharing content | Run tree | Trace tree and timeline | Span tree | Jump to the first matching span; collapse by name or depth | TraceQL structural operators | SQL over the trace, tracks, zoom and pan | Turn scrubber only |
| Retention | Not described publicly | 14 days base, up to 180 days extended (third-party source) | TTL; policies on Enterprise self-hosted | Per project, by time or count | Plan-based | Configurable compactor | Not applicable | Constant per class; setting ignored |
| Export | Not described publicly | zstd Parquet bulk export to S3, per project and time range | API | Span dataframes | Query API | Object store blocks | Trace files | Organisation-wide OCSF and JSONL only |

What to take from them:
- **Origin.** Its main strength is joining endpoint evidence to the agent's turns and the person's intent, and its "joins" across sessions. Our session graph design (06) covers the same ground. The trace viewer and pivots issues (#251, #252) bring it into the UI.
- **Langfuse.** A wide, mostly immutable event table on a columnar store, with large payloads offloaded to blob storage. That matches design 20's lake once it uses a real Parquet engine (#246).
- **Honeycomb and Jaeger.** Cap what is drawn, load the rest on demand, and collapse by name or depth. Jaeger's freezes at 80k spans show why rendering must be windowed from the start (#251).
- **Perfetto.** A query engine behind the viewer, with the UI asking only for what is on screen. That is the model for the timeline histogram and span-tree nodes (#250).
- **LangSmith.** Columnar export per project and time window to S3-compatible storage is what customers expect from trace export (#256).

Sources:
- [Origin home](https://www.originhq.com/)
- [Origin: Why AI traces matter](https://www.originhq.com/blog/why-ai-traces-matter)
- [Origin: SACR maps endpoint observability](https://www.originhq.com/blog/sacr-maps-endpoint-observability)
- [Langfuse: ClickHouse at agent scale](https://langfuse.com/resources/engineering/clickhouse-at-agent-scale)
- [Langfuse: ClickHouse for self-hosted Langfuse](https://langfuse.com/resources/engineering/clickhouse-for-self-hosted-langfuse)
- [LangSmith bulk export](https://docs.langchain.com/langsmith/data-export)
- [LangSmith trace retention (third party)](https://opencontroller.lyzr.com/blog/langsmith-trace-retention-for-agent-audit)
- [Phoenix data retention](https://arize.com/docs/phoenix/settings/data-retention)
- [Honeycomb: common issues with data](https://docs.honeycomb.io/troubleshoot/common-issues/data-in-honeycomb)
- [Honeycomb: explore traces](https://docs.honeycomb.io/investigate/analyze/explore-traces)
- [Tempo: construct a TraceQL query](https://grafana.com/docs/tempo/latest/traceql/construct-traceql-queries/)
- [Tempo 2.3 release](https://grafana.com/blog/2023/11/01/grafana-tempo-2.3-release-faster-trace-queries-traceql-upgrades)
- [Jaeger UI issue 4189](https://github.com/jaegertracing/jaeger-ui/issues/4189)
- [Jaeger UI pull request 4190](https://github.com/jaegertracing/jaeger-ui/pull/4190)
- [Perfetto docs](https://perfetto.dev/docs/)
- [Tristan Hume on tracing tools](https://thume.ca/2023/12/02/tracing-methods/)

## Findings

Severity: **Critical** means traces are lost or unreadable. **High** means the product cannot meet the stated need at scale. **Medium** means a missing control or capability that a customer will ask for next.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | Critical | All | The lake writes segments it cannot read back at about 1M rows per class and day; every activity query then fails | #245 |
| 2 | Critical | All | The server never flushes, compacts, retains or queries the lake. The memtable grows (1.5 GB per 1M rows) and is lost on restart, and the bus offset is committed before anything is durable | #247 |
| 3 | Critical | All | Ingest maps each batch to one fake decision record (`sess-<device>`, no steps). Ingest is JSON capped at 1 MiB, and the canonical `PushBatch` is unused | #248 |
| 4 | Critical | Enterprise, MSP, standalone | Sessions come from a 500-step in-memory ring for the whole organisation: long sessions are truncated and older sessions disappear | #249 |
| 5 | High | All | The lake engine is hand-written, uncompressed Parquet with no statistics, page indexes or bloom filters, a JSON attribute column, triple-stored archive, full decode on every query and no time window. About 1.4 KB per record, and 5 to 7 s per query at 100k rows | #246 |
| 6 | High | All, OEM | The timeline query cannot page, seek or filter. It truncates silently at 100k rows, orders by device first, and has no histogram or span-tree nodes for viewers | #250 |
| 7 | High | All | The trace views are not virtualised and not on a time axis: bars are offset by index, the graph samples 100 nodes, and there is no minimap or zoom | #251 |
| 8 | High | Enterprise, SOC | No search, facets or pivots inside a session; nothing to follow a file, host, process or tool call across steps or sessions | #252 |
| 9 | Medium | Enterprise, SOC | No session compare (diff) and no replay | #253 |
| 10 | High | Enterprise, privacy | Capture levels are defined three times and disagree, and the server does not enforce the organisation's capture level or seal content on ingest | #254 |
| 11 | High | Enterprise | Trace content is visible to any console caller, with no content grant and no audit of trace views | #255 |
| 12 | Medium | Enterprise, SOC, air-gapped | No per-Incident or per-session trace export or share link | #256 |
| 13 | High | Standalone, air-gapped | No local deep trace: the recorder keeps receipts only, the look-back is hard-coded to 72 h, and there is no CLI or local viewer | #257 |
| 14 | High | Enterprise, air-gapped | Object storage is not wired: the lake is always on the local filesystem, and `ha` keeps its catalogue and bus on local SQLite | #258 |
| 15 | High | Enterprise | The retention setting on the compliance screen has no effect; the lake uses constant retention per class | #259 |
| 16 | Medium | MSP | One organisation is hard-coded in the server; there is no per-customer trace usage, quotas or metering | #260 |
| 17 | Medium | OEM | No host-facing paged trace API, no scoped host credentials and no embeddable trace viewer | #261 |
| 18 | Medium | Enterprise, all | No server-side OTel GenAI, OpenInference or OpenLLMetry trace ingest to join agent-reported spans to observed steps | #262 |
| 19 | Critical | All | Steps carry only a target string and a one-line summary: no prompt, model reply, tool input or result, command output, exit code, file diff, tokens or cost are captured, so no view can drill down | #263 |
| 20 | High | All | Nowhere to store large step payloads (million-line logs, big diffs) apart from rows, and no ranged read of them | #264 |
| 21 | High | Enterprise, SOC, standalone | No step inspector: prompt and reply, tool I/O, log viewer, diff viewer and per-step cost do not exist in the UI | #265 |
| 22 | High | Enterprise, SOC | No session activity map (lanes by activity kind on a turn or time axis, changed, consulted and errored marks, playhead, jump-to-error) like Origin's trace overview | #266 |
| 23 | High | Enterprise, SOC | No cross-session joins, handoff lanes or walk-back from a Finding to its source turn and prompt | #267 |
| 24 | High | All | A step that arrives without a stated origin defaults to "observed" (`ProvenanceSource` `#[default] Observed`) and shows as "Observed OS" | #285 |

Suggested order: #245, #247, #248 and #249 make traces durable and complete. #263 and #264 capture and keep the full step data. #246 and #250 make it fast enough to read. #265, #266 and #251 give the drill-down views, and #252 and #267 connect steps and sessions. The rest add the controls each customer type will ask for.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section with its functional requirements, design parameters and design matrix. The cross-cutting cases:

**Hard-coded or compile-time-only behaviour that should be data on a general mechanism**

| What | Where | Should be | Issue |
|---|---|---|---|
| Harness detection and action classification by matching names such as `UserPromptSubmit`, `beforeShellExecution` and `write_to_file`: Claude-, Cursor- and Gemini-specific code | `programs/grdr-hook/src/dialect.rs` (`infer_dialect`, `classify_action`) | Agent catalogue entries declaring hook events, payload paths, transcript format | #263 |
| History depth `MAX_RETAINED_EVENTS = 500` | `programs/grdr-server/src/store/mod.rs` | Retention policy and lake | #249 |
| Retention days per class as a `const fn` | `crates/grdr-ports/src/events.rs` | Per-organisation policy bounded by `limits.toml` | #259 |
| Tenancy `EMBEDDED_ORG_ID = "org-embedded"` | `programs/grdr-server/src/store/persistence.rs` | Caller's `TenantCtx` | #260 |
| Lake lane `decision`, epoch 1, partition 0 for every batch | `programs/grdr-server/src/store/lake_ops.rs` | Envelope fields | #248 |
| Blob adapter fixed to `FilesystemBlobStore`; `ha` bus and catalogue fixed to SQLite | `programs/grdr-server/src/store/persistence.rs` | Adapter chosen from configuration | #258 |
| Lake column list `LAKE_COLUMNS` | `crates/grdr-lake/src/parquet_schema.rs` | Generated from the field registry | #246 |
| Local look-back `72 * 3600` | `programs/grdr-daemon/src/local_dispatch.rs` | Retention setting | #257 |
| Graph node cap 100 and bar offset `index * 9` | `web/apps/console/src/pages/SessionsPage.tsx`, `TraceWaterfall.tsx` | Windowed rendering on a time axis | #251 |
| Provenance default `Observed` | `crates/grdr-model/src/policy.rs` | Assigned from evidence | #285 |
| Activity lanes, step-kind tabs, error heuristics, join kinds, pivot targets | new UI | Registries and data files, not component code | #266, #265, #267, #252 |

**Duplicated sources of truth**
- Capture levels are defined three times (`capture.toml`, `RecorderCaptureLevel`, `enrol::CaptureLevel`), plus an unenforced compliance setting (#254).
- Two event schemas: `ActionAttempt` over JSON `IngestBatch`, and the canonical envelope over `PushBatch` (#248).
- Two retention rules: the lake constants and the compliance policy (#259).
- Two query surfaces: the in-memory `SampleQuery` and the lake `Hunt`/`Scan` (#252).
- The content-visibility answer differs by path: `allow_content_grant` is hard-coded `false` on one, and nothing is checked on another (#255).
- Writer and reader segment bounds are different constants (#245).
- Session read models are recomputed from a vector while a `session_summary` table exists unused (#249).
- The recorder TTL and the daemon look-back are separate constants (#257).

**Coupled designs**
- Ingest, bus commit and lake append share one handler, with the bus commit before durability (#247).
- Session list, detail and Incidents all depend on one in-memory vector (#249).
- Trace views couple whole-session loading to whole-session rendering (#251).
- Content storage is coupled to the lake row format (#264).
- The trace viewer is coupled to console routing (#261).
- Evidence trust is coupled to payload completeness through a serde default (#285).

### Out of scope, noted for other audits

- The server ships a `--demo-seed` flag with `demo.rs` and `demo_devices.rs` that fill synthetic sessions into the production binary. The onboarding audit (#213) owns that question; the mandate's "no demo" rule applies.
- The lake KEK is a plaintext file (`lake.kek`) next to the data in `embedded` and `ha`. Key custody is owned by the identity and tenancy audit (#220) and the existing KMS issue (#143).
