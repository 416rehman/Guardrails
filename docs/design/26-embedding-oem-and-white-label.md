# 26. Embedding, OEM and white-label

_Status: draft 5 against spine version 4, rulings R-01 to R-71, the owner's answers (`_review/02-owner-answers.md`), the owner's kit instructions (`_review/04-owner-kit-instructions.md`), and [ADR-0058](../decisions/ADR-0058-telemetry-kit-boundary.md) (telemetry kit boundary replacing the dropped embedded engine of ADR-0054). Date: 2026-12-07. Owning squad: `ecosystem` (SQ-15, `team/02` section 4) for `docs/spec/telemetry-kit/`, `sdk/conformance/`, bindings, L0 delivery, the content relay, and L4/L6; `core` and `endpoint` co-own the collection crates (`grdr-kit-schema`, `grdr-discover`, `grdr-session-join`, `grdr-hook-capture`, `grdr-mcp-relay`, `grdr-sensor-host`, `grdr-kit`, `grdr-kit-service`, `grdr-kit-hook`, `grdr-kit-mcp`), with `grdr-kit` C ABI `unsafe`, `grdr-kit-service` IPC peer authentication, and `grdr-kit-hook` local endpoint enforcement under D-63 trust-core review. Spec path decision: `docs/spec/host-contract/` is replaced by [`docs/spec/telemetry-kit/`](../spec/telemetry-kit/README.md). Read with: `00-decisions.md` (D-05, D-18, D-24, D-25, D-41, D-60, D-63, D-66, D-71, D-72, D-04, D-14, D-37, D-58); 03 (layers, `[kit]` closure rule, stability classes); 04 (telemetry kit profile `grdr.kit.v1alpha1`, mappings, L1 feed formats); 05 (discovery, signed declarations); 06 (session correlation); 07 (hook broker); 09 (macOS tiers); 11 (peer authentication); 21 (branding profile, provisioning API); 22 (pack format, trust roots); 24 (kit packaging, SBOM, release registries); 25 (export destinations); 35 (security process); 36 (prices and legal terms); 30 (governance)._

## Summary

This document specifies how another vendor's EDR, XDR, gateway, SIEM or MDR takes Guardrails ADR without the whole platform, from compiled content and an agent telemetry kit up to a rebuilt product under its own name. The options of D-41 are independent; a partner can take one, several or all.

Key choices:

1. **Output-only telemetry kit (L3).** Vendors get an agent telemetry kit (`grdr-kit`) that watches AI coding agents on the endpoint and hands the vendor typed events (`AgentDetected`, `AgentRemoved`, `SessionStarted`, `SessionEnded`, `PromptSubmitted`, `ToolCall`, `McpCall`, `FileAccess`, `SecretAccess`, `NetworkEgress`, and `KitHealth`). It evaluates no policy, emits no verdicts or findings, and performs no blocking; vendors map and act on the events in their own product (`ADR-0058`).
2. **Verdict-free schema with shared detail reuse.** Events travel in the separate protobuf package `grdr.kit.v1alpha1`, whose `KitEnvelope` omits tenant, lane, epoch, integrity-chain, attribution-grade and decision fields while reusing `grdr.event` detail messages (`ExecAction`, `FileAction`, `McpAction`, `CredAction`, `NetAction`, `Source`) and `grdr.common` enums and options (`grdr.event.v1alpha1.Action` is never embedded, and `grdr.decision`, `grdr.finding` and `grdr.assurance` are never imported).
3. **In-process C library (`libgrdr_kit`), out-of-process service (`grdr-kit-service`), and generated bindings.** Vendors integrate either by linking `libgrdr_kit` (`cdylib` or `staticlib`, generated `contracts/abi/grdr_kit.h`) or connecting out of process to `grdr-kit-service` over an OS peer-authenticated named pipe or Unix socket (`docs/spec/telemetry-kit/`). Both modes run the same runtime and emit identical protobuf (default), ProtoJSON, or data-driven OCSF 1.9/1.3 frames. Rust, Go, and .NET bindings generate from `contracts/abi/grdr_kit.abi.json` and `grdr.kit.v1alpha1`.
4. **Privacy defaults (`P8`), data-driven closure, and pass-through hooks.** Every event passes one shared capture filter (`grdr-model`) driven by `crates/grdr-schema/capture.toml` (`default = "metadata"`, withholding prompt and argument text) using vendor-supplied keys for pseudonyms and digests (domain-prefixed plain SHA-256 for MCP `server_id` when no organisation key exists). `grdr-kit-hook` captures hook payloads locally and always answers the agent with its native "no opinion" response. The forbidden-crate list `[kit]` in `contracts/architecture.toml` replaces `ffi_crates`, and static kit libraries link no `aws-lc` symbols.
5. **Foreign telemetry maps through the core's one mapper**, so mapping fixes ship as content (`crates/grdr-schema/mappings/`).
6. **The partner owns its content channel** through `grdr content relay` (for L0/L5/L6): verify, test against partner deployments, re-sign, ring. No trust root or call to Loonaro is embedded (D-60).
7. **Wire stays, surface changes.** A rebuild renames what people and the OS see and keeps every wire, ABI and Cedar identifier (D-66). `grdr` is the working namespace; if the registry and trademark search that D-66 requires changes it, every identifier here changes once, before the first release, and never after.
8. **L0, L1 and the L3 telemetry kit need no partner to build or ship**; open source bindings (`crates.io`, Go module proxy, NuGet `0.x`) and signed platform packages publish per target without waiting on an MVI partner (`D-41`).
9. **Marks state option and conformance status and belong to the project** (D-03).
10. **We sell services, never the code** (D-04, P11).
11. **A white-label build swaps the whole brand manifest**, and no program holds a domain, host, URL, address or name of any brand (section 9, owner instruction 26).

## Requirements

| # | Requirement | Trace |
|---|---|---|
| R1 | Options from content-only and agent telemetry to rebuilt product, each usable alone | Owner's request; D-41; brief 27 |
| R2 | Telemetry kit links no daemon, server, store, uplink, bus, broker, sandbox engine, or `grdr-core`, carries permissive licences only, and leaks zero `aws-lc` symbols into static links | `ADR-0058`; `contracts/architecture.toml [kit]`; D-02 |
| R3 | Verdict-free `grdr.kit.v1alpha1` schema (protobuf default, JSON and data-driven OCSF opt-in), identical events across C, Rust, Go and .NET in both in-process and service modes; `schema_rev` and `buf breaking` enforced | D-05; D-71; `ADR-0058` |
| R4 | No panic or callback unwind aborts the host (`catch_unwind` at ABI); bounded subscriber queues drop oldest on back-pressure and emit counted `KitHealth` gap events; `grdr_kit_stop` inside callback never deadlocks | P9; `docs/spec/telemetry-kit/c-abi.md` |
| R5 | Native hook observation (`grdr-kit-hook`) returns the agent's native "no opinion" answer without delaying or blocking; vendor agents/tool servers arrive via signed `AgentDeclaration` in config; macOS uses tier-1 sources plus vendor ES input hook | D-14; D-18; P14; `#386` |
| R6 | Kit ships no verdicts, policy, floors, content packs, rule updates, or network uplinks; local service uses deny-by-default peer auth and server verification (`docs/spec/telemetry-kit/stream.md`) | `ADR-0058`; D-60; TM-4 |
| R7 | Partners re-host, re-sign, overlay, ring, restrict to official content, run offline (L0, L5, L6) | D-60; l08 F3; P7 |
| R8 | No call to Loonaro, no embedded trust root, no brand string, host or address compiled in | D-60; D-66; TB-12; owner instruction 26 |
| R9 | White-label covers theme, domains, mail, provider tier, desktop and OS identity | D-41; l08 F10; brief 13 |
| R10 | Conformance kits (golden vectors, per-agent catalogue checks, 3-OS e2e, provider kit), an id registry, marks gated on passing | D-60; briefs 27, 28 |
| R11 | LTS lines, packs for every supported line, pre-disclosure, compliance pack | D-58; D-62; D-46; l08 F5 |
| R12 | Stability classes; nothing stable before one external pilot completes | D-60; `surfaces.toml` |
| R13 | The privacy floor holds in every kit, embedded and white-label build | D-51; P8 |
| R14 | Permissive-only licence closure with SBOM and provenance | D-02; briefs 10, 28 |

## Design

### 1. The options in detail

| Option | What ships | Interface | Partner work | Limits | Precedent | Requires |
|---|---|---|---|---|---|---|
| L0 Content | Detections and catalogue matches compiled to KQL, LogScale, EQL, XQL, SPL and generic Sigma (13 section 16); Apache-2.0, no attribution duty | One signed archive per backend with a coverage manifest (13) | Import and tune | Post hoc; EDR telemetry has no tool call, session or prompt (brief 27) | ModSecurity CRS, Sigma, Avira and Bitdefender feeds | Content packs and 13's L0 build; no partner |
| L1 Local feed | Our sensor writes Windows Event Log, journald, unified log, JSON lines, OTLP (formats owned by 04 section 15) | Stable event ids and channel names; `feed_seq` and gap records | Point the partner's collector at the channel | No blocking; metadata by default | LogScale Collector sources (no ETW), Elastic ETW input (brief 27, verified) | Our sensor; no partner |
| L2 Broker | `grdr-broker` library and `spec/hook-broker/`; the partner builds and signs its own shim and may run our engine as one provider | `grdr.provider.v1alpha1` (07) | Build and sign a shim; register providers | Hooks are requests (P1); opens to third parties only if native merging proves insufficient (D-41; c6 spike 1) | AMSI; Copilot Studio threat-detection webhook (preview); Claude Code's parallel hooks with deny over defer over ask over allow | Hook broker specification; a host vendor; for third-party registration, c6 spike 1 showing native merging insufficient |
| L3 Telemetry kit | Agent telemetry library (`libgrdr_kit` + `grdr_kit.h`), `grdr-kit-service`, `grdr-kit-hook`, `grdr-kit-mcp`, OCSF mapping data, Rust/Go/.NET bindings (`0.x`) | Sections 2 to 4 and `docs/spec/telemetry-kit/` (`grdr.kit.v1alpha1`, C ABI, local stream) | Subscribe in process (`grdr_kit_start`) or out of process (`grdr_kit_connect`), configure capture level and pseudonym key, pass optional signed `AgentDeclaration` or macOS ES events, map/store/act on events in vendor product | Observe-only: zero verdicts, policy, blocking, content updates, or network uplink; macOS ships tier-1 sources and documents vendor ES input (`D-18`) | OpenTelemetry collector SDKs, osquery/Santa telemetry feeds | Kit crates, schema and conformance suites; no MVI partner gate |
| L4 Cloud connector | `grdr-server` over the partner's lake; response through its API | Section 7 | Credentials and scopes per vendor | Cannot block; AL1 at most (D-13) | Elastic third-party response actions; Falcon Foundry apps | Server; host contract; an embedding partner (D-41) |
| L5 Full platform | Our sensors, gateway and server beside the partner's EDR, in the targeted install (D-23) | The platform | Deployment only | Coexistence pack and ceiling matrix apply | Palo Alto Cortex Targeted Sensor beside third-party EDRs (h03, verified) | Self-hosted server; the targeted install (01, D-23); as a partner offering, an embedding partner (D-41) |
| L6 Co-brand | Branding profile on a parent provider, provider or organisation (21 section 16) | Provisioning API, `grdr.brand.v1alpha1` | Configuration only | Binaries and OS identity stay ours and are disclosed | Avira "White Label", Bitdefender OEM | Provider tier (D-35); an embedding partner |
| L6 Rebuilt | Source, brand manifest, `dist.toml`; the partner signs, operates its own roots and cells | Section 9 | Brand manifest and distribution build, plus the partner's own Apple and Microsoft identities | Partner's Endpoint Security entitlement and Windows signing are its own | OTel Collector Builder distributions | Brand manifest (D-66); an embedding partner |

Partner work is measured in the first pilot and published.

**L0 delivery.** 13 section 16 builds the L0 packs (`grdr.l0`, the backends, executed or syntax-checked labels, the OCSF pipeline); this document delivers them to partners, the console download and the relay. One requirement on 13's KQL output: Defender custom detections take automated device actions only when the rule uses Defender data and returns `DeviceId`, so KQL rules meant to isolate or restrict join Defender tables on `DeviceId` (brief 27, verified).

### 2. Telemetry kit architecture, event package, and privacy boundary

**Boundary (`ADR-0058`).** The kit collects local AI-agent activity across discovery, hooks, opt-in stdio MCP relay, and OS sensors in observe mode, normalises and correlates each observation, applies the P8 capture filter, and delivers typed `grdr.kit.v1alpha1` events. Everything else stays out of the kit: policy evaluation, Cedar, floor tables, verdicts, findings, assurance computation, content pack loading, rule updates, offline spools, and any network uplink.

**Decoupled collection stack and `[kit]` closure rule.** Collection is factored into standalone crates with zero dependency on `grdr-core` or server/daemon internals:

- `grdr-kit-schema` (Layer 0): prost types, ProtoJSON codecs, and descriptor parity tests for `grdr.kit.v1alpha1` (mirrors needed `grdr.common` and `grdr.event` detail messages without importing `grdr-proto` engine IPC types).
- `grdr-schema::mapping` (Layer 0): shared serde loader and dotted-path mapper reading `crates/grdr-schema/mappings/<dialect>/<version>.yaml` (`grdr.export-mapping.v2`), shared by the kit (`OCSF` opt-in encoding) and `grdr-export` without pulling `grdr-egress` or sinks.
- `grdr-discover` (Layer 1): sans-IO 4-pass agent discovery (`discover::{identity, behavior}`) and strict YAML parser (`yaml`), split out of `grdr-core`; `grdr-agents` isolates its single `grdr_core::analyze` call behind a default-on `content-scan` feature so `--no-default-features` excludes `grdr-core`.
- `grdr-session-join` (Layer 1): rule-free process/hook/session correlation (`join`, `k_join`, `hops`, `reconcile`, lineage depth, `format_session_pseudonym_sp`), returning explicit `Undetermined` on uncorroborated shared hosts (`D-25`); all policy taint/denial/ceiling overlays stay in `grdr-core::session`.
- `grdr-model::capture_filter` (Layer 1): single two-stage P8 filter (`capture` stage pseudonymisation/redaction + `class` filter stage writing `withheld_classes` and `withheld_fields`) driven by `crates/grdr-schema/capture.toml` and `grdr_schema::registry`.
- `grdr-hook-capture` (Layer 2): bounded stdin parser and catalogue-driven classifier (`SessionStarted`, `SessionEnded`, `PromptSubmitted`, `ToolCall`, `Other`) returning the agent's native `observe_response`, independent of `grdr-wire` verdicts. `PromptSubmitted` keeps the prompt text only in its `prompt` field (byte length and digest beside it, plus the bounded `raw_payload`), the one place the `grdr-model` capture filter redacts it; `Other` is every named event no tool list, declared tool event or phase prefix names, and keeps the tool fields so the deciding hook can still send it for a verdict without telemetry reporting a second tool call.
- `grdr-mcp-relay` (Layer 2): pass-through stdio/HTTP MCP relay emitting `McpObservedCall` (server id, `McpMethod`, tool name, `canonical_tool_digest`) without policy hooks or stored tool arguments.
- `grdr-sensor-host` (Layer 3): per-OS sensor composer taking `SensorHostConfig` as data with `SensorMode::Observe` (forbids starting fanotify holds or DNS interposers by type) vs `SensorMode::Mediate` (daemon only).

To guarantee no daemon, backend, or decision code accidentally enters a kit build, `contracts/architecture.toml` replaces `ffi_crates` with a `[kit]` table (`roots = ["grdr-kit"]` and `forbidden = [...]` covering `grdr-daemon`, `grdr-server`, `grdr-uplink`, `grdr-store-local`, `grdr-rel-*`, `grdr-lake`, `grdr-bus-*`, `grdr-saas`, `grdr-jobs`, `grdr-integrations`, `grdr-broker`, `grdr-sandbox-engine`, and `grdr-core`). `scripts/check-architecture.mjs` walks normal dependencies from each root and fails on any path reaching a forbidden crate (`--self-test` includes a negative edge fixture). `security/deny.embedded.toml` is run explicitly against `crates/grdr-kit/Cargo.toml` in CI to enforce permissive-only licences.

**Pure-Rust hashing and zero `aws-lc` symbols.** Static library consumers (`libgrdr_kit.a` / `grdr_kit.lib`) link into security agents that frequently embed their own TLS or crypto stack. The kit closure therefore ships **no `aws-lc` (`aws-lc-rs` or `aws-lc-sys`) symbols** in static links: SHA-256 and HMAC-SHA256 inside the kit path use pure Rust only, and the release exported-symbol gate verifies that `libgrdr_kit` exports only `grdr_kit_*` ABI functions.

**Event schema (`grdr.kit.v1alpha1`, `contracts/proto/grdr/kit/v1alpha1/`).**

- **Envelope (`KitEnvelope`):** `event_id`, `schema_rev`, `kit_version`, `host_pseudonym`, `observed_time`, `monotonic_ns`, per-stream `seq` (gaps reported visibly via `KitHealth`), `grdr.event.v1alpha1.Source`, `grdr.common.v1alpha1.CaptureLevel`, and `grdr.common.v1alpha1.Redaction`. It contains **no** `organisation_id`, `lane`, `epoch`, `Integrity` hash chain, attribution grade, or `decision_id`.
- **Identity (`KitIdentity`):** carried on every event: `agent_type_id`, `agent_instance_id`, `session_stack[]` (root to leaf), `tool_call_id`, `pid`, `parent_pid`, `grdr.common.v1alpha1.ExecutableRef`, and `user_pseudonym`.
- **Event payload oneof:**
  - `AgentDetected`, `AgentRemoved` (with typed removal-reason enum with `wire_name`s);
  - `SessionStarted`, `SessionEnded` (with typed end-reason enum with `wire_name`s);
  - `PromptSubmitted` (keyed digest, byte size, model, token counts, optional prompt text classed `DATA_CLASS_CONTENT` / `CONTENT_KIND_BODY`);
  - `ToolCall` (pre/post phase, tool name, reused `ExecAction`);
  - `McpCall` (reused `McpAction`, `observed_by`, `manifest_seen`, argument count/key names structural, withheld arguments by default);
  - `FileAccess` (reused `FileAction`);
  - `SecretAccess` (locator `id`, `credential_class`, `store_kind`, reused `CredAction`; secret file bytes are never read or emitted);
  - `NetworkEgress` (reused `NetAction`);
  - `KitHealth` (source availability gaps, missing privileges/entitlements/tiers, and per-subscriber overflow `drop_count`, `first_dropped_seq`, `last_dropped_seq`).
- **Detail reuse and verdict isolation:** Payloads import and reuse `grdr.common` enums/options (`DataClass`, `ContentKind`, `CaptureLevel`, `Redaction`, `ExecutableRef`) and `grdr.event.v1alpha1` detail messages (`ExecAction`, `FileAction`, `McpAction`, `CredAction`, `NetAction`, `Source`). They **never** embed `grdr.event.v1alpha1.Action` (which carries `decision_id`) and **never** import `grdr.decision`, `grdr.finding`, or `grdr.assurance`, enforced by a descriptor reachability test in `grdr-kit-schema`.

**Privacy (`P8`) and vendor keys.** Every field in `grdr.kit.v1alpha1` carries `data_class` (`content` fields carry `content_kind`). Before entering any subscriber queue, every event traverses the shared two-stage capture filter in `grdr-model` (`default = "metadata"` from `crates/grdr-schema/capture.toml`):

- At `metadata`, all `content.argument` (command lines, raw paths, URLs, MCP arguments) and `content.body` (prompts, model output, file content, diffs) fields are **withheld**; `KitEnvelope.redaction` records `capture_level`, `withheld_classes`, and `withheld_fields` (`P9`).
- `identifier` fields and digests use `HMAC-SHA256` keyed by a vendor-supplied `pseudonym_key` and `digest_key` in `KitConfig` (missing or empty keys fail closed at start; no built-in fallback key).
- Because kit devices have no Guardrails `organisation_id` key, MCP `server_id` digests (04 section 3) use a published domain-prefixed plain SHA-256 over the exact `04` section 3 inputs (stdio: package identity + canonical launch command; HTTP: origin + declared registry name).

### 3. In-process C library, language bindings, and out-of-process service

Vendors consume the kit either in-process via `libgrdr_kit` (`cdylib` or `staticlib`) or out-of-process via `grdr-kit-service`. Both modes expose the same `grdr_kit_handle` subscription and lifecycle model specified in [`docs/spec/telemetry-kit/c-abi.md`](../spec/telemetry-kit/c-abi.md) and [`docs/spec/telemetry-kit/stream.md`](../spec/telemetry-kit/stream.md).

**C ABI (`contracts/abi/grdr_kit.h`, crate `grdr-kit`).** Generated and drift-checked by `crates/grdr-kit/tests/abi.rs` via `grdr-cabi-testkit` (zero hand-written `.h` or `.c` files, `D-72`, `ADR-0034`):

| Function | Contract |
|---|---|
| `uint32_t grdr_kit_abi_version(void)` | Returns packed `(major << 16) \| minor` (`0x0000_0001` initially) |
| `const char *grdr_kit_version(void)` | Static NUL-terminated UTF-8 SemVer string (`"0.x.y"`), never freed by caller |
| `grdr_kit_status grdr_kit_start(const uint8_t *config_ptr, size_t config_len, grdr_kit_encoding encoding, uint32_t expected_abi, grdr_kit_handle **out_handle)` | Validates `expected_abi` (`GRDR_KIT_E_ABI` on incompatible major or higher minor) and `kit.max_config_bytes`, decodes `KitConfig`, starts configured local collectors, and writes `*out_handle` |
| `grdr_kit_status grdr_kit_connect(const char *endpoint, const uint8_t *config_ptr, size_t config_len, grdr_kit_encoding encoding, uint32_t expected_abi, grdr_kit_handle **out_handle)` | Opens local pipe/Unix socket (`endpoint == NULL` resolves `EndpointServiceKind::Kit`), verifies server peer identity (`verify_server_peer`), runs `KitHello` + `KitSubscribe`, and returns `*out_handle` |
| `grdr_kit_status grdr_kit_subscribe(grdr_kit_handle *handle, grdr_kit_event_cb callback, void *user_data)` | Registers one callback `(user_data, event_ptr, event_len) -> void` and starts delivery; second subscribe returns `GRDR_KIT_E_STATE` without replacement |
| `grdr_kit_status grdr_kit_stop(grdr_kit_handle *handle)` | Halts collection/stream, waits for any active callback to return, frees `handle`; double stop or stop-from-inside-callback returns `GRDR_KIT_E_STATE` (no deadlock) |
| `grdr_kit_status grdr_kit_last_error(char *buf, size_t buf_len, size_t *out_len)` | Thread-local `LogSafe` UTF-8 error text copied into caller buffer (no heap allocation crosses boundary; no content echoed) |

**Threading, memory, reentrancy, back-pressure, and error model (`status-codes.toml`):**

- **Single-threaded serial callback delivery:** One kit-owned delivery thread per handle delivers events strictly in sequence order; borrowed `(event_ptr, event_len)` slices are valid only until `callback` returns.
- **Panic isolation & bounds:** Every export and callback invocation is wrapped in `catch_unwind` (recording `GRDR_KIT_E_CALLBACK` / `GRDR_KIT_E_INTERNAL` without aborting the host). Slice bounds (`config_len <= kit.max_config_bytes`) run before `slice::from_raw_parts`. All queue, subscriber, and frame caps live in `contracts/limits.toml` `[kit]`.
- **Bounded back-pressure:** Per-subscriber bounded rings drop oldest events on overflow and emit counted `KitHealth` gap records (`drop_count`, `first_dropped_seq`, `last_dropped_seq`), never stalling OS collection or sibling subscribers.
- **Status codes (`docs/spec/telemetry-kit/status-codes.toml`):** Numeric `grdr_kit_status` values (`GRDR_KIT_OK = 0`, `GRDR_KIT_E_ARG = 1`, `GRDR_KIT_E_ABI = 2`, `GRDR_KIT_E_DECODE = 3`, `GRDR_KIT_E_STATE = 4`, `GRDR_KIT_E_RESOURCE = 5`, `GRDR_KIT_E_VERSION = 6`, `GRDR_KIT_E_AUTH = 7`, `GRDR_KIT_E_CONNECT = 8`, `GRDR_KIT_E_CONFIG = 9`, `GRDR_KIT_E_CALLBACK = 10`, `GRDR_KIT_E_INTERNAL = 11`) are data, never reused on retirement.

**Encodings.** `GRDR_KIT_ENCODING_PROTOBUF` (`0`, default) emits canonical `grdr.kit.v1alpha1.KitEvent` wire bytes; `GRDR_KIT_ENCODING_JSON` (`1`) emits UTF-8 ProtoJSON (`wire_name` enums, RFC 3339 timestamps); `GRDR_KIT_ENCODING_OCSF_1_9` (`2`) and `GRDR_KIT_ENCODING_OCSF_1_3` (`3`) emit data-mapped OCSF JSON (`crates/grdr-schema/mappings/`, omitting verdict objects). All encodings render strictly from the post-filter event.

**Out-of-process service (`programs/grdr-kit-service`, [`docs/spec/telemetry-kit/stream.md`](../spec/telemetry-kit/stream.md)).** Runs as a low-privilege OS service (systemd `.service`/`.socket`, launchd `.plist`, Windows Service SID) with zero network sockets, exposing a Windows named pipe (explicit SDDL from `allowed_principals`) or Unix domain socket (`0660`). Connections pass `grdr-peer-os` allow-lists (`allowed_principals` is deny-by-default when empty, optional `require_signed_client` Authenticode / Team ID + signing ID / exe path + SHA-256) and `verify_server_peer` on `grdr_kit_connect` (`ARCH-025`, `TM-4`). Over `grdr-wire` credit-flow framing (`max_frame_bytes`), `KitHello` negotiates ABI and `schema_rev` (`D-71`), `KitSubscribe` enforces that requested capture levels can only narrow (never exceed) the service config (`P8`), and `KitEvent` / `KitHealth` stream the exact bytes produced by the in-process callback.

**Bindings.** Rust (`grdr-kit` crate), C (`contracts/abi/grdr_kit.h`), Go (`github.com/416rehman/Guardrails/sdk/go/grdr-kit` with generated cgo + `CGO_ENABLED=0` Connect mode), and .NET (`Grdr.Kit` NuGet package with `[LibraryImport]` / `[UnmanagedCallersOnly]`, RID `runtimes/<rid>/native/` layout, and `Kit.Connect`). `sdk/tools/kit-model.mjs` reads `contracts/abi/grdr_kit.abi.json` and pinned `buf` generators render `grdr.kit.v1alpha1` types with `--check` drift gates in CI. Python bindings stay optional for later demand.

**Versioning and stability (`D-60`, `D-71`).** Independent numbers: crate SemVer (`0.x` experimental), C ABI `(major << 16) | minor` (`expected_abi` checked at `start`/`connect` and `KitHello`), and `grdr.kit.v1alpha1` `schema_rev` gated by `buf breaking` (`FILE` rule) and `contracts/surfaces.toml`. All kit crates, C ABI, `grdr.kit.v1alpha1`, Go module, NuGet package, and `docs/spec/telemetry-kit/` start `experimental` (`0.x`) until an external pilot completes (`D-60`; 03 section 7).

```mermaid
flowchart LR
  Agents["AI coding agents & OS activity"] -->|"hooks (native stdin)"| KH["grdr-kit-hook (no opinion exit 0)"]
  Agents -->|"stdio MCP JSON-RPC (opt-in)"| KM["grdr-kit-mcp (pass-through relay)"]
  OS["OS sensors (Observe) / Vendor ES hook (macOS)"] -->|"ActionAttempt"| KIT
  KH -->|"peer-checked local IPC"| KIT["grdr-kit core (discover, join, capture filter [metadata])"]
  KM -->|"McpObservedCall + SHA-256 server_id"| KIT
  KIT -->|"in-process callback (libgrdr_kit)"| V["Vendor EDR / XDR / SIEM"]
  KIT -->|"local pipe/socket (grdr-kit-service + KitHello/KitEvent)"| V
```

### 4. Event sources, hooks, MCP relay, and vendor declarations

- **Hook capture (`programs/grdr-kit-hook`).** Installed per catalogued agent via `install_hook_with_catalogue` and the reversible install journal (never touching sibling vendor hooks or `grdr-hook`). Reads stdin via `grdr-hook-capture` under `[endpoint.ipc] max_frame_bytes` and `json_max_depth`, connects to `grdr-kit`'s owner-only local endpoint (verified by `grdr-peer-os` UID/SID + executable check), sends the observation bounded by `kit.kit_hook_send_timeout_ms`, and **always** returns the agent's catalogue `observe_response` and exit `0`, writing nothing to disk or stderr on error or timeout.
- **MCP observation (`grdr-kit-mcp`).** Wraps `grdr-mcp-relay` in observe-only pass-through mode behind `mcp_relay.enabled` (`false` by default; reversible via install journal), deduplicating overlapping hook + relay calls within `kit.mcp_dedupe_window_ms` (`contracts/limits.toml`), computing domain-prefixed SHA-256 `server_id` and `canonical_tool_digest` when `tools/list` was observed.
- **OS sensors & `SecretAccess`.** `grdr-sensor-host` in `SensorMode::Observe` feeds the stateless `ActionAttempt`-to-KitEvent normaliser (`FileAccess`, `NetworkEgress`), matching `packs/credential-locator/lists/locators.yaml` into `SecretAccess` without reading secret file bytes, and correlating through `grdr-session-join` (`Undetermined` on uncorroborated shared hosts). Missing privileges or unavailable OS sources emit `KitHealth`.
- **macOS (`D-18`, 09).** Apple binds Endpoint Security and Network Extension entitlements to the signing Team ID and bundle id of a system extension, so third-party vendors cannot run Loonaro's signed extension. The kit therefore runs macOS tier-1 sources (`MacOsTier1EventSource`, process probes, FSEvents, `grdr-kit-hook`), reports unavailable tiers via `KitHealth`, and provides a declared input hook (`Kit::ingest_macos_es_event` / [`c-abi.md` section 6](../spec/telemetry-kit/c-abi.md#6-macos-vendor-endpoint-security-input)) for EDR vendors with their own ES entitlement.
- **Vendor-added agents and tool servers (`#386`, `#329`).** Vendors supply a signed `AgentDeclaration` file in `KitConfig` so proprietary or in-house agents and MCP servers produce typed events and hook capture with zero code changes (`P14`).

### 5. Consuming kit events and the broker option

**Telemetry kit consumption (L3).** Events arrive encoded cleanly as `grdr.kit.v1alpha1.KitEvent` bytes, ProtoJSON objects, or mapped OCSF 1.9/1.3 JSON objects (`crates/grdr-schema/mappings/`). Vendors map identity (`agent_type_id`, `agent_instance_id`, `session_stack`, `pid`, `ExecutableRef`, `user_pseudonym`, `server_id`) directly into their native telemetry pipeline, detection engine, alert queue, or SOAR. Because the kit holds no policy and emits no verdict, any decision to block, prompt, or isolate belongs strictly to the vendor's product.

**The broker's provider interface, from the partner's side (L2).** 07 owns the protocol; third-party registration requires c6 spike 1 to show native hook merging insufficient (D-41). A partner has two routes. *Behind our broker:* implement `grdr.provider.v1alpha1.VerdictProvider`, connect to the daemon's provider endpoint, and ship a registration file for `providers.d/` signed by the deployment root, naming a registered reverse-DNS id, peer identity, action classes, capture level (metadata by default), deadline (150 ms default, 1,000 ms maximum), `on_failure` per class (`ignore` by default, `deny` or `step_up`), `step_up_min_grade`, any `may_modify` classes, and reason codes from the registry range. Registering, or raising a provider's capture level, is a widening operation (D-31). You see a request only if the built-in engine did not already deny. You may object (DENY or STEP_UP); you may MODIFY only in a class where you are the single `may_modify` provider, and the engine re-evaluates the rewrite; your allow overrides nothing. Your STEP_UP is approved and granted under the rule id `provider/<id>/<reason code>`. Five consecutive failures, or more than 5% in five minutes, suspend you with backoff and raise Degraded and a coverage-gap finding. *Hosting the broker:* link `grdr-broker` into your own shim, sign it, own registration and the trust root, and take dialect tables and signed agent manifests from our adapter packs through your relay. Either route passes the provider kit.

### 6. The content channel for partners

**Relay.** `grdr content relay` (part of the `grdr` CLI, runnable in the partner's CI for L0, L5, and L6 deployments):

1. Pull from the project repository or a mirror; verify TUF metadata and each pack's DSSE envelope against the project root (22).
2. Validate every pack against each target release line named in `relay.toml` using the production interpreter of those builds (P7). Unknown constructs are skipped and listed; a malformed pack is quarantined, never forwarded.
3. Apply partner tests (`relay.toml` names the partner's corpus and scenario pack); a failure holds that pack.
4. Re-sign: add the partner's signature to the DSSE envelope, keeping the upstream signature for provenance, and publish under the partner's own root with ring assignments: for partner deployments, to whatever repository the deployment verifier reads; for a rebuilt L6, as targets of the `content` role under the partner's project-class root (22 section 6). A pack carrying only the upstream signature never verifies on a partner's devices.
5. Emit a relay report (pack, upstream digest, versions tested, skips, decision) as signed JSON.

Re-hosting needs no permission: the content repository and its TUF metadata are public, and `grdr content relay --mirror <dir>` pulls a full copy that the partner serves from its own origin.

**Overlays.** Evaluation order is upstream, partner, tenant. Partner and tenant packs are forbid-only like every pack outside `grdr.base` (12), so an overlay can narrow and never re-enable what upstream blocks. A partner may withdraw an upstream pack from its channel; that is the partner's decision, recorded in the relay report and listed in its conformance result (section 8).

**Official-only switch.** Configuration `content.accept = "official-only"` accepts only packs carrying both the upstream project `content` signature and the host's signature, rejecting partner-authored and tenant packs (the ClamAV `CL_DB_OFFICIAL_ONLY` precedent, brief 27). Layer documents that set modes and lists still apply. Default is `official-and-overlays`.

**Offline.** Packs verify from the DSSE envelope alone, so a relay can export a directory for air-gapped fleets. Expired freshness metadata marks a device Stale and never stops enforcement (D-37).

**Compatibility window.** Packs are published for every supported product line for its whole support period; CI runs the content corpus against every supported line (22).

### 7. The cloud connector (L4)

The `connector` control point and the `reported` grade are in the core regardless of any partner. L4 is a `grdr-server` distribution running `ingest`, `detect` (which hosts the `discover` module here), `store`, `query`, `notify` and `control`. Run by a partner or customer in its own cloud it uses the `embedded` profile (one organisation, D-34), `ha`, or `distributed` above the `ha` ceiling, which requires the `distributed` load test (D-33, D-58). Hosted by us it is a tenant of the hosted service, which runs only the `distributed` profile (D-33) and requires the hosted service's preconditions, among them that load test and infrastructure funded by revenue, sponsorship or donated cloud credits (D-63, spine section 7); without that funding, L4 runs only where a partner or customer hosts it. Pull adapters read the partner's records (first members: Defender advanced hunting tables including `AgentsInfo`, commercial cloud only; CrowdStrike's read-only `/aidr/*` collection of 33 `GET` operations, which brief 26 verifies as SDK coverage, not licensing or scope) and map them through dialect files. Discovery passes 1, 2 and 4 run; pass 3 only where flow data exists. Findings return as the partner's custom alerts; response goes through the partner's API (containment through Falcon's device-actions endpoint, Defender isolation through a custom detection joined on `DeviceId`) as D-30 actions with declared verbs. L4 never blocks and never exceeds AL1 (D-13). Attribution is grade 1 (`connector`), or 2 where the lake holds both hook claims and OS observations joined on tool-use id. When the partner runs it, its only network calls are to the partner's APIs, in the partner's region.

**Host identity.** A partner that already signs its users in does not hand them a Guardrails password. The organisation registers the partner's signing key with the roles the partner may assert and the longest an assertion may live; the partner passes a short-lived signed assertion per user (user, organisation, role); `/oauth2/token` exchanges it (RFC 8693) for a Console session of `host:<host id>:<user>` holding that one role. Withdrawing the trust refuses the next exchange and ends issued sessions at once; every exchange is audited with the host and the host user. The contract is `docs/spec/host-identity/` (experimental, `D-60`); it needs no second user store.

### 8. Conformance, registry and marks

**Conformance suites (D-60).**

| Kit | Content | Oracle |
|---|---|---|
| Golden event vectors (`sdk/conformance/kit-events/`) | Synthetic observations across every `grdr.kit.v1alpha1` payload arm and every `crates/grdr-schema/capture.toml` level (`conformance-replay` test-only feature) | Canonical Rust `KitEvent` protobuf bytes, ProtoJSON, and OCSF outputs; C ABI, Go, and .NET in both in-process and service modes must match byte for byte, with withheld content absent at `metadata` |
| Per-agent conformance (`crates/grdr-kit/tests/agent_conformance.rs`) | Recorded hook payloads derived dynamically from every `hook.supported: true` catalogue manifest plus temp-home install/uninstall round trips | Expected ordered `SessionStarted`, `PromptSubmitted` (metadata), `ToolCall`, `McpCall`, `SessionEnded` sequence and byte-identical uninstall; generates `sdk/conformance/kit-agent-support.json` |
| Cross-OS end-to-end kit suite (`crates/grdr-kit/tests/e2e.rs`) | Scripted agent session (hooks, MCP stdio tool call, locator secret read, outbound TCP connect, unrelated process) run on Windows, Linux, macOS via both `libgrdr_kit` and `grdr-kit-service` | Same typed events with process/session identity (`Undetermined` outside agent tree), expected `KitHealth` on unavailable sources, zero secret/prompt markers in default outputs |
| Provider kit | Recorded `ProviderRequest`s, deadlines, faults (L2) | 07's merge rules and failure policy |

A conformance run produces a signed summary record naming kit version, target triples, artefact digests, agent support pass list, and privacy checks.

**Registry.** `registry/` in the main repository, one TOML file per namespace, changed by pull request, which lands once CI is green and the evaluators its tier calls for pass (D-61 as owner instruction 7 amends it): host ids, provider ids, dialect ids, pack namespaces, feed channel names and ETW provider GUIDs of rebuilt distributions, reason-code ranges. A reverse-DNS id is reserved only to an applicant that proves control of the domain with a DNS TXT record named in the pull request; CI checks the record. A registry of ids prevents collisions between vendors, as Falco's plugin registry does for plugin ids and source names (brief 27); the domain rule is ours.

**Marks.** The conformance marks, their evidence, listing and expiry rules are 30 section 8's, the usage rules 36's `TRADEMARKS.md`; they use the project name D-66 fixes, never Loonaro's house mark. A listing states the option and conformance version per OS ("L3 Telemetry kit 0.x, golden vectors 1.0, per-agent conformance, Windows/Linux/macOS").

### 9. White-label

The brand manifest and ARCH-009 are in the core regardless of any partner; co-brand requires the provider tier and rebuilt requires an embedding partner (section 1).

**Co-brand.** The branding profile of 21 section 16, inherited downward with `default` or `locked`:

| Surface | Mechanism |
|---|---|
| Token documents | DTCG token files (D-42) uploaded to the profile; validated by 27 section 10's theme validator (WCAG 2.2 AA contrast in every mode; no locked token overridden) before acceptance; generate console and desktop themes |
| Domains | Console and enrolment hostnames: in the hosted service by CNAME to the organisation's routed name with an ACME certificate on the cell's ingress (21 section 16); self-hosted, the operator's ingress with a certificate from the site's own CA or internal ACME directory |
| Mail | Sender on a verified domain with DKIM, through the `Mailer` port (25 section 9); SPF and DMARC checked before activation; the deployment's own sender until verified |
| Provider tier | The OEM is a parent provider with provisioning and billing rights only (spine section 3); MSPs below it are providers |
| Desktop | Rune app and tray read name, logo and tokens from enrolment configuration. Signer, Team ID (where Loonaro holds Apple's Developer Program, D-18), service and process names stay ours and the About screen discloses them |

Never brandable: the disclosure surface (D-51), the "acting as" banner, a block message's component name (the brand may replace ours, a component is always named, D-44), audit records.

**Rebuilt.** The partner forks nothing: it replaces the brand manifest `brand/brand.toml` with its own Class B and Class C entries (keeping the Class A `[identity] namespace` unchanged), writes a `dist.toml` and runs the distribution build, and no brand value of Loonaro's manifest (name, domain, hosts, addresses, links) survives in the build. 36 section 2 owns the manifest schema (`grdr.brand.v1alpha1`) and its name classes; the table lists what a rebuild sets.

| Brand manifest field | Drives |
|---|---|
| `product_name`, `short_name`, `vendor_name` | Every user-visible string, through the language tokens' `:grdr:brand` function (D-69); optional per-locale display forms in `[display.locales.<tag>]` |
| `cli_name`, `binary_prefix` | Executable, service and process names |
| `paths` | Install, configuration, log and feed directories per OS |
| `os_identity` | Bundle ids, MDM payload domain, `HKLM\SOFTWARE\Policies\<brand>` key, ETW provider name and GUID, unified log subsystem, journald identifier |
| `signing` | Authenticode subject, Apple Team ID, package keys (the partner's own) |
| `domain`, `hosts`, `addresses` | The brand's own domain, the hosts its distribution and hosted service use (docs, update origins, the mail sending domain) and its `security` and `conduct` addresses. They are defaults of configuration keys: a self-hosted deployment sets its own hosts and addresses in boot configuration and runtime settings and never contacts or depends on the brand's (D-70) |
| `iana_pen` (optional) | The IANA Private Enterprise Number in syslog structured-data ids (25 section 8); without it no structured-data element is sent |
| `links` (`docs_base_url`, `support_contact_default`) | Docs and support links, display only; `docs_base_url` is the default of the setting `docs.base_url` (34 section 6) |
| `endpoints` (in `dist.toml`, never the brand manifest) | Which origins become the default update, intelligence and enrolment sources (the partner's; in Loonaro's distribution the update hosts its brand manifest names), written into the default configuration that packages install and never compiled into a program, so a change of names, logo or tokens alone cannot change `grdr egress` (36 section 2) and `network.mode = "isolated"` drops them all (24 section 3) |
| `trust` (in `dist.toml`) | The partner's project-class root compiled into its binaries in place of ours; it operates its own deployment roots and cells (21 section 16, 22 section 6) |

Unchanged in a rebuild: `[identity] namespace` in `brand/brand.toml` (`grdr` today, the wire namespace, Class A of 36 section 2), protobuf packages, Cedar namespace `Grdr`, C symbols `grdr_*`, event ids, rule ids, reason codes. Reading `[identity] namespace` from `brand/brand.toml` keeps a literal namespace out of tools without making the wire rebrandable: a rebuilt white-label manifest keeps the upstream value, and the brand manifest loader (36 `LBC-3`) refuses any other value until `04-4` moves the namespace across every distribution at once (RFC 0006 R3). That keeps packs, mappings and kits valid across distributions. The coexistence pack regenerates from the manifest (11). The partner's Endpoint Security entitlement and Windows signing identities are its own: Apple binds the entitlement to a Team ID and bundle id, so forks and self-builders cannot inherit ours (brief 13). ARCH-009 fails any brand string outside `brand/`, and the hard-coded-value check S7 fails any domain, host, URL, port, address or IP literal in a program (owner instruction 26). The privacy floor of D-51 is not a manifest field and cannot be configured away.

### 10. Long-term support, embargo and compliance pack

**LTS.** The telemetry kit ABI and product components follow the supported lines of D-58 once `v1` stabilises: the current minor, the two before it and the live LTS, where the first LTS is the first minor at least 90 days after 1.0, then every twelfth, with 24 months of public security fixes (while in `0.x`, the kit uses rapid experimental minors per D-60). Longer maintenance is a paid service with terms set with counsel (D-04, D-58; 36).

**Embargo.** The pre-disclosure list (D-62, process owned by 35) is free to any redistributor meeting published criteria: it embeds or redistributes a released build, names a security contact with an encryption key, signs the embargo terms and ships fixes to each line it supports. Fixes are developed by agents in a private fork of the repository with network tools off, and the question of the Claude subscription's data-retention terms is recorded, not a gate (D-62 as owner instruction 7 amends it); content fixes for a bypass are held in a private content branch and delivered to list members as signed packs through their relay at least ten working days before publication, backported to every supported line.

**Compliance documentation pack**, generated per release under `compliance/embed/` (and per target in `grdr-kit-<v>-<triple>.cdx.json`): SBOM (SPDX and CycloneDX), VEX per line, SLSA provenance, a licence-closure report under `security/deny.embedded.toml`, OSPS Baseline evidence, the public CRA technical documentation and risk assessment (D-46), the TB-12 threat-model excerpt, conformance results, an OSCAL component definition, and an agent-provenance summary (per change the agent tool and the model id that wrote it, from the pull request body; the evaluators that passed it, two on different models for trust-core changes; any free external audit or qualified volunteer review; D-61, D-62 and D-63 as owner instructions 7 and 27 amend them). Every item in the pack is generated by the project and costs nothing (D-46). Article 32(5) lets a manufacturer of a free and open-source product in an Annex III category self-assess if this documentation is public when the product is placed on the market (brief 28, verified); a partner's proprietary product does not qualify and needs its own conformity route, for which the pack is input. A file tailored to one partner's conformity assessment is paid.

### 11. Commercial models [prices in 36]

Every option is free under Apache-2.0 with no royalty and no per-endpoint fee; nothing below withholds code or content (P11). Every paid item requires counsel's opinion first, and Loonaro offers nothing paid without it; free legal help for open-source projects (foundation legal programmes) is the first route (D-04, D-46).

| Paid item (D-04) | Applies to | Terms |
|---|---|---|
| OEM services: integration engineering, private conformance runs, warranty and indemnity, a tailored compliance file, LTS maintenance beyond 24 months | L2, L3, rebuilt L6 | Per agreement; 07's adapter-freshness targets (break detected within 24 hours, early ring in two working days, stable in five) become contract terms |
| Live intelligence | L0, L4 | Every record public after the fixed delay; malicious verdicts and withdrawals are public immediately, and the delay applies to enrichment and prevalence (D-04). Partner contributions are aggregate and digest-keyed with no organisation or device ids, and overlays or re-signing do not disqualify a partner (l08 F9) |
| Hosting | L4 connector, co-branded provider tier | Published price; branding is not an upcharge; requires the hosted service's preconditions (D-63) |

Vulnerability pre-disclosure is never paid (D-04).

### 12. Partner profiles and prerequisites

| Option | Partner profile | Requires | Why |
|---|---|---|---|
| L1 and L0 | Any EDR or SIEM shop; MDRs | Our sensor and content packs; no partner engineering | Proves the event model on their collectors |
| L3 telemetry kit | Any EDR, XDR, MDR, or SIEM vendor that wants AI agent observability without maintaining parsers or hooks | Kit core, C ABI / service, conformance suites; waits on no MVI partner | Offloads agent discovery, hooks, MCP observation and P8 filtering while the vendor owns policy and response (`ADR-0058`) |
| L4 | XDR or SIEM vendors without endpoint enforcement; Defender-passive fleets | Server; access to the partner's API | Detection on data they already hold |
| L6 co-brand | MSPs and distributors | Provider tier | Branding on the tier they already use |
| L6 rebuilt | OEMs wanting their own product | Stable surfaces, so one external embed pilot complete (D-60) | Their distribution must survive our releases |
| L2 third-party | Vendors whose hooks collide | c6 spike 1 showing native merging drops or misorders verdicts | Native merging may suffice |

### 13. Why a vendor would refuse, and our answer

| Objection | Answer |
|---|---|
| We will not load third-party code in our protected process | Use `grdr-kit-service` (`grdr_kit_connect`) over an OS peer-authenticated named pipe or Unix socket; or inspect `libgrdr_kit` (`cdylib`/`staticlib`) which enforces the `[kit]` closure with zero policy engine, network uplink, or `aws-lc` symbols (`ADR-0058`) |
| Static linking clashes with our TLS / `aws-lc` stack | The kit closure uses pure-Rust SHA-256 / HMAC only; CI verifies zero `aws-lc` symbols in the static archive and only `grdr_kit_*` dynamic exports |
| Your content or rule updates could break our fleet | L3 telemetry kit evaluates no rules, fetches no content packs, and emits no verdicts; L0/L5/L6 relays test every pack through your own CI and re-sign under your root |
| You compete in our accounts | No call to Loonaro, no network uplink, no brand string; you ingest the raw telemetry and own the detection/alerting UX; marks go to a neutral project (D-03) |
| ABI churn | `grdr_kit_abi_version()` + `expected_abi` checked at `grdr_kit_start` / `grdr_kit_connect` and `KitHello` (`D-71`); C header generated from one ABI description into Rust, Go and .NET (`0.x` experimental until first external pilot completes, then additive-only within a major, `D-60`) |
| Your code could crash or stall our agent | Every C export and callback runs inside `catch_unwind`; bounded per-subscriber queues never block collection and report overflow drops in `KitHealth`; `grdr_kit_stop` from callback returns cleanly without deadlock; or isolate cleanly behind `grdr-kit-service` |
| Agent-written code liability | Trust core (`grdr-kit` C ABI `unsafe`, `grdr-kit-service`, `grdr-kit-hook` endpoint) needs two independent evaluators on different models (`eval-security`, `eval-adversarial`), cross-model review and CI (`D-62`, `D-63`); provenance pack; SBOM + cosign + SLSA Build L3 |
| We already ship hooks, DefenseClaw or Prempti | `grdr-kit-hook` installs alongside existing hooks through the journal without removing them and returns native pass-through answers; L2 is also a library you sign (`D-65`) |
| Licence risk | Apache-2.0 code and content, permissive-only closure verified explicitly against `security/deny.embedded.toml`, no DRL content (D-02) |
| Support window shorter than our duty | 24 months public per `1.x` LTS line, paid extension, packs for every supported line |
| Embargo leaks through the public repository | Private fork and content branch, ten working days ahead |
| Single steward | Covenant and dated foundation trigger (D-03) |
| Incumbents bundle this free | Incumbent telemetry ties detection into proprietary ecosystems; we give any EDR/XDR/SIEM vendor neutral, cross-agent protobuf, JSON and OCSF telemetry across Windows, Linux and macOS |

## Interfaces and contracts

| Contract | Form | Other party |
|---|---|---|
| `contracts/abi/grdr_kit.h`, `contracts/abi/grdr_kit.abi.json` | Generated C ABI header (`cdylib`/`staticlib`) and `grdr.abi.v1alpha1` descriptor (`crate grdr-kit`) | Telemetry kit integrators (`sdk/tools/`, Go, .NET); 03 section 7 |
| `docs/spec/telemetry-kit/` | Normative spec: `c-abi.md`, `stream.md`, `status-codes.toml`, `contract.toml` | Vendors, conformance tests, bindings |
| `docs/spec/host-identity/` | Normative spec: host trust registration, the signed assertion, the RFC 8693 exchange at `/oauth2/token` | Host products at L4 to L6 (server and white-label partner authentication) |
| `grdr.kit.v1alpha1` (`contracts/proto/grdr/kit/v1alpha1/`) | `KitEvent`, `KitEnvelope`, `KitIdentity`, event payloads, `KitHello`, `KitSubscribe`, `KitHealth`, `KitConfig` | 04, `grdr-kit-schema`, Go `kitpb`, C# `Grdr.Kit.Events` |
| `contracts/architecture.toml [kit]` | Forbidden-crate closure (`roots = ["grdr-kit"]`) replacing `ffi_crates` | 03, `scripts/check-architecture.mjs` |
| `grdr-kit-hook` & `grdr-kit-mcp` | Pass-through native hook responder and opt-in stdio MCP observer | Catalogue dialects (`packs/catalogue/hook-dialects.yaml`), `grdr-kit` |
| `crates/grdr-schema/mappings/<dialect>/<version>.yaml` | `grdr.export-mapping.v2` OCSF 1.9.0 & 1.3.0 data files | 04 section 14 (`grdr-schema::mapping`) |
| `grdr.provider.v1alpha1` | Protobuf service (L2) | 07 |
| Pack manifest, DSSE envelope, TUF layout | 22 (L0, L5, L6) | Relay; 11 activation; 24 signing |
| `relay.toml`, relay report | TOML, signed JSON | Partner CI |
| `grdr.brand.v1alpha1.BrandingProfile`, provisioning API | Protobuf | 21; 27 and 28 (screens) |
| `brand/brand.toml` (schema 36's), `dist.toml` | TOML | 03, 11, 24, 34, 36 |
| L1 feed formats | 04 section 15 | Partner collectors |
| Conformance vectors & results | `sdk/conformance/kit-events/`, `kit-agent-support.json`, signed JSON | CI, Registry, listings |

## Behaviour by deployment shape

- **Standalone.** L1 works: JSON lines only in the user profile, every carrier in protected, so a local EDR collector can read our feed with no server. The telemetry kit can also run independently inside or alongside a local product with no Guardrails account or server.
- **Platform, self-hosted.** L0 packs download from the console; L1 as standalone; the operator may run the L4 distribution or rebuild under its own brand.
- **Platform, hosted.** Requires the hosted service's preconditions (D-63). Co-brand on the provider tier; hosted L4 connector per organisation; project and cell roots.
- **Embedded (Telemetry kit & White-label).** Telemetry kit (`L3`) embeds no trust roots, evaluates no policy, emits no verdicts, and opens no network sockets; collection capture defaults to `metadata` (`P8`) and keys come from the vendor. Rebuilt `L6` hosts own processes, keys, updates, response and self-protection.

## Extension points

- **Vendor-declared agents & MCP servers (`#386`, `#329`):** Signed `AgentDeclaration` passed via `KitConfig`, merged additively without code changes.
- **macOS vendor Endpoint Security input:** Declared input source feeding `ActionAttempt` observations from the vendor's own entitled ES extension into `grdr-kit` normalisation and attribution.
- **Mapping dialects (`04`):** Data manifests under `crates/grdr-schema/mappings/` interpreted by `grdr_schema::mapping`.
- **L0 backends:** new L0 emitters with fixture sets (13); Tier 2.
- **Verdict providers (L2):** implement `VerdictProvider` and pass the provider kit (07).
- **Relay test hooks:** the partner's own corpora and scenario steps named in `relay.toml`.
- **Distributions (L6):** brand manifest and `dist.toml`; contrib adapters enter only this way (03).

## Security and privacy

- **TB-12 (Kit boundary).** In-process `libgrdr_kit` trusts validated `KitConfig` inputs; out-of-process `grdr-kit-service` enforces deny-by-default `allowed_principals`, optional `require_signed_client`, SDDL / `0660` permissions, and `verify_server_peer` anti-squatting (`TM-4`). Hook local endpoint admits only same-user `grdr-kit-hook` peers.
- **Closure isolation.** `contracts/architecture.toml [kit]` forbids daemon, server, uplink, stores, bus, broker, sandbox engine, and `grdr-core`; CI scans release `cdylib` exports against `grdr_kit.abi.json` and verifies zero `aws-lc` symbols in static libraries.
- **No roots, no network.** The kit embeds zero trust roots, brand manifests, or update URLs and opens zero network connections (`P16`).
- **Hostile input & panic containment.** Every C export wraps execution and callbacks in `catch_unwind`, validates bounds against `contracts/limits.toml` before raw slices, and caps stdin/frame/queue buffers (`GRDR_KIT_E_ARG`, `GRDR_KIT_E_RESOURCE`, counted `KitHealth` drops).
- **Privacy floor (`P8`).** `capture.toml` `default = "metadata"` runs unconditionally before queueing in both in-process and service modes; subscribers cannot raise the service capture ceiling; pseudonyms and digests require vendor-supplied keys; MCP `server_id` uses domain-prefixed SHA-256; `grdr_kit_last_error` is strictly `LogSafe`.
- **No verdicts.** Descriptor reachability tests prove `grdr.kit.v1alpha1` cannot carry `DecisionRecord`, `Finding`, `AssuranceRecord`, or `decision_id`; `grdr-kit-hook` always returns native pass-through answers.

## Test and evaluation strategy

| Property | Test | Oracle |
|---|---|---|
| Closure & symbol hygiene | `scripts/check-architecture.mjs [kit]` walk + `--self-test`, `cargo deny -c security/deny.embedded.toml`, release `cdylib` symbol scan, static archive scan | Zero forbidden workspace edges, zero extra dynamic exports beyond `grdr_kit.abi.json`, zero `aws-lc` symbols, permissive licences only |
| Cross-language byte parity | `sdk/conformance/kit-events/` golden vectors replayed via `conformance-replay` (test-only feature absent in release builds) across Rust, C ABI, Go, and .NET in both modes | Byte-for-byte equal `KitEvent` proto bytes, ProtoJSON, and OCSF output across every capture level |
| Privacy & no-verdict invariants | Registry-wide property tests in `grdr-model::capture_filter`, `grdr-kit-schema` descriptor reachability tests, and e2e canary marker byte scans | Zero `content` fields in `metadata` proto/JSON/OCSF bytes, zero unreachable verdict packages, error on unkeyed/unregistered fields |
| C ABI safety & Miri/ASan | `crates/grdr-kit/tests/abi.rs` header/JSON drift check + `libloading` dynamic boundary tests + Miri/ASan runs | Byte-identical generated `grdr_kit.h` / `.abi.json`, zero aborts on callback panic, clean stop-from-callback `GRDR_KIT_E_STATE`, counted overflow gaps |
| Local stream peer security | 3-OS negative test matrix on `grdr-kit-service` and `grdr_kit_connect` | Empty/wrong `allowed_principals`, failed `require_signed_client`, non-overlapping `KitHello` (`GRDR_KIT_E_VERSION`), ceiling-raising `KitSubscribe` (`GRDR_KIT_E_CONFIG`), squatted endpoint (`GRDR_KIT_E_AUTH`), slow sibling non-blocking |
| Hook pass-through & coexistence | Per-agent catalogue fixture replay + temp-home install/uninstall round trip beside `grdr-hook` | Native `observe_response` and exit 0 within deadline even with service stopped; byte-identical config restore |
| Cross-OS end-to-end fidelity | `crates/grdr-kit/tests/e2e.rs` (`--ignored`) on Windows, Linux, macOS via lab jobs | Expected events + `Undetermined` outside agent tree + `KitHealth` for unavailable OS tiers |
| Relay across release lines | Pack tested against N-1 and candidate lines, 30 days of packs including unknown construct & malformed pack (L0-L6) | Skips reported; upstream-only rejected; overlays rejected under `official-only`; rollback in one command |
| No network, no brand | Syscall monitor on kit; string scan of rebuilt L6 artefacts; `ARCH-009` and `S7` | Zero network calls from kit; zero foreign brand literals |

## Work breakdown

Kit work executes bottom-up under Epic `#997` (`#969`–`#996`), followed by L0/L1, L4, White-label, and Programme tracks:

**E1 Telemetry kit design, cleanup, and decoupled collection (`#969`–`#979`)**
- `KM-1` (`#969`–`#973`): Design & `docs/spec/telemetry-kit/` amendment + ADR-0058 (`#969`); shared `grdr-cabi-testkit` (`#970`); TS/Python `./wasm` & `local_floor` cleanup (`#971`); removal of dropped engine FFI/wasm crates & engine service protocol (`#972`, `#973`). Accept: docs/links clean, macOS ABI drift test green via `grdr-cabi-testkit`, no dropped engine crate or proto remains.
- `KM-2` (`#974`–`#979`): Decouple collection below policy (`grdr-discover` `#974`, `grdr-hook-capture` `#975`, `grdr-sensor-host` Observe `#976`, `grdr-session-join` `#977`, `grdr-mcp-relay` `#978`, shared two-stage `grdr-model::capture_filter` `#979`). Accept: existing daemon/hook/MCP behaviour unchanged; none of the extracted crates link `grdr-core` policy decisions; `Undetermined` and `capture.toml` invariants pass property tests.

**E2 Schema, mappings, core runtime, and event sources (`#980`–`#985`)**
- `KM-3` (`#980`, `#981`): `grdr.kit.v1alpha1` proto package & `grdr-kit-schema` (`#980`) with `buf breaking` (`FILE`); data-driven `grdr.export-mapping.v2` OCSF 1.9/1.3 kit bindings in `crates/grdr-schema/mappings/` (`#981`). Accept: descriptor parity passes, verdict packages unreachable, golden OCSF outputs validated against schema.
- `KM-4` (`#982`–`#985`): `grdr-kit` runtime with `[kit]` closure gate & agent discovery events (`#982`); `grdr-kit-hook` capture & native no-opinion responder (`#983`); OS sensor Observe source, `SecretAccess` locator matching & macOS vendor ES hook (`#984`); `grdr-kit-mcp` pass-through relay, `server_id` SHA-256 digest & deduplication (`#985`). Accept: `[kit]` closure check + `deny.embedded.toml` pass; all four event paths tested across catalogue fixtures and OS runners.

**E3 Kit interfaces, bindings, packaging, and conformance (`#986`–`#996`)**
- `KM-5` (`#986`, `#987`): `libgrdr_kit` (`cdylib` + `staticlib`) C ABI & generated `contracts/abi/grdr_kit.h` / `.abi.json` (`#986`); `programs/grdr-kit-service` & `grdr_kit_connect` with peer allow-lists, `verify_server_peer` and `KitHello`/`KitSubscribe`/`KitEvent`/`KitHealth` (`#987`). Accept: Miri/ASan/cdylib boundary tests pass; 3-OS negative peer-auth & anti-squatting suite passes.
- `KM-6` (`#988`–`#990`): Generated kit ABI model & `buf` proto bindings (`#988`), Go module `sdk/go/grdr-kit` (`#989`), .NET package `Grdr.Kit` (`#990`). Accept: `--check` drift gates fail on stale edits; static/shared/Connect tests green across Linux, macOS, Windows.
- `KM-7` (`#991`–`#996`): Per-target signed kit archives, SBOM, exported-symbol check (`#991`) and `0.x` crates.io/Go/NuGet publication (`#992`); golden kit vectors across C/Rust/Go/.NET (`#993`); catalogue per-agent conformance (`#994`); 3-OS e2e kit tests (`#995`); generated partner docs (`#996`). Accept: 8-target archives verify; cross-language vectors match byte for byte; e2e green on all 3 OSes.

**E4 L0 and L1**
- EM-11 L0 delivery of 13's E7.1 archives to partners, the console download and the relay. Requires 13's E7.1. Accept: each archive verifies offline with its coverage manifest; a Defender KQL rule with a device action returns `DeviceId`.
- EM-12 Partner guide for L1 collectors. Accept: LogScale Collector (licensed through a design partner or a free vendor programme, D-64) and Elastic ingest the feeds on the lab's runners with stable event ids.

**E5 Content relay**
- EM-13 `grdr content relay`, including mirror and air-gap export. Requires the pack format and verifier (22). Accept: l08 spike 3 passes; relay report signed; official-only rejects overlays; an exported directory activates on a device with no network.

**E6 L4 connector**
- EM-14 Defender and CrowdStrike pull adapters and response targets. Requires the server and partner sandbox tenants from an embedding partner. Accept: scripted sessions in partner sandboxes yield findings and an isolation round trip; console shows AL1.

**E7 White-label**
- EM-15 Co-brand surfaces (tokens, domains, mail, desktop). Requires the provider tier (D-35). Accept: unbrandable surfaces unchanged under a hostile profile; a token file the theme validator rejects (a failing contrast pair, or a locked token overridden) is refused; mail stays on the deployment's own sender until DKIM, SPF and DMARC verify.
- EM-16 Rebuilt distribution via brand manifest. Accept: the white-label completeness test passes; a rebuild with a test manifest carries none of Loonaro's manifest values; registry entry issued.

**E8 Programme**
- EM-17 Recruit external EDR/XDR/MDR design partner for kit stability graduation and L4/L6 validation (building and publishing the kit itself waits on no partner). Accept: signed pilot letter or public pilot adoption record.
- EM-18 Registry, marks policy draft (with 36) and compliance pack generator. Accept: CI rejects a reverse-DNS reservation without a matching TXT record and a duplicate id; marks policy draft published; pack generated for a release with every listed item present.
- EM-19 Telemetry kit pilot and D-60 stability graduation. Requires E1 to E3 conformance green (`#993`–`#996`) and EM-17. Accept: partner runs telemetry kit in production, passes golden/agent/e2e conformance, and D-60 stability review decides promotion from `0.x` experimental.

## Risks, open questions and spikes

| Item | Kind | Response or experiment |
|---|---|---|
| Static linking `libgrdr_kit` causes `aws-lc` symbol collision in vendor products | Risk | Pure-Rust SHA-256 / HMAC only inside kit closure; CI exported-symbol and static archive scans fail if any `aws-lc` symbol appears (`ADR-0058`) |
| Vendors lack Apple Endpoint Security entitlement or want process/network visibility on macOS without a second extension | Risk | Kit ships macOS tier-1 sources + documented vendor ES input hook for entitled EDR vendors, reporting unavailable tiers in `KitHealth` (`D-18`) |
| Slow vendor subscriber callback stalls OS sensor polling or leaks memory | Risk | Bounded per-subscriber queue (`contracts/limits.toml [kit]`) drops oldest and emits counted `KitHealth` gap events; `grdr_kit_stop` from callback returns `GRDR_KIT_E_STATE` without deadlock |
| Local `grdr-kit-service` pipe/socket squatted by unprivileged process | Risk | Explicit SDDL / `0660` permissions plus `verify_server_peer` on `grdr_kit_connect` (`ARCH-025`, `TM-4`) and `allowed_principals` allow-lists |
| Do partners need Go or Python bindings? | Decided (`#969`, `#988`–`#990`) | Rust, Go (`sdk/go/grdr-kit`), and .NET (`Grdr.Kit`) ship first as `0.x` generated bindings; Python remains optional later |
| Embedded engine fast-path spike (`S-21`) and MVI PPL risk | Superseded (`ADR-0058`) | Dropped with the L3 embedded engine profile (`#480`–`#483` closed not planned); Windows kernel driver (`D-17`) remains solely an optional platform sensor topic |
| Is 24 months of public LTS enough for partners' own support duties? | Open, chief architect and counsel | Two partner conversations before LTS terms are set with counsel |
| l08 spike 3; c6 spike 1 | Spikes | Content relay LTS-gap test (`EM-13`) and L2 hook-merging check (`D-41`) |

## Deviations from the spine and objections

None from the spine after `ADR-0058`. Two superseded foundation notes retained for traceability:

1. **Replacement of L3 embedded engine with the output-only telemetry kit (`ADR-0058`).** The earlier fast-path/sidecar engine profile (`ADR-0054`) and its `host-profile` / `grdr-fastpath-ffi` deviations (`R-05`, `R-22`) are superseded: Guardrails exports agent telemetry (`grdr.kit.v1alpha1`) and vendors own policy and enforcement in their own products.
2. **Shipped content packs (`12 section 10`).** For L5/L6 white-label partners only (section 6), the partner's content relay re-signs content packs under the partner's root; the L3 telemetry kit neither loads nor executes content packs.

## Sources

Research briefs: `27-embed-oem.md`, `28-oss-sustainability.md`, `10-oss-sensor-blocks.md`, `37-sensor-engineering.md`, `26-integrations.md`, `g05-edr-coexistence-testlab.md`, `12-windows.md`, `13-macos.md`, `h03-incumbent-vendor-docs.md`. Review notes: `_review/l08-oem-edr-vendor.md`, `_review/c6-product-oss-embed.md`, `_review/00-resolution.md`, and owner instruction recorded in [ADR-0058](../decisions/ADR-0058-telemetry-kit-boundary.md).

Primary URLs, as cited in those briefs' verification sections: https://github.com/VirusTotal/yara-x ; https://docs.clamav.net/manual/Development/libclamav.html ; https://github.com/falcosecurity/plugins/blob/main/registry.yaml ; https://code.claude.com/docs/en/hooks ; https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules ; https://learn.microsoft.com/en-us/defender-endpoint/discover-local-ai-agents ; https://learn.microsoft.com/en-us/defender-xdr/virus-initiative-criteria ; https://learn.microsoft.com/en-us/windows-hardware/drivers/install/elam-prerequisites ; https://cortex-docs.paloaltonetworks.com/cortex-xdr/protect-your-endpoints/endpoint-protection/endpoint-protection-capabilities ; https://github.com/CrowdStrike/falconpy/blob/main/src/falconpy/_endpoint/_aidr.py ; https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=OJ:L_202402847. No web search was used for this document.
