# 03. System architecture and modularity

_Status: draft 5 (rulings, owner answers and the owner's instructions of 2026-11-11 in `_review/04-owner-kit-instructions.md` applied). Owning squad: Core and architecture; the `security` squad owns `grdr-crypto`, `grdr-approve` and IPC peer authentication (R-50); a change to a path marked trust core lands only after two independent evaluators on different models pass it (D-63). Read with: `00-decisions.md` (spine v4, authoritative); `_review/01-document-rulings.md`; `_review/02-owner-answers.md`; 04 (canonical model, data classes, mappings); 07 (decision protocol, hook broker); 11 (on-device update mechanics); 12 (policy and grants); 16 (detectors, capture filter); 17 (MCP broker); 18 (approvals); 20 (lake); 21 (keys); 22 (update protocol, trust roots, rings); 23 (API, our MCP server); 24 (build, signing, packaging); 30 (governance); 33 (build order and risk register)._

## Summary

This document fixes the structure every other document builds into: component ownership, the crate graph, processes, the four main flows and the extension points. Key choices:

1. **Five layers, one direction**, enforced by the architecture lint (WI-0003) from `architecture.toml`; every error names the fix (D-47).
2. **The workspace starts with twenty-four crates.** The core modules of spine section 5 start inside `grdr-core` with a checked import table and split out on a second consumer or a different licence.
3. **One core entry point**, `Engine::step(input, now, entropy) -> Output`, byte-identical on native, C ABI and `wasm32` (D-05).
4. **Hub-and-spoke endpoint.** `grdr-daemon` is the only local rendezvous and links no content parser; `grdr-engine` parses everything in a sandbox (D-20).
5. **One session monitor per device**, in the engine. The daemon holds a fixed-layout projection of it for the floor table; the proxy links the parsers, not a second policy state.
6. **Ports resolve from a profile**; any other combination fails at start (P6).
7. **Every extension point is data or an out-of-tree adapter** with a contract, kit, tier, stability class and versioning rule (D-50, D-60). P14 makes this the rule for every capability: a mechanism plus content, never a hard-coded behaviour.
8. **Standalone is a runtime mode of the sensor build.** Build profiles are `sensor`, `server` and `embedded`, each with a `fips` variant.
9. **One configuration schema** with authority-ordered layers; the server splits it into boot configuration and runtime settings (D-70).
10. **A bill of materials with a do-not-use list** that the dependency gate enforces.
11. **Compatibility is declared against contract ranges**, not component versions, and one resolver refuses a combination outside them before anything activates (D-71).
12. **Nothing is hard-coded and nothing panics.** Code reads every value from five data sources, the language tokens of D-69 among them (section 10); no non-test code has a panic path, and every long-lived process recovers under supervision.

## Requirements

| # | Requirement | Trace |
|---|---|---|
| R1 | Module boundaries are enforced mechanically; lint messages state the fix | Owner (modularity "of extreme importance"); D-47; brief 31 |
| R2 | One deterministic core runs in the sensor, the gateway, server replay and other vendors' products | P5, D-05; brief 27 |
| R3 | No parser of untrusted content runs privileged; fail-closed classes never wait on a parser | D-20; brief 37 (Defender split, 2024 CrowdStrike root cause) |
| R4 | Each external dependency sits behind a port with at most two release-gating adapters; only two endpoint topologies and three server profiles are tested | P6, D-20, D-33; c1 F8; briefs 11, 24 |
| R5 | Everything that changes behaviour is one signed pack type checked by the production interpreter | P7, D-37 |
| R6 | A stranger gets the gates (`cargo fmt`, `clippy`, `test`, `deny`) green in under 15 minutes (target) with stable Rust only | Spine section 5, S-22; l09 F7 |
| R7 | Every extension point has a contract, a conformance kit and a support tier | D-50; l09 F6; l10 F3 |
| R8 | Every public surface is experimental, beta or stable; none is stable before one external embed pilot | D-60 |
| R9 | Embedded builds make no network call to Loonaro, embed no trust roots and carry no brand string; standalone sends nothing but update fetches; every outbound network connection goes through one `Dialer`, and in isolated mode nothing leaves the operator's allow-list; asserted in CI | D-60, D-66, D-48, P16 |
| R10 | Every failure path maps to a declared outcome; zero silent fail-open | D-15, D-50, spine section 6 |
| R11 | Third-party code is permissively licensed, behind our trait when single-maintainer, patched within seven days | D-02, D-62; briefs 10, 11, h05 |
| R12 | Every component declares the contract ranges it provides and requires; one resolver checks every combination before activation | D-71 |
| R13 | No panic path in non-test code; every long-lived process runs under a supervisor and resumes from journalled state | Owner instruction 15 |
| R14 | Each concern has one registry and one mechanism (errors, retries, ids, text, configuration keys, limits), and no value is a literal in code | P14, P17, D-69; owner instruction 26 |

## Design

### 1. Component map

| Component | Owns | Never does |
|---|---|---|
| `grdr-core` (library) | Normalisation, analysers, session rules, Cedar evaluation, detections, discovery classification, bundle compilation, verdict semantics | I/O, clocks, randomness, signature checks |
| `grdr-fastpath` (library) | The compiled floor table and the shim fail-safe table, over fixed-layout inputs; the bounded hook-field scanner the shim's table path uses (07) | General parsing, allocation, threads |
| `grdr-daemon` (the minimal core) | Process tree and session containers, floor-table evaluation, a fixed-layout projection of session state (enforcing-label bits, grant digests, kill and freeze state), expectation table, actuators, peer authentication, provider fan-out and merge (07), spool, local history and flight recorder (the only writer of every lane, `local` included; R-08), key handles, last-known-good pointer, supervision | Interpret payload content, reach a network |
| `grdr-engine` | The one session monitor; all parsing; bundle compilation and self-test; content-dependent policy; records for local history and the flight recorder, sent to the daemon | Hold keys, enforce, verify signatures, write a lane, reach a network |
| `grdr-uplink` | The only path to the server and update repository: batches, check-in, downloads to staging | Verify or activate downloads |
| `grdr-proxy` | Loopback OTLP receiver for harness telemetry (R-68); explicit model listener and MCP broker; protocol parsing; credential injection (requires the credential broker of D-27) | Keep session state |
| `grdr-infer` | Unprivileged host for 16's `DetectorPort` ML adapters; answers the engine over the daemon's IPC (19, R-67) | Reach a network, decide a verdict |
| `grdr-updater` | The one pack verifier (`grdr-update`, D-37); swaps binaries; on demand | Anything else |
| `grdr-hook`, `grdr-mcp`, `grdr-run` | Forward a hook call; wrap a stdio MCP server; launch into a session container | Decide beyond the signed fail-safe table |
| `grdr`, `grdr-tray`, `grdr-desktop`, local console | Show state, propose changes (D-31) | Mutate without a grant |
| `grdr-approve` | OS-native approval surface | Render agent-supplied text |
| `grdr-server` targets | `decide`, `approve` (tier 0, memory only); `ingest`, `control`, `content` (tier 1); `query`, `review`, `intel` (tier 2); `detect`, `store`, `notify`, `identity`, `keys`, `audit`, `api`; `gateway`; `router` (hosted); `operator`, the operator plane on its own listener and origin (D-70, 20) | Import another target's module |

Server targets are modules of one crate behind a `Target` trait. They talk only through ports and generated internal services (`grdr.internal.v1alpha1`): function calls in `embedded` and `ha`, network calls in `distributed`. Singletons hold a lease on the Jobs port.

### 2. Layers, crates and the lint

A crate may depend only on lower-numbered layers, plus the same-layer edges listed in `architecture.toml`. The `Requires` column names what must exist before a crate is useful; "Nothing" marks the twenty-four crates the workspace starts with.

| Layer | Crate | Content | Requires |
|---|---|---|---|
| 0 | `grdr-proto` | Generated types for every internal and platform `grdr.*` protobuf package (not linked by `grdr-kit`) | Nothing |
| 0 | `grdr-kit-schema` | Prost types and ProtoJSON codecs for `grdr.kit.v1alpha1`, reusing `grdr.common` and `grdr.event` detail definitions with zero verdict/engine IPC types (`ADR-0058`) | Nothing |
| 0 | `grdr-schema` | Cedar schema (`grdr_schema::cedar` embedding `schema/cedar/v1alpha1.cedarschema`; RFC 0013, ADR-0053), error codes, limits, config schema, `mapping` (`crates/grdr-schema/mappings/`), pack manifest schema | Nothing |
| 1 | `grdr-model` | Domain types: ids, actions, verdicts, assurance record, `VerifiedBundle`, `capture_filter` (two-stage P8 filter), and shared pure `derive` and `degrade` policy contract types re-exported by `grdr_core::policy` and linked by `grdr-policy-ref` (RFC 0013, ADR-0053) | Nothing |
| 1 | `grdr-discover` | Sans-IO 4-pass agent discovery (`identity`, `behavior`) and YAML parser split below `grdr-core` so telemetry kit and `grdr-agents` avoid policy dependencies | Nothing |
| 1 | `grdr-session-join` | Rule-free session/process/hook correlation (`join`, `k_join`, `hops`, `reconcile`, lineage depth, `format_session_pseudonym_sp`) split below `grdr-core` (`#977`) | `grdr-discover` |
| 1 | `grdr-core` | Modules `analyze`, rule half of `session` (`overlay`), `policy`, `detect` rule engine, and `compile` (bundle to tables and interest sets) | `grdr-discover`, `grdr-fastpath` |
| 1 | `grdr-llm-proto`, `grdr-mcp-proto` | Model-provider and MCP parsers (`grdr-mcp-proto` is the spine's "parsing half of `grdr-mcp`") | Nothing for `grdr-llm-proto`; `grdr-mcp-proto` is built with the MCP relay/broker (17) |
| 1 | `grdr-fastpath` | `no_std` table evaluator and bounded field scanner, `#[repr(C)]` inputs, no dependencies | Nothing |
| 2 | `grdr-hook-capture` | Capture-only hook stdin parser, classifier (`SessionStarted`, `SessionEnded`, `PromptSubmitted`, `ToolCall`, `Other`), and native `observe_response` table (`#975`) | Nothing |
| 2 | `grdr-mcp-relay` | Decision-free stdio and HTTP MCP relay emitting `McpObservedCall` (server id, method, tool name, tool digest), used by `grdr-mcp` and `grdr-kit-mcp` (`#978`) | `grdr-mcp-proto`, `grdr-llm-proto`, `grdr-strings` |
| 1 | `grdr-compat` | The compatibility resolver of section 7 (D-71): takes the components' declared contract ranges and a release manifest's `compat` block, returns the accepted combination or the first mismatch naming the component and contract; no I/O | The release manifest's `compat` block (24) |
| 2 | `grdr-ports`, `grdr-ports-testkit` | Port traits; reference in-memory adapters and conformance suite | Nothing |
| 2 | `grdr-ports-kitkey` | `KitKey` guarding `Setup::for_kit` (`surface = "internal"`, no dependencies; RFC 0002 Rule 1) | `grdr-ports` (`kit` feature) and `grdr-ports-testkit` |
| 2 | `grdr-crypto` | The only crate that links cryptography (temporary exception: `parquet` 60.2.0 modular encryption hardcodes `ring::aead`; see section 8) | Nothing |
| 2 | `grdr-wire` | IPC and uplink framing, size caps, the local link, connector, acceptor and peer-reader seams (`Link`, `Connector`, `Acceptor`, `PeerReader`), the peer-authentication decision (`peer_auth`), and the `Dialer` through which every outbound network connection is made (24 section 3; RFC 0003, ADR-0051) | Nothing |
| 2 | `grdr-wire-testkit` | In-memory `MemLink` and `MemNet` harness for local links, connectors and acceptors (public, `core` squad, `test-support`: excluded from `[workspace] default-members` and never in a layer 4 program's normal closure; RFC 0003, ADR-0051) | `grdr-wire` |
| 2 | `grdr-egress` | The outbound delivery transport shared by `grdr-export` and `grdr-integrations`: address rules (internal space as `grdr-wire`'s dialer defines it, metadata refused always, administrator-allowed internal ranges), pinned DNS, TLS, timeouts from `[egress.delivery]` and the one `DeliveryOutcome` (25; #417) | `grdr-wire` |
| 2 | `grdr-strings` | Language-token runtime (D-69): the MF2 function registry over ICU4X 2.4, locale negotiation and direction tables generated from CLDR, placeholder isolation, pseudo-locale transforms; feature `pack-text` formats the MF2 data model of pack messages; no I/O; builds for `wasm32` | Nothing |
| 2 | `grdr-messages` | Generated and committed by the interface generator (`grdr-interface-gen`), unpublished: one typed accessor per language token, `present()` for every registered enum, route and notification ids, baked ICU4X data for the shipped locales | Nothing (generated from `interface/`) |
| 3 | `grdr-ui-model` | View-models of every desktop screen, `TrayVm`, `NotificationVm`, `Preferences`, intents and `reduce` (28 section 3); carries `MessageRef`s, never formatted text | `grdr-messages`; the desktop and tray surfaces (28) |
| 3 | `grdr-sensor-linux`, `grdr-sensor-linux-bpf` | Linux back end and its kernel programs (own licence, D-02; built to an object the back end loads, never a Cargo dependency) | Nothing |
| 3 | `grdr-agents` | Per-agent installers, managed-source probes, structural dialect translators (`content-scan` optional feature isolates `grdr-core`) | Nothing |
| 3 | `grdr-sensor-host` | Cross-OS sensor composer (`SensorMode::Observe` vs `Mediate`) shared by `grdr-daemon` and `grdr-kit` (`#976`) | Sensor adapters |
| 3 | `grdr-kit` | Output-only Agent Telemetry Kit runtime (`cdylib`, `staticlib`, `rlib`), `contracts/abi/grdr_kit.h` C ABI, pure-Rust hashing, P8 capture filter, `[kit]` closure (`ADR-0058`) | `grdr-kit-schema`, `grdr-discover`, `grdr-session-join`, `grdr-hook-capture`, `grdr-mcp-relay`, `grdr-sensor-host` |
| 3 | `grdr-store-local` | Spool, SQLite local history, flight recorder | Nothing |
| 3 | `grdr-sandbox-engine` | Engine sandbox launcher for all three systems; only the daemon calls it; trust core (11) | Nothing |
| 3 | `grdr-os-clock` | `Clock` over each operating system: the boot-time clock (22 section 2.7) and the wall clock. The only crate of layers 2 to 4 that calls a system clock (ARCH-003); privilege `none`, no randomness source. Linked by each program that reads time, among them `grdr-daemon`, `grdr-engine`, `grdr`, `grdr-uplink`, `grdr-updater`, `grdr-proxy` and `grdr-server` | The `Clock` port in `grdr-ports` |
| 3 | `grdr-os-service` | OS adapter for the endpoint service-manager seam (Windows SCM, systemd `sd_notify` and `LISTEN_FDS` adoption, launchd `launch_activate_socket`), signals, endpoint listener adoption and Windows named-pipe instance creation (explicit DACL, `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`), and child process handles and exit watching; hands `UnixListener`, `OwnedFd` and `OwnedHandle` through `grdr-daemon` (including to `grdr-ipc-os`) so no other layer 3 crate depends on it (`ARCH-002`), and is never linked by client programs (`grdr-hook`, `grdr`, `grdr-tray`). Privilege `privileged`; trust core (privileged core, D-63; 08, 09, 11) | `grdr-daemon` and the user-session services (section 4) |
| 3 | `grdr-ipc-os` | OS adapter implementing `grdr-wire`'s `Link`, `Connector` and `Acceptor` seams for Unix sockets (`SO_SNDTIMEO`, `poll(2)` with wake pipe) and Windows named pipes (overlapped I/O, `CancelIoEx`, `WaitNamedPipeW`, connect time `connected_at` stamped first in completion); depends on no crate of ours except `grdr-wire` and exchanges std `UnixListener`, descriptors and handles with `grdr-os-service` via `grdr-daemon` so `ARCH-002` holds (`endpoint` squad, `ARCH-027`, RFC 0003, ADR-0051). Privilege `privileged`; trust core (IPC peer authentication, D-63; 07, 11) | `grdr-wire` local seams (`Link`, `Connector`, `Acceptor`) |
| 3 | `grdr-peer-os` | OS adapter implementing `PeerReader` in `grdr-wire::peer_auth` across Linux (`SO_PEERCRED`, `SO_PEERPIDFD`, `pidfd_open`), macOS (`LOCAL_PEERTOKEN` and audit-token readers) and Windows (named-pipe client and server process, identification-level `message_identity`, `GetSecurityInfo`, `GetProcessTimes`, and SCM `service_process` readers), plus hold-based peer executable path, start time and parent chain lookups (`grdr-wire::peer_auth` owns `PeerReader`, observations and the peer-authentication decision, extended with allow-list policy for `grdr-kit-service`), and the Windows kill-on-close Job Object primitive (`KillOnCloseJob`) that lets `grdr-hook` end a re-hosted `command-hook` provider together with every descendant it started. Depends on no crate of ours except `grdr-wire`; linked by `grdr-daemon`, `grdr-hook`, `grdr`, `grdr-tray`, `grdr-kit`, `grdr-kit-hook` and `grdr-kit-service`. Privilege `privileged`; trust core (OS adapters of IPC peer authentication, D-63; 07) | `PeerReader` in `grdr-wire::peer_auth` |
| 4 | `grdr-daemon`, `grdr-engine`, `grdr-hook`, `grdr`, `grdr-kit-service`, `grdr-kit-hook`, `grdr-kit-mcp` | Section 1; telemetry kit out-of-process service (trust core `D-63`), pass-through hook receiver, and opt-in MCP observer (`26`, `ADR-0058`) | Nothing (`grdr-kit-service`, `grdr-kit-hook`, `grdr-kit-mcp` obey `[kit]` closure) |
| 3 | `grdr-sensor-macos`, `grdr-sensor-windows`, `grdr-update`, `grdr-broker` | OS back ends; pack verifier and TUF client behind `UpdateTrust`; hook broker library (07). The shim contains provider processes through `grdr-peer-os`, never through an OS back end | The daemon for the OS back ends; the pack format for `grdr-update`; the shim for `grdr-broker` |
| 4 | `grdr-uplink`, `grdr-updater`, `grdr-approve`, `grdr-proxy` | Section 1; `grdr-proxy` with only the OTLP receiver, so untrusted telemetry stays out of the privileged daemon (R-68) | The daemon; `grdr-update` for the updater |
| 3 | Other `grdr-sandbox-*`, `grdr-export` | Launch sandbox back ends; export sinks and the local feed | `SandboxBackend` port and the launcher for the sandboxes; sensor and content packs for `grdr-export` |
| 4 | `grdr-mcp`, `grdr-run`, `grdr-tray`, `grdr-desktop` | Section 1; the desktop app only if S-19 passes; `grdr-proxy` gains its network-proxy functions | The daemon; the desktop app also requires `grdr-ui-model` and S-19 |
| 3 | `grdr-rel-sqlite`, `grdr-rel-postgres`, `grdr-lake`, `grdr-bus-log`, `grdr-blob` | Server port adapters (section 6) | `grdr-ports`; S-02 for the lake, S-03 for the log bus |
| 4 | `grdr-server`, `grdr-acp` | Section 1; the ACP wrapper of 07 | Core; wire; the server port adapters |
| 3 | `grdr-integrations` | Integrations host for manifests and WebAssembly components, server only (D-40) | `grdr-server` |
| 3 | `grdr-bus-nats`, `grdr-identity`, `grdr-judge-*` | `distributed` bus; token service and broker; judge back ends | The `distributed` profile for NATS; the launcher and the server's `identity` and `keys` targets for the broker; the judge back-end trait for judges |
| 1 | `grdr-review` | Sans-IO review stage: 18's priority score from pack weights, sample, framing, judge-output validation; consumed by the `review` target, the `grdr` CLI and embedding hosts (19, R-67). The deterministic priority score and sample serve the review queue; judge-output validation is used once an organisation selects a judge back end (D-29) | The server's review queue |
| 4 | `grdr-infer` | Section 1 (19, R-67) | 16's `DetectorPort` ML adapters; runs only where the ML tier is enabled |
| 3 | `grdr-driver-windows` | Own release train (D-17) | The Windows sensor and trust-core review; an EV certificate and Microsoft's hardware programme through a sponsor or partner (D-17) |

**Same-layer edges** (the complete list; adding one is an RFC). Layer 0: `grdr-schema` to `grdr-proto`. Layer 1: every crate except `grdr-fastpath` to `grdr-model`; `grdr-core` to `grdr-discover` and `grdr-fastpath` (table layout only); `grdr-discover` to `grdr-crypto` and `grdr-model`; `grdr-session-join` to `grdr-crypto`, `grdr-discover` and `grdr-model`. Layer 2: `grdr-ports` to `grdr-ports-kitkey` (optional, for `kit`); `grdr-ports-testkit` to `grdr-ports` and `grdr-ports-kitkey`; `grdr-wire` to `grdr-crypto` and `grdr-ports` (`Clock` trait only, RFC 0003 / ADR-0040); `grdr-wire-testkit` to `grdr-wire`; `grdr-egress` to `grdr-wire` (the dialer's internal address definition, #417); `grdr-mcp-relay` to `grdr-strings` (`#978`); `grdr-messages` to `grdr-strings` (D-69). Layers 3 and 4 have none: adapters meet only in a program, and no program depends on another.

**Modules inside `grdr-core`.** A module becomes a crate when it gains a second consumer or a different licence (for example `grdr-discover` for YAML/discovery and `grdr-session-join` for rule-free correlation consumed by the telemetry kit). Until then ARCH-013 holds the intra-crate import table: `analyze`, `session` (rule overlay), `policy` and `detect` import no sibling `grdr-core` module, while `compile` and the `step` orchestration in the crate root import them. Across workspace crates, these modules read layer 0 alongside layer 1 `grdr-model` (`compile` also reads `grdr-fastpath` table layout): `analyze` imports layer 0 `grdr-schema` (for `Code`, `Coded`, `Bytes`, `Count` and `ANALYZE_*` bounds) alongside `grdr-model`, and keeps `brush-parser` (`default-features = false`) as a private normal dependency behind ARCH-007 encapsulation (RFC 0015, ADR-0049); `policy` (`grdr_core::policy`) imports layer-0 `grdr-schema` (`cedar`, `codes`, `limits`) alongside layer-1 `grdr-model` (re-exporting the shared pure `derive` and `degrade` contract types so `grdr-policy-ref` links only `grdr-model` with zero `grdr-core` or `cedar-policy` dependency) and takes `cedar-policy` (`default-features = false`), a listed ARCH-004 content parser whose public `cedar_policy::{Schema, Request, Entities}` exposure on `grdr-core` is tracked under ARCH-007 solely while `grdr-core` stays `experimental` in `surfaces.toml` (opaque wrappers are required before `beta` or `stable` graduation, D-60; RFC 0013, ADR-0053). A split is then a file move; promoting a shared type to `grdr-model` or splitting `analyze` into its own crate for another layer 1 consumer goes through an RFC without adding a same-layer edge to `grdr-core`. Documents that write `grdr-policy` or `grdr-session` mean the module.

**Public crates** (spine section 5) are layers 0 to 2, except the generated `grdr-messages`, plus the telemetry kit crates (`grdr-kit-schema` and `grdr-kit` as `0.x` `experimental` per `ADR-0058`): published, semver-checked, changed by RFC (D-61), each with its own version line (section 7); `grdr-ports-kitkey` is published with `surface = "internal"` so that `grdr-ports` can be published with its optional dependency (it promises no stability to any other dependent; RFC 0002 Rule 1). All other Layer 3 and Layer 4 crates are unpublished. Test and tool crates (`grdr-policy-ref` in 12, `grdr-schema-lint` in 04, `grdr-conformance` in 07, `grdr-interface-gen`, the interface generator of D-69, and `grdr-cabi-testkit`, the C header and ABI generator of `ADR-0034`) carry `layer = "tool"`: they may depend on any layer and are never linked into a layer 4 program.

Each crate declares `[package.metadata.grdr]`: `layer`, `privilege` (`privileged`, `sandboxed`, `untrusted`, `none`), `surface` (`public`, `internal`) and `renders` (`person`, `agent`, `none`: whether the crate produces text or layout someone reads; interface checks UX1 to UX8 read it). On a library, `privilege` is derived from the programs that link it (layer 0 to 2 libraries carry `none`): `privileged` selects checked arithmetic (section 10) and ARCH-004's closure, and does not move a crate into `security/trust-core.paths` (which follows D-63's categories in `design/02` Interfaces). This metadata and `architecture.toml` are gate configuration under D-63.

**Lint rules** (the architecture lint, gate V04, run in CI):

| Code | Rule | Mechanism | Fix the message states |
|---|---|---|---|
| ARCH-001 | Layer N depends only on layers below N, plus listed same-layer edges; nothing depends on a `tool` crate except as a dev-dependency | `cargo metadata` graph | Return an `Effect`, or add a port method and let the program pass the adapter in |
| ARCH-002 | Layer 3 crates never depend on each other | Graph | Move the shared trait or type to layer 2; join the adapters in the program |
| ARCH-003 | Layers 0 and 1 contain no I/O, async runtime, clock or randomness source. In the Rust crates that are workspace members, at layers 2 to 4, only the clock reader calls a system clock and only the randomness reader reads the system generator. `architecture.toml` names the two readers, and the calls and crates the rule refuses, as it names ARCH-004's decoders: the clock reader is the crate `grdr-os-clock`, the randomness reader the `random` module of `grdr-crypto`, which holds `OsRandom`. Outside the rule: the eBPF crate (`member = false`), the `tool` crates, and `grdr-driver-windows`, which is C with the WDK (08 section 6) | Architecture lint scan: outside the named readers it refuses a clock or system-generator call, a `clippy::disallowed_methods` allow over one, and a direct `getrandom` or `rand` dependency. Layers 0 and 1 also get disallowed methods and banned crates, and layer 1 builds for `wasm32-unknown-unknown` | Take the value as an argument (`now`, `entropy`) or return an `Effect`; above layer 1, use the `Clock` and `Entropy` the program passes in |
| ARCH-004 | The closure of a `privileged` program and of `grdr-hook` contains no content parser: not `grdr-core`, `grdr-llm-proto`, `grdr-mcp-proto`, `cedar-policy`, `yara-x`, `rsigma-*`, `serde_json`, `regex`. Two decoders are allowed and named in `architecture.toml`: the generated protobuf codec for IPC frames, and, in `grdr-updater` only, `grdr-update` with its TUF metadata parser | Graph; manifest and `security/trust-core.paths` coverage check (fails a layer 4 program with `privilege = "privileged"` that no glob of `security/trust-core.paths` covers; a privileged library outside it passes, ADR-0046) | Parse in `grdr-engine` and hand the privileged process a fixed-layout result |
| ARCH-005 | Store, bus and object-store drivers appear only in their adapter crate | Graph; `cargo deny` bans | Call the port; add a port method if one is missing |
| ARCH-006 | Cryptography crates appear only under `grdr-crypto` | Same | Call `grdr-crypto`; a new primitive is a trust-core change there |
| ARCH-007 | A `public` crate exposes no `internal` type and no unlisted third-party type | `cargo public-api` diff | Wrap it in a `grdr-model` type, or list it in `surfaces.toml` by RFC |
| ARCH-008 | Layer 1 has no Cargo feature that changes a verdict (allowed: `std`, `serde`, `arbitrary`, `test-util`, and `jit`, which selects the YARA-X back end and is held to identical output by the golden vectors) | Manifest scan | Make the switch bundle data or a `HostProfile` field |
| ARCH-009 | No brand, product, company or vendor name string outside `brand/` | Text scan of product source (code, HTML, installer, packaging, unit and SDK files; comments, tests and the files a generator registers excepted) for the manifest's Class B and C values and domain, listed once by `grdr_schema::brand` in the generated `contracts/interface/generated/brand-literals.json` (`scripts/brand-literals.mjs`, run by `check-architecture.mjs` and the commit gate on committed blobs); exceptions in `contracts/brand-literals-allow.toml` name an open owning issue and pin each file's values and count, so they only shrink | Read the string from the brand manifest (`grdr_schema::brand`) |
| ARCH-010 | A server target module imports no other target module | `use` scan | Call the generated `grdr.internal` service or a port |
| ARCH-011 | Default members build with stable Rust and no kernel, Swift, Node or GPU toolchain | Clean-container job | Take the crate out of `default-members` or fetch the prebuilt artefact |
| ARCH-012 | `VerifiedBundle::assume_verified` is called only from `grdr-crypto`, `grdr-update` and the documented FFI entry | Call-site scan | Obtain the bundle from `grdr-update`; tests use the fixtures in `grdr-ports-testkit` |
| ARCH-013 | A `grdr-core` module imports only what its row in the import table lists | `use crate::` scan | Move the shared type to `grdr-model`, or pass the value in from `step` |
| ARCH-014 `tier0-no-port` | A tier 0 server handler (`decide`, `approve`) holds no relational, bus, lake or blob port handle; its writes go to the tier 1 outbox (20) | Handler signature scan, plus 20's runtime trace | Serve from memory and hand the write to the outbox |
| ARCH-015 `tenant-path` | Every method of a storage port trait takes or returns a tenant witness (RFC 0002 Rule 3) unless `architecture.toml` lists it as deployment-scoped; a listed deployment-scoped method that returns tenant data takes a `PortsCall`; no input type of a port method has an `OrgId` field except `MemberCursor`; and no query, statement SQL text or object key is built outside an adapter crate: a repository declares statement names, access and parameter types, and each relational adapter crate holds each statement's SQL text per dialect, keyed by repository and name, as it holds its migrations' SQL (21) | Port signature and input-type scan against `architecture.toml`'s deployment-scoped and exemption lists; fixture that builds SQL outside an adapter | Take a tenant witness minted through a handle of `tenant::start` (or pass `PortsCall<Self>` on a listed deployment-scoped method), keep `OrgId` out of port inputs, and place statement SQL inside each relational adapter crate |
| ARCH-016 `rune-leaf` | `rune` and `wgpu` appear only in the closure of `grdr-desktop`; `grdr-tray`, `grdr-approve` and `grdr-ui-model` link neither (28) | Graph | Move the logic into `grdr-ui-model` and keep only rendering in `grdr-desktop` |
| ARCH-017 `code-registry` | Every error variant is bound to an entry in `schema/codes/<area>.toml`; no `GRDR-` literal outside generated code; every registered code is constructed somewhere | Architecture lint scan of the error enums against `schema/codes/` | Add the code to `schema/codes/<area>.toml`, then use the generated constant |
| ARCH-018 `one-retry` | No retry crate (`backoff`, `backon`, `tokio-retry`, `retry`, `again`, `exponential-backoff`); no sleep inside a loop outside `grdr-ports::retry` | `cargo deny` bans; ast-grep | Name a `[retry.<name>]` policy in `limits.toml` and call `retry::run` |
| ARCH-019 `no-literal-bounds` | No `Duration::from_*(<literal>)`, `with_capacity(<literal>)` or `bounded(<literal>)` outside generated limits and tests | ast-grep | Add the bound to `limits.toml` |
| ARCH-020 `ids-through-model` | Ids are minted only by `grdr-model`'s id constructor from injected clock and entropy; `Uuid::new_v4` and `now_v7` are disallowed elsewhere; `ulid`, `rusty_ulid` and `nanoid` are banned | Clippy disallowed methods; `cargo deny` bans | Mint through `grdr-model` (04 section 3) |
| ARCH-021 `endpoint-is-config` | No `http://`, `https://`, `wss://`, host-name, domain, email or IP literal outside `brand/`, the configuration schema's defaults, tests and external-dialect fixtures; every destination is a configuration key and appears in `grdr egress` | Text scan; structure rule S7 in review | Add a configuration key whose default comes from the distribution's brand manifest or `dist.toml`, so a self-hosted or air-gapped install sets its own (P16) |
| ARCH-022 `json-from-proto` | Every machine-readable document we emit (`--json`, view-models, doctor and support-bundle manifests) is a protobuf message in proto3 JSON; `serde_json::json!` and hand-derived serialisation of emitted types are disallowed in layer 4 and `grdr-ui-model`, except external-dialect crates listed in `architecture.toml` | Clippy disallowed macros; ast-grep | Define the message in `proto/grdr/<area>/` |
| ARCH-023 `cli-registry` | Every command, flag, exit code and `--json` type comes from `interface/cli.toml`; each command has a golden text test, a golden `--json` test and its `cli.*` tokens; `main` returns the generated `ExitCode` and nothing calls `std::process::exit` | The interface generator against `interface/cli.toml` | Add the command to `interface/cli.toml` with its golden tests and `cli.*` tokens |
| ARCH-024 `strings-closure` | Only `grdr-strings` depends on `icu*` crates; its `pack-text` feature is enabled only in `grdr-engine`, `grdr-server` and `grdr`, never in a `privileged` program; `grdr-hook` links neither `grdr-strings` nor `grdr-messages` | Graph | Return a `MessageRef`; let the reader format it |
| ARCH-025 `one-dialer` | Outbound network connections are opened only through `grdr-wire`'s `Dialer`; local endpoint connections are opened only through `peer_auth::open` over a `Connector` of `grdr-ipc-os` (socket connects, pipe opens, and HTTP, TLS or WebSocket clients built without those seams are disallowed elsewhere; local IPC is not egress, so `grdr egress` does not list it; P16, RFC 0003) | Clippy disallowed methods and types | For outbound network destinations, take the `Dialer` the program passes in and connect through it, so `grdr egress` lists the destination and isolated mode applies; for local endpoints, connect through `grdr_wire::peer_auth::open` over a `grdr-ipc-os` `Connector` |
| ARCH-026 `operator-no-content` | The `operator` module of `grdr-server` depends on no content read of the Events port and no content-key unwrap of the Keys port (20 section 16.2) | Graph | Call `control`'s lifecycle functions or the operator API, never a content path |
| ARCH-027 `os-adapter-only` | Only a crate listed in `architecture.toml` as an OS adapter crate or an FFI crate may depend directly on a raw OS binding (`windows-sys`, `windows`, `libc`, `rustix`, `nix`) or carry a `[lints]` table other than `workspace = true` (section 10) | Manifest and graph scan against `architecture.toml`'s OS adapter and FFI crate lists | Move the call into the OS adapter crate that owns it and call its safe API; to add a new crate to the list, open an RFC (D-61) |
| ARCH-028 `wire-seams` | Implementations of `grdr-wire`'s `Link`, `Connector`, `Acceptor` and `PeerReader` seams are confined to the crates `architecture.toml` lists (`grdr-ipc-os`, `grdr-peer-os`, `grdr-wire-testkit`), test targets, and embedder link crates (`Link`, `Connector`, `Acceptor` only; never `PeerReader`) admitted through `dist.toml` `[links]` after passing `check_links` and `check_acceptor` (RFC 0003, ADR-0051) | Source parser and `cargo metadata` scan over the workspace and distribution closure against `architecture.toml` and `dist.toml` | Move local link implementations to `grdr-ipc-os` (or admit an embedder transport crate via `dist.toml` `[links]`), move OS peer readers to `grdr-peer-os`, and pass `grdr-wire::peer_auth::open` or `accept` rather than implementing wire seams in a program |
| ARCH-029 `context-mint` | Syntactic handle rule: `tenant::start`, `Setup`, handle types (`TokenMinter`, `Consumer`, `ConsumerSubscription`, `MemberReadAuthority`, `JobSteps`) and `for_kit` / `KitAuthority` appear only in the modules `architecture.toml` lists for each name (each matching `security/trust-core.paths`), with no glob import of `tenant::authority`, re-export, alias, `macro_rules!` reference, unlisted or public struct field, or non-literal `include!` (RFC 0002 section 2) | Source parser without macro expansion or typed front end over `mod`, `#[path]`, literal `include!` and `cargo metadata` on the workspace and distribution closure | Build handles only in the composition root (`tenant::start`) and keep handle types inside the listed trust-core runner modules |
| ARCH-030 `transaction-type` | An adapter type named as `ReadTx` or `WriteTx` has no public field, no public function returning it outside its adapter trait implementation, none of `Default`, `Deserialize`, `From`, `TryFrom` and `FromStr`, and no public method taking SQL text (`&str`, `String`, `Cow<str>`) or returning or borrowing a driver session or connection type listed in `architecture.toml` (enums whose variants each hold such a type pass; RFC 0002 section 2) | Source parser without macro expansion or typed front end and `cargo metadata` on adapter crates in the workspace and distribution closure | Keep the session private in the adapter transaction type and expose only `StatementRunner` through `statements()` |
| ARCH-031 `testkit-scan` | An adapter crate's `testkit` feature adds only a `testkit` fixture module and hook statements of the form `::grdr_ports_testkit::reach(StopPoint::<point>).await?`, with no other `cfg` or `cfg_attr` or `cfg!` for `testkit`, no build script, no non-optional `[features] testkit` entry, no rename or impersonation of `grdr-ports-testkit`, and no edition below 2018 (RFC 0002 section 5) | Macro-expanded code comparison between conformance and program builds plus `cargo metadata` on the workspace and distribution closure | Move non-testkit build scripts or code out of the `testkit` feature and keep hook statements in the required `::grdr_ports_testkit::reach` form |
| ARCH-032 `forbid-unsafe` | Every workspace crate other than the OS adapter and FFI crates listed in `architecture.toml` declares `#![forbid(unsafe_code)]`; first check only alongside the macro-expanded `unsafe` register check over closure crates that depend on `grdr-ports` (RFC 0002 Rule 12), plus the interim dependency rule until the register check lands | Source and manifest scan on the workspace and closure compile with `unsafe_code` forbidden | Declare `#![forbid(unsafe_code)]` (or inherit workspace lints) and keep `unsafe` inside the listed OS adapter and FFI crates |
| ARCH-033 `agent-from-catalogue` | No catalogue agent id as a string literal in non-test Rust under `crates/` and `programs/` outside the explicit generated path list and shrinking `contracts/agent-literals-allow.toml` (P14) | `scripts/agent-literals.mjs` in `scripts/check-architecture.mjs` | Read agent names, layouts, flags, and capabilities from `packs/catalogue/agents/` or `packs/lists/` instead of matching an agent id in code |

Lint register assignment (`#1688` comments `7056005677` and `7080478216`): this table is the single register of `ARCH-NNN` numbers; `ARCH-027` is `os-adapter-only` (`#1751`), `ARCH-028` is `wire-seams` (RFC 0003, [ADR-0051](../decisions/ADR-0051-the-grdr-wire-slice-0-surface-adopted-by-rfc-0003.md), `#2066`), `ARCH-029` to `ARCH-032` are registered by RFC 0002 ([ADR-0033](../decisions/ADR-0033-grdr-ports-slice-0-surface-by-rfc-0002.md)), and `ARCH-033` is `agent-from-catalogue` (`#373`).

Every message has four parts: what was found, why the rule exists, the fix, the escape route.

```text
error[ARCH-001]: `grdr-core` (layer 1, core) depends on `grdr-store-local` (layer 3, adapter).
  why: core crates take data in and return data, so the same code replays on the server and embeds in other products.
  fix: return what you need written as an `Effect` in `Output`, or add a method to a port in `grdr-ports`
       and let the layer 4 program pass the adapter in. See docs/architecture/ports.md.
  if the layer assignment is wrong: open an RFC (D-61). Do not edit architecture.toml in this change.
```

### 3. The core contract (D-05)

This contract governs Guardrails' internal decision core (`grdr-engine`); external security products integrate via the output-only Agent Telemetry Kit (`grdr-kit`, `docs/spec/telemetry-kit/`, `26`, `ADR-0058`).

```rust
impl Engine {
    pub fn load(bundle: &VerifiedBundle, host: &HostProfile) -> Result<(Engine, LoadReport), LoadError>;
    pub fn step(&mut self, input: Input<'_>, now: Timestamp, entropy: &mut dyn Entropy) -> Output;
    pub fn interest(&self, session: Option<SessionId>) -> InterestSet;
    pub fn snapshot(&self) -> StateSnapshot;
    pub fn restore(bundle: &VerifiedBundle, host: &HostProfile, s: &StateSnapshot) -> Result<Engine, LoadError>;
}
```

- `Input`: `Event`, `ActionRequest`, `Grant`, `ResponseCommand` or `Tick`. `Output`: an optional `Decision`, new events (facts, labels, findings), `Effect`s for the host (expectations, actuator requests, label-projection and interest-set changes) and diagnostics.
- `Decision` is the verdict message of 12 (`grdr.policy.v1alpha1.Verdict`): verdict, obligations, rule ids, session-state sequence number, cache key with scope and expiry, and a `not_evaluable` list. A rule whose inputs the `HostProfile` cannot supply is listed there and never passes silently (D-60). `step` on an `ActionRequest` calls the `policy` module's decision function (12).
- `InterestSet`: fixed-format tables (process scope, paths, hosts, ports) a host compiles into its own filters.
- Determinism: the same bundle digest, snapshot, input sequence, `now` sequence and entropy seed give byte-identical output on every target.
- The core does not verify signatures. A host verifies through `grdr-update` or its own verifier and constructs `VerifiedBundle`, which is why embedded builds need no trust roots.

### 4. Process topology (D-20, D-48)

Both endpoint topologies run the same processes; only the account differs.

| Process | `user` | `protected` | Network | Untrusted input |
|---|---|---|---|---|
| `grdr-daemon` | User service | root, LocalSystem | None | IPC frames (payload bytes opaque); fixed-layout sensor events |
| `grdr-engine` | User, sandboxed | Dedicated account, sandboxed (seccomp and Landlock; macOS sandbox profile; AppContainer or restricted token) | None | All content |
| `grdr-uplink` | User | Low-privilege account | Server and the origins in `updates.sources`, through the `Dialer` | Replies, opaque downloads |
| `grdr-proxy` | User | Low-privilege account | Loopback listener; upstreams the agent named | OTLP from agents (R-68); model and MCP protocols |
| `grdr-infer` | User, sandboxed | Low-privilege account, sandboxed | None | Text from the engine |
| `grdr-updater` | User | Privileged, on demand | None | Signed metadata, size-capped |
| Shim, wrappers, CLI, tray, desktop | Caller's session | Same | None | None |

1. **Hub and spoke.** Every local process holds one connection, to the daemon, which authenticates the peer (kernel credentials and process handle, pipe token or audit token; never a PID) and routes by message type. Payloads it does not need stay opaque.
2. **Supervision.** Every long-lived process runs under a supervisor: the daemon under the OS service manager, its children under the daemon, and the tray and `grdr console serve` under the user session's service manager, with 11 section 6's crash-loop ladder and safe mode. Each journals its state changes, so a restart resumes rather than repeats (the spool, leases and settings revisions already do). The daemon restarts the engine at 1.3 times its memory budget or after three consecutive deadline misses (both targets, in `limits.toml`). While the engine is down the daemon answers from the floor table: fail-closed classes deny, the rest follow the pack's loss-of-sensor setting, and the state is Degraded (D-15).
3. **One session monitor.** Session rules run in the engine. Each label or grant change returns as an `Effect`, which the daemon applies to its fixed-layout projection before it acknowledges the observing control point, so the floor table reads current enforcing labels (D-09; 12). `grdr-proxy` builds actions and facts with the parsers, then asks the engine for the decision through the daemon. The full core runs inside a proxy only in the server's `gateway` target, which owns its sessions.
4. **Who verifies.** The uplink stages opaque bytes. `grdr-updater` verifies them under the right root, checks `min_engine` and the signer class, and writes the pack store. A fresh engine instance that has read nothing but the verified bundle compiles it and runs its self-tests and the narrowing check (12). The daemon swaps the tables in between decisions and keeps the last-known-good pointer (11).
5. **Local console.** A per-logon-session `grdr console serve` process binds loopback under D-43's rules as a client of the daemon's local API. The privileged daemon binds no HTTP listener.
6. **The seam is never optional.** The smallest endpoint build already runs daemon and engine as two processes.

**Server** processes follow the profile (D-33): one process in `embedded`, N identical replicas in `ha`, one process per target in `distributed`, so tier 0 scales and fails apart from tiers 1 and 2. **Embedded:** the host owns the processes (D-41 L3, which requires an embedding partner).

### 5. Four flows

**5.1 Decision path for one tool call**

```mermaid
sequenceDiagram
  participant A as Agent harness
  participant H as grdr-hook
  participant D as grdr-daemon
  participant E as grdr-engine
  participant O as OS control point
  A->>H: pre-tool hook, JSON on stdin
  H->>D: Decide (raw bytes), 250 ms acknowledgement timer
  D->>D: peer check, derive process key, resolve session, kill or freeze state
  D-->>H: DecideAck
  D->>E: forward with deadline
  E->>E: translate, normalise, analyse, session rules, Cedar, grant lookup
  E-->>D: Decision and effects (floor table on a deadline miss)
  D->>D: apply effects, register expectation, sign receipt, append to spool
  D-->>H: DecideResponse with verdict, reason, remedy
  H-->>A: agent dialect reply (fail-safe table if no acknowledgement)
  A->>O: tool runs (exec, open, connect)
  O->>D: effect from the session container
  D->>E: unmatched effects for scoring
```

1. The shim verifies the owner of the daemon endpoint, then sends `Decide` with the raw payload (`grdr.decide.v1alpha1`, 07).
2. The daemon checks the peer, derives the process key itself, maps it to a session container, assigns the tool-call id, and denies at once if a kill or freeze covers the session. It then acknowledges; the acknowledgement is what the shim's 250 ms limit measures (D-14; 07).
3. It forwards to the engine with a deadline (07 sets it: the caller's `deadline_ms` minus 50 ms; 12 defers to 07). On a miss it answers from the floor table: fail-closed classes deny, the rest follow the pack's loss-of-sensor setting (D-15).
4. The engine translates the dialect to a canonical action, runs normalisers (`resolved`, `unresolved`, `malformed`; D-10) and analysers, applies session rules synchronously, evaluates each policy layer in Cedar with deny-wins, and looks up grants.
5. The daemon applies the returned effects: the label projection, and the expectation bound to the tool-use id and process key. Where verdict providers are registered, it fans the engine's minimised provider request out to them and merges deny-wins (07). It signs the receipt and appends it to the spool.
6. With no acknowledgement in 250 ms, or by the deadline in a valid update-handover marker (never beyond 2 seconds), the shim decides from its fail-safe table, which the privileged service compiles on the device and signs with a device-local artefact key (D-14; 21); it always returns within 2 seconds. `STEP_UP` is a denial with a retry token (D-07; 18).
7. The OS control point judges each effect against floor rules and the expectation. Floor rules are evaluated by `grdr-fastpath` in the daemon, or in kernel maps compiled from the same table, with no engine round trip. OS-side blocking requires a sensor tier that can block on that platform (D-17, D-18, D-19). Where the control point only observes, an unmatched effect is scored against the housekeeping profile and may raise a finding (D-13). Detections run asynchronously on the same events.

**5.2 Telemetry path from sensor to console**

1. A collector emits a fixed-layout event, filtered at source by the interest set (in the kernel where the back end allows).
2. The daemon stamps the envelope (id, organisation, device, epoch, lane, sequence, session) and sets `source` and the provenance grade from the authenticated peer. An event the engine returns carries at most the grade of the input it came from, so a compromised engine cannot mint a kernel observation (P3; grades and lanes: 04).
3. The engine enriches, applies the capture level per `data_class`, builds roll-ups (D-52), and sends full-fidelity records to the daemon.
4. The daemon, the only writer of every lane (R-08), writes the flight recorder and local history, appends the upload projection to the hash-chained spool and signs each batch head (D-39).
5. `grdr-uplink` posts acknowledged batches (D-36); loss becomes a gap event.
6. `ingest` verifies the device, takes the organisation from the credential, re-pseudonymises principals with a key the device never holds (D-51), applies quota, de-duplicates, appends to the bus and acknowledges.
7. `detect` consumes the bus in session order; `store` builds the lake; `control` keeps session summaries; `query` and `api` serve the console.

Standalone stops after step 4; the local console reads local history through the daemon. Steps 5 to 7 require the server.

**5.3 Control path for a policy change**

1. An author edits a pack draft in the console or pushes to the locked git source; `control` stores an audited draft.
2. `control` validates against the Cedar schema, computes the semantic diff and checks ceilings (D-11).
3. Replay runs the draft through the same `grdr-core` on history; rules that read content replay on devices and return counts.
4. A widening change needs an approver other than the author at the class's minimum approval grade (D-31, D-55). A narrowing change needs none but is staged.
5. `content` assembles the bundle per group, proves that it compiles and loads in every supported engine version, and has it signed under the deployment root through the Keys port (22). Compiled tables (floor, fail-safe, interest sets) are not shipped; each device compiles them from the verified bundle (12).
6. `control` opens a rollout; its fleet service (D-36) announces the desired digest.
7. The device downloads to staging, then verifies, compiles and activates as in section 4 item 4, keeping last-known-good (11). It reports applied or failed; gates promote or halt.

Standalone runs steps 2, 4 and 7 on the device: `grdr policy check` validates, the change is a proposal approved at the class's minimum grade (D-31; in the user profile the disclosed time lock may stand in for G1), and the daemon signs the layer document under the local deployment root (12, 21) before the same activation.

**5.4 Update path for a content pack**

Four channels use the one pack type, each with its own rings: binaries; schema and policy; detection content; native agent configuration (D-37). `kind` in the manifest names the channel. Only the project root authorises binaries; the deployment root authorises policy and configuration.

1. A change, first-party or community, lands in the content repository by squash merge once the evaluators its risk tier requires have passed and CI is green (D-61, owner instruction 7); CI loads the pack in the production interpreter of every supported engine line and runs the benign and attack corpora.
2. The release job writes the manifest (`kind`, `format_version`, `min_engine`, `requires_capabilities`, fields and data classes read), signs it (22, 24) and publishes it to the update repository as an immutable, content-addressed target, which any origin in `updates.sources` can serve: a CDN, an internal mirror or a static file server (22 section 6.4; P15, P16). Indicators use the rapid lane and still bake.
3. In platform shapes `content` mirrors, re-validates against named engine builds and assigns rings; a partner does the same with the content relay (D-60).
4. On the device the pack is staged, verified, compiled and activated as in 5.3 step 7. The crash-loop ladder never relaxes fail-closed classes (D-37).
5. Named gates halt automatically. In a deployment the operator resumes a halted rollout (22 section 7.3); the project's own rings resume only through a new release that passes the gates again (owner instruction 7).

### 6. Ports and profiles (P6, D-34)

| Port | `embedded` | `ha` | `distributed` | Owner |
|---|---|---|---|---|
| Relational | SQLite | PostgreSQL 18 | PostgreSQL 18 | 20 |
| Events | Lake, local disk | Lake, object storage | Lake, object storage | 20 |
| Bus | Log on relational | Log on relational | NATS JetStream | 20 |
| Blobs | Filesystem | Object storage | Object storage | 20 |
| Jobs | Step journal on relational | Same | Same | 20 |
| Keys | `local`, `kms` | `local`, `kms` | `local`, `kms` | 21 |

P6's two-adapter limit counts per profile here, and per operating system for endpoint ports (R-66). `local` holds the root key on the server host: a key file (a Kubernetes Secret in the chart), a systemd credential that may be sealed to the host's TPM 2.0, or the OS keystore for `embedded` on Windows and macOS. `kms` has four back ends, each run through the port test kit: AWS KMS, GCP Cloud KMS, OpenBao Transit (also HashiCorp Vault Transit, through the `openbao` client 15 ships for `SecretStore`) and PKCS#11. The PKCS#11 back end runs in `grdr-keys-pkcs11`, a dynamically linked glibc helper reached over a peer-checked Unix socket, because the static musl server cannot load a vendor module and vendor modules commonly require glibc; it is trust core (D-63). Operator KMS and customer-managed key are key modes (D-35), not adapters. No profile needs a cloud KMS or a route out; `preflight` warns when `local` holds the root in `ha` or `distributed`.

`grdr-server` compiles every release-gating adapter into one binary; `server.profile` selects the whole row set. Naming an adapter the profile does not include stops the start, as does a second organisation on `embedded` (D-34):

```text
error[GRDR-CFG-0007]: bus adapter `nats` is not part of profile `ha`.
  Profiles are tested as a whole: embedded, ha, distributed. Use `server.profile = "distributed"`,
  or build a distribution that includes a contrib adapter (docs/product/how-to/write-a-storage-adapter.md).
```

Endpoint ports are chosen by operating system and capability probe: `SensorBackend`, `Actuator`, `SandboxBackend`, `KeyStore`, `UpdateTrust` (the TUF client), `Clock`, `Entropy`, `Meter`, `JudgeBackend` (the trait, D-29), and `SecretStore` (for the credential broker, D-27). Telemetry kit deployments compose the observe-only OS sensors through `grdr-sensor-host` configured by `SensorHostConfig` (26, `ADR-0058`).

Storage port traits in `grdr-ports` are sealed (`seal::Sealed`); adapters implement the corresponding adapter traits (`grdr_ports::adapter`) and are admitted once at start-up via `Setup::admit` (`Admitted<A>`, RFC 0002 Rule 12). Adapters enter a build through a **distribution manifest** (`dist.toml`: adapter crates and types, fixture builder functions, fixture environments, `not_applicable` optional faults, brand manifest, signing identity), the mechanism a rebuilt white-label also uses (D-41 L6). The distribution build generates per-port dispatch over the listed adapters (using `Dispatch` where a method takes `PortsCall<Self>`) and runs each listed adapter's conformance tests against `grdr-ports-testkit` under `F: Fixture<Adapter = <listed type>>` in their own cargo invocation separate from program builds, admitting an adapter only on its own passing report (`NotApplicable` cases restricted to `not_applicable`). Contrib adapters are Tier 2 and never gate a release.

### 7. Versioning, compatibility and stability

| Surface | Version carrier | Compatible | Breaking | Gate |
|---|---|---|---|---|
| Protobuf | Package `grdr.<area>.v1alpha1`; renamed `v1` when the packages freeze before the server's first release (D-06; 04) | Add fields and enum values; unknown fields preserved; numbers never reused | New package; server accepts N and N-1 and ingests any sensor of the same wire major (D-58) | `buf breaking`; brief 23's eight evolution rules are normative |
| C ABI | `grdr_kit_abi_version()` + `expected_abi` checked at `grdr_kit_start` / `grdr_kit_connect` and `KitHello`; `grdr_sensor_macos` ABI version for macOS extensions | Additive exports; zero breaking field changes within a major | New major, 12 months overlap once stable (`D-60`) | Generated headers (`contracts/abi/grdr_kit.h`, `grdr_sensor_macos.h`) and `.abi.json` diffed via `grdr-cabi-testkit`; Go/.NET `--check`; `catch_unwind` at every export |
| Pack format | `format_version`, `min_engine`, `requires_capabilities` | New optional sections and capabilities | New major; packs published for every supported engine line | Pack corpus against every supported engine |
| Cedar schema | `schema_version`, namespace `Grdr` | New entity types, actions, optional attributes | Remove, rename or retype, by RFC | Strict validation of shipped policies; Cedar's published integration corpus on upgrade (12) |
| HTTP API | Package path, served as Connect, gRPC, gRPC-Web | AIP rules | New package; 12 months deprecation | `buf breaking`; OpenAPI diff |
| Local IPC | Packages `grdr.decide.v1alpha1` (07) and `grdr.local.v1alpha1` | Shim and daemon tolerate one release of skew, so update handover denies nothing (D-15) | Every other pair of local processes is same-release | Skew test in the update drill |
| eBPF object interface | Interface version in the object's manifest (10) | New maps and programs the back end may skip | New major; the endpoint package pins an exact object version and digest | Every supported object loaded by every supported back end across the kernel matrix (10) |
| Driver interface | `grdr.winkm` header version (08 section 6) | New message types; trailing fields behind a size field | New major; outside the daemon's accepted range the sensor runs at W1 and reports it | Driver interface tests in the matrix (08) |

Configuration keys and public crates follow the same additive rule, gated by a schema diff and `cargo semver-checks`. An engine that meets an unknown pack construct marks the rule not evaluable and reports it. It never fails the load and never treats the rule as passed.

**Component versions.** The public crates, the SDKs, the eBPF object and the Windows driver each carry their own SemVer line and changelog. The endpoint programs, server binaries, packages, images and charts share the product version, and a product bundle version pins the exact version and digest of every component tested together (24). release-please proposes every version from the Conventional Commit subjects; its release pull requests are squash-merged once CI is green, and release-please creates the tags (owner instructions 3 and 7).

**Compatibility is declared against contracts (D-71).** Every component declares in its build manifest the contract ranges it provides and requires, one entry per row of the table above plus the API package, for example `requires = { wire = "1", pack_format = ">=3, <4", driver_interface = "2" }`. The ranges are data (P14). The distribution build generates the release manifest's `compat` block from them; the bundle and its `compat` block are a TUF target, so a device, an air-gapped import and the operator plane read the same facts. One resolver, `grdr-compat`, is used by the updater, `grdr server preflight`, the operator plane and the release job: it refuses a combination outside the declared ranges before anything is activated, with a message naming the component and the contract that does not match. At run time the handshakes in the table (`Hello` capability bits, `grdr_abi_version()`, `min_engine` and `requires_capabilities`) degrade instead of failing: a missing capability makes a rule not evaluable and is reported (P9). `support.toml` generates the compatibility matrix CI runs: every supported sensor line against the server (N-2, N-1, N, N+1), every pack against every supported engine line, the driver and eBPF interface ranges, and the hops of the upgrade path. A change that breaks a declared range fails CI (gate V30) unless it also bumps that contract's major and adds the overlap its stability class requires.

**Stability classes (D-60).** Experimental: may change in any release. Beta: a break needs a deprecation release. Stable: additive-only within a major, 12 months of overlap. Every surface starts experimental. The event and API packages freeze as `v1` before the server's first release (D-06; 04) and then change only additively; at the same point the pack format, Cedar schema and configuration become beta. D-60 allows no stable label before one external pilot completes, so until then the frozen packages are labelled beta with the additive-only rule already in force. The telemetry kit C ABI (`grdr_kit.h`), `grdr.kit.v1alpha1`, `grdr-kit` / `grdr-kit-schema` crates, Go module, NuGet package, provider protocol and `docs/spec/telemetry-kit/` stay `0.x` experimental until that pilot (`#992`, `ADR-0058`). `surfaces.toml` records each class and generates the published table.

### 8. Build profiles and feature flags

Build profiles choose what is compiled, a different axis from the server profiles of section 6: the build profile `embedded` (telemetry kit) builds the redistributable kit library and kit programs (`26`) and is unrelated to `server.profile = "embedded"`. Building and publishing the `0.x` telemetry kit waits on no partner (`ADR-0058`).

| Profile | Produces | Rules |
|---|---|---|
| `sensor` | All endpoint programs for one target triple | Standalone is this build without enrolment state (D-01). A targeted install (D-23) is installer component selection plus configuration |
| `server` | `grdr-server`, one image | All release-gating adapters compiled in; server profile chosen at start |
| `embedded` (telemetry kit) | `libgrdr_kit` (`cdylib` + `staticlib`) + `contracts/abi/grdr_kit.h`, `grdr-kit-service`, `grdr-kit-hook`, `grdr-kit-mcp` | `[kit]` forbidden-crate closure in `contracts/architecture.toml` enforced by `check-architecture.mjs` (no daemon, server, uplink, store, bus, broker, sandbox engine, or `grdr-core`); pure-Rust hashing only (zero `aws-lc` symbols in static archive); permissive licences only (`security/deny.embedded.toml`); no trust root or brand manifest baked in |
| `fips` variant | The same artefacts with `grdr-crypto` linked to the AWS-LC FIPS module | Linux (static or shared) and Windows (shared only). macOS compiles but is not on AWS-LC's platform list, so no claim there. Lake Parquet modular encryption (`parquet` 60.2.0 `encryption` feature) hardcodes `ring::aead` internally (`pub(crate)` cipher traits with no provider hook), so FIPS-validated claims do not cover lake Parquet page/footer encryption yet. On 2026-11-09 the active certificate covered AWS-LC 3, version 4 was in process, and aws-lc-rs's documents disagree on which it binds (brief 23). The SBOM records the bound module version; "uses a validated module" is said only when that version holds an active certificate for the operating environment |

Cargo features exist only in layers 3 and 4 (`linux-bpf`, `macos-ne`, `macos-es`, `windows-wfp`, `rune-desktop`), plus `fips` in `grdr-crypto`, `jit` where YARA-X is linked (ARCH-008), and `kit` in `grdr-ports`, which only `grdr-ports-testkit` enables and no program's resolve may contain (RFC 0002 Rule 1). Prebuilt signed kernel objects are fetched as artefacts, so a default build needs no kernel toolchain. `default-members` are layers 0 to 2 except `grdr-ports-testkit`, `grdr-ports-kitkey` and `grdr-wire-testkit`, `grdr-store-local`, `grdr-agents` and the four programs `grdr-daemon`, `grdr-engine`, `grdr-hook` and `grdr`. Release and distribution builds build each program in its own cargo invocation (`cargo build -p <program>`), never with `--workspace` or at the root. There is no runtime flag service: a toggle is a configuration key with a stability class, removed when it stops varying. Release builds of programs use `panic = "abort"` only where the process's supervisor restarts it within the restart budget `limits.toml` names for it (11 section 1); since no non-test code has a panic path (section 10), the setting decides only what a defect costs.

### 9. Configuration

One schema, `grdr.config.v1alpha1.Config`, defined in protobuf so keys carry options (`data_class`, `security`, `env_ok`, `stability`). Files are TOML; MDM payloads carry the same keys as plist, registry policy or JSON. Configuration is how the software runs; modes, lists, capture level and loss-of-sensor behaviour are policy and travel in packs (D-11).

Layers in authority order, highest first:

1. Signed deployment configuration from the server (a pack; operator-signed content only narrows, D-31).
2. MDM source.
3. Install file and `config.d/*.toml` in the admin-owned directory.
4. User file (the only file layer in the `user` topology).
5. Environment (`GRDR_*`), for `env_ok` keys only.
6. Command-line flags.

Below all six sit the defaults, which are data in the schema, never literals in code, and which a distribution's brand manifest may override (owner instruction 26).

A layer may lock a key; the highest-authority layer that locks it wins. An unlocked key takes its value from the most specific layer that sets it: 6, then 5, down to 1, then the schema default. Keys tagged `security` ignore layers 4 to 6 in the `protected` topology, and widening one is a proposal under D-31. Endpoint table keys (the per-OS, per-profile, per-endpoint rows read by `grdr_wire::peer_auth::resolve`, whose defaults come from the brand manifest and platform path tables; RFC 0003) are `security`-tagged and organisation-scoped. `grdr config explain <key>` prints the value, its layer and what it overrode. On a server every key also carries a `tier` option, `boot` or `runtime` (D-70): boot keys come from layers 3 to 6 and the Helm values, runtime keys only from the runtime settings store (20 section 16.1), and a runtime key in a boot file stops the start. An unknown key stops a server start; a sensor ignores and reports one, because configuration must never stop enforcement.

**Server configuration has two tiers (D-70).** Boot configuration, in the install file, environment or Helm values, holds only what the server needs before its database is reachable: profile, listen addresses, references to the relational store, object store and KMS, and the operator listener. Every other server key is a runtime setting: a versioned revision in the relational store, validated against this schema (its `security` and `stability` options apply), changed through the operator plane or `grdr operator config apply`, and taken into effect without a restart; a target that fails its health check on a new revision returns to the previous one (20). A source lock makes git authoritative for chosen runtime keys, as for policy (D-11). `grdr config explain` prints the runtime layer and the revision or source lock that set the key.

### 10. Conventions

| Topic | Rule |
|---|---|
| Errors | One enum per crate, and one per port module in `grdr-ports`, which share `StoreFault` and `Refusal`; each variant is bound to an entry in `schema/codes/<area>.toml`: code `GRDR-<AREA>-<NNNN>` (four digits; `AREA` names the failing subsystem from `schema/codes/areas.toml`, never the surface that prints it), `reason` in UPPER_SNAKE (AIP-193), class (`input`, `policy`, `retryable`, `fatal`, `internal`), Connect code, the `code.<code>.message` and `code.<code>.fix` language tokens and a docs anchor. Every surface carries the same `grdr.common.v1alpha1.ErrorDetail` in its native slot (the API's `ErrorInfo` detail, the CLI's `error` object, RFC 9457 members at the proxy, JSON-RPC `data` at the MCP broker); no `GRDR-` literal outside generated code (ARCH-017); lint ids are `ARCH-NNN` and never carry `GRDR-`. No dynamic error type below layer 4. Every evaluator error maps to an outcome through the rule class's failure policy; in the `gateway` target it denies |
| Panics | No panic path in non-test code of any crate. `[workspace.lints]` in the root `Cargo.toml`, inherited by every crate, denies Clippy's `unwrap_used`, `expect_used`, `panic`, `todo`, `unimplemented`, `unreachable`, `indexing_slicing`, `string_slice`, `get_unwrap`, `panic_in_result_fn` and `exit`, and `arithmetic_side_effects` in layers 0 to 2 and privileged crates (checked or saturating arithmetic elsewhere where overflow is possible). Test code (`#[cfg(test)]` and `tests/`) may unwrap. Every fallible path returns a typed error with its code; the workspace deny lints fail a new panic path and review checks structure rule S6. A panic that happens is a defect with a regression test |
| Logging | Structured lines to the OS log and a rotating file. Log macros accept only `LogSafe` types, derived from `data_class`, so content and raw identifiers cannot be logged. Layer 1 returns diagnostics |
| Self-telemetry | Metrics through `Meter`, named `grdr_<component>_<thing>_<unit>`. Required: a loss counter per queue, enforcement state, deadline misses, fail-safe decisions, spool gaps (P9). Standalone exports none; `grdr doctor` reads them locally |
| Time | Layer 1 receives `now`. Above it, crates read time through the `Clock` their program passes in; only `grdr-os-clock`, which implements it over each operating system, calls a system clock (ARCH-003), with one recorded exception: the Windows named-pipe acceptor in `grdr-ipc-os` stamps `connected_at` (`FileTime`) as Windows system time on connect completion, compared only with the client process's creation time (`GetProcessTimes`) in `grdr-wire::peer_auth` and never otherwise read by a program (RFC 0003 Rule 5). Order is epoch, lane, sequence, never a timestamp |
| Randomness | Through `Entropy` only. The programs pass `grdr-crypto`'s `OsRandom`, the only reader of the system generator (ARCH-003); ids are minted by `grdr-model`'s id constructor from injected clock and entropy (ARCH-020) |
| Resource budgets | Every queue, map, cache, body size and recursion depth has a named bound and owner in `limits.toml`; unbounded channels are disallowed; every drop is counted. Memory targets, re-cut once measured on real endpoints: daemon 40 MB, engine 140 MB, uplink 20 MB, proxy 30 MB, tray 8 MB, local console (`grdr console serve`, while running) 12 MB (together the spine's 250 MB, which excludes the on-demand Rune window). Every IPC request carries a deadline. Frame cap 2 MiB, hook payload cap 1 MiB (07), with bounded argument capture (h05: a 2026 Santa advisory). A full queue applies backpressure instead of growing |
| Text | Every string a person or an agent reads is a language token (D-69); crates that render declare `renders`; the core returns `MessageRef`s and formats nothing; interface checks UX1 to UX8 (team/05 section 8) |
| Retries, timeouts and backoff | One `RetryPolicy` in `grdr-model` (pure: attempt number, injected entropy and the server's hint in, next delay or give-up out) and one executor, `grdr-ports::retry::run`, over the `Clock` port. Policies are named entries `[retry.<name>]` in `limits.toml`, `kind = "exponential"` (base, factor, cap, full jitter seeded by device id, give-up, retry budget) or `kind = "schedule"`, with `honour_hint`, which treats the server's `retry_after_ms` or `Retry-After` as a floor and adds jitter (P15); each policy also names its call timeout and circuit breaker. The owning document sets the values and every other document names the policy: `uplink-reconnect` and `update-download` (22), `webhook-delivery` (23), `export-delivery` (25), `provider-suspend` (07), `engine-safe-mode` (11), `judge-backend` (19), `playbook-step` (18), `relational-call`, `bus-append`, `object-store-call` and `keys-unwrap` (20), `console-live` (27). `webhook-delivery` and `export-delivery` are `kind = "exponential"` with `honour_hint` for the `failing` probe; the adaptive-concurrency drain of 23 section 8 replaces a per-message schedule. No retry crate and no sleep in a loop elsewhere (ARCH-018); at ten million endpoints this one type is what keeps every client jittered and honouring the server's hint |
| Recovery | A watchdog covers every blocking wait, and every external call goes through a retry policy, so it has a timeout and a circuit breaker; degradation is recorded and shown, never silent (P9); 11 section 6's fault suite proves each process's recovery |
| Values | Code only reads values from five data sources: the configuration schema (`grdr.config`, whose defaults are data), the brand manifest (`brand/brand.toml`), `limits.toml` (every bound, timeout, retry budget and threshold), the design tokens and the language tokens. Behaviour lives in packs and manifests (P7, P14); platform paths come from per-OS tables in configuration. Compiled code holds no domain, host, URL, port, email or IP address, product or company name (ARCH-009, ARCH-019, ARCH-021, structure rule S7) |
| Unsafe | `unsafe_code` is forbidden by the workspace lints except in the layer 3 OS adapter crates (`grdr-sandbox-engine`, `grdr-os-service`, `grdr-peer-os`, `grdr-ipc-os`, `grdr-os-clock`, `grdr-sensor-linux`, `grdr-sensor-macos`, `grdr-sensor-windows`, the `grdr-sandbox-*` back ends and `grdr-driver-windows`, as listed in `architecture.toml`) and the `grdr-kit` C ABI boundary (`ARCH-027`); only those listed crates may carry a `[lints]` table other than `workspace = true` (with `unsafe_code = "deny"` and reasoned `#[allow(unsafe_code)]` items, ARCH-027), and every `unsafe` block carries a `// SAFETY:` comment stating its invariant |
| State machines | Each lifecycle is an explicit state type: an enum whose variants own their data, transitions that consume one state and return the next, and an exit from every non-terminal state. No status, phase or mode field held as a string, integer or set of flags (structure rule S4, audit A01) |

### 11. Repository layout

| Path | Content | Owner |
|---|---|---|
| `proto/`, `schema/` | Protobuf sources; Cedar schema, error codes, limits, mappings, pack manifest schema | Core; RFC to change |
| `crates/` | Layers 0 to 3 | Core (layers 0 to 2, except `grdr-crypto` and peer authentication in `grdr-wire`, owned by the security squad, R-50); security squad (`grdr-peer-os`, R-50, trust core); endpoint squad (`grdr-ipc-os`, `grdr-os-service` and `grdr-sandbox-engine`, trust core, plus `grdr-store-local`); Linux, macOS, Windows, Gateway, Platform squads (layer 3) |
| `bpf/`, `platform/macos/`, `platform/windows/` | Kernel programs; Swift shell and extensions; service and installer definitions; the optional driver | OS squads; trust core |
| `programs/` | Layer 4 binaries | Squad of the dominant adapter; `grdr-approve` belongs to the security squad (R-50); `grdr-daemon`, `grdr-updater`, `grdr-approve` are trust core |
| `web/`, `desktop/`, `sdk/` | Console, `ui` package, browser extension; Rune app and view-models; SDKs | Interfaces squad |
| `interface/` | The interface system (P17): tokens, pattern, presentation, icon, route, notification, shortcut and CLI registries, and the language tokens (D-69) | Interfaces squad; `interface/cli.toml` with core |
| `spec/`, `conformance/` | Language-neutral specifications (pack format, provider protocol, host contract); golden vectors and kits | Core; Embedding |
| `deploy/`, `lab/` | Helm, Terraform, packaging; matrix runner, public harness | Release; Lab |
| `architecture.toml`, `surfaces.toml`, `support.toml`, `limits.toml`, `supply-chain/` | Gate data read by CI, the architecture lint and the distribution build | Core; trust core |
| `third_party/`, `brand/` | Vendored code with provenance; the brand manifest `brand/brand.toml` | Core; Release |
| `dev-docs/`, `rfcs/`, `AGENTS.md`, `CLAUDE.md`, `.claude/` | Internal design documents and decision records (`dev-docs/decisions/`), team, spec, audits, references, research, governance and plan prose; RFCs (30); the agent team and its skills (`team/01`, ADR-0029). Work items are GitHub issues, never files | Gardeners; Agent-kit squad |
| `resources/` | User-facing documentation site (`resources/docs`, including the in-site API reference and playground) and locale content (34) | Interfaces squad; per-page `owner_squad` (34) |

Other repositories: content, contrib, and the held-out suite behind its evaluator service, each created under the same profile as the main repository when the work that needs it starts.

### 12. Support tiers and "complete" (D-50)

`support.toml` holds one entry per agent adapter, host target, control point, integration and dialect: tier, maintainer, tested version range and cells (OS, architecture, topology). It generates the support matrix and the release-blocking job list.

- **Tier 1**: first-party, release-blocking, in the conformance suite and scorecard. **Tier 2**: community, conformance-gated, may lag. **Tier 3**: experimental, off by default.
- **Tier 1 cells**: Claude Code and Codex on Linux x64 and macOS arm64, which need no external precondition. Windows joins Tier 1 when S-04 passes, and each further agent and platform when it passes the conformance suite (D-50).
- **Promotion** needs a named maintainer and 30 consecutive green days (l10). Two releases without a Tier 1 maintainer demote, then remove. A contrib adapter red for two releases is removed (l09).
- **Complete**, for a shape: all five jobs work for every Tier 1 cell at the stated assurance with zero silent fail-open under fault injection. `PLAN.md` traces each requested item to a decision, document, prerequisites and acceptance test.

### 13. Bill of materials

Versions and licences come from the briefs' verification sections (2026-11-09 and 2026-11-10) and are re-verified for each release. They are floors: the bootstrap seed pins the newest stable release of each component at the moment it is written, provided it is not yanked, has no open advisory and its licence is on the allow-list (owner instruction 22). A component enters this table only with a version and licence verified that way; the async runtime, HTTP stack and WebAssembly runtime are not yet verified and are added once they are, and the web and desktop stacks are listed in 27 and 28.

| Component | Version | Licence | Role and note |
|---|---|---|---|
| Cedar | 4.14.1 | Apache-2.0 | Authorisation engine; bound policy size (2026 parser memory advisory) |
| `rsigma-parser`, `rsigma-eval` | 0.26.0 | MIT | Sigma behind our detection trait; vendored at a pinned commit; one maintainer |
| YARA-X | 1.23.0 | BSD-3-Clause | Content scanning |
| aya | 0.16.0 | MIT or Apache-2.0 | eBPF; `libbpf-rs` under its BSD option is the fallback |
| `windows` | 0.62.2 | MIT or Apache-2.0 | Win32 and our own ETW layer |
| `wfp` | 0.3.0 | MIT or Apache-2.0 | User-mode WFP filters; matches application path, not process |
| `landlock` | 0.4.7 | MIT or Apache-2.0 | Engine and launch sandboxes |
| `endpoint-sec` | 0.6.2 | MIT or Apache-2.0 | macOS tier 3, behind our trait; one maintainer |
| rustls with aws-lc-rs | 0.23.46 or later | Confirm in `cargo deny` | TLS 1.3; earlier 0.23 releases carry advisories |
| `tough` | 0.24.0 or later | MIT or Apache-2.0 | TUF client behind `UpdateTrust`; three 2026 CVEs fixed in 0.22.0; no commits since 2026-07-10 |
| Protobuf codec | Set by 04's spike SP-1 (`buffa` first, `prost` fallback) | Confirm in `cargo deny` | Generates `grdr-proto`; must preserve unknown fields |
| `rusqlite` | 0.41.1 | MIT; SQLite public domain | Endpoint history; `embedded` relational |
| PostgreSQL | 18 | PostgreSQL | External; `ha` and `distributed` |
| DataFusion | 56.0.0 | Apache-2.0 | Lake engine; `datafusion-ducklake` 0.9 is alpha, `iceberg-rust` 0.11.0 second (S-02) |
| `object_store` | 0.14.2 | Confirm in `cargo deny` | Blob and lake I/O |
| NATS server, `async-nats` | 2.15.2, 0.52.0 | Apache-2.0 | `distributed` bus; leafnode, MQTT and WebSocket listeners off |
| `connectrpc` | 0.9.1 | Apache-2.0 | Primary RPC binding, pre-1.0; `tonic` 0.14 (MIT) second binding in CI |

Build tools are installed at pinned versions and never linked (24). Integrated over their interfaces, never linked: Ceph RGW, agentgateway, Agent Router, osquery, Falco, Tetragon, Santa, OpenBao, SPIRE, OpenShell, numbat, LoongSuite Pilot. Sandbox back-end candidates `nono` and `mxc-sdk`, and the secret-detection crates, are decided in their own documents.

**Do not use.**

| Reason | Items | Rule |
|---|---|---|
| Not open source, or copyleft that blocks embedding | OpenEDR; Elastic rules, protections artefacts and non-GPL eBPF (Elastic License 2.0); Pipelock `enterprise/`; Redpanda, Restate, SurrealDB (BSL); FalkorDB, Inngest (SSPL); Flipt v2; TimescaleDB `tsl/`; Wazuh, Velociraptor, Hayabusa, OpenObserve, Zitadel, Loki, Garage (GPL-2.0-only or AGPL); Kunai, Chainsaw, Portmaster, Fort, Sandboxie, LuLu (GPL-3.0) | Never a dependency; on the agents' do-not-read list (D-02) |
| No licence | Sealighter, Aten, `hardenrun/aif` | Do not read |
| Content licence | Sigma community rules (DRL 1.1), Elastic rules | Never in a default pack |
| Unmaintained or unstable | `ferrisetw` (no commits since 2025-08), WinDivert, Fluvio, Tracee, `madsim`, TensorZero and MinIO (archived), Iggy, eBPF for Windows, `windows-drivers-rs` (prototypes only) | Not a release dependency |
| Wrong fit | chDB (no Windows), Pingora (Windows preliminary), in-process DuckDB, ClickHouse, Kafka, Redis, a graph database, OPA, `cel` | Not in a release-gating path |
| Security history | LiteLLM (two package compromises in 2026); `rsigma`, `rsigma-runtime`, `rsigma-mcp` (all five 2026 advisories); agentgateway and Agent Router as enforcement point of record | Adapter only; crates banned from the build graph |
| Development tools with terms | Trail of Bits skills (CC-BY-SA-4.0), Serena (GPL-3.0-or-later), Tart (FSL), desloppify (custom licence) | Install only; never vendor or redistribute |

## Interfaces and contracts

| Contract | Form | With |
|---|---|---|
| Telemetry kit C ABI & local stream (`26`) | `contracts/abi/grdr_kit.h`, `grdr_kit.abi.json`, `grdr.kit.v1alpha1`, `docs/spec/telemetry-kit/`, Go & .NET bindings | Kit integrators (`ADR-0058`) |
| `grdr.decide.v1alpha1` (07) and `grdr.local.v1alpha1` (supervision, engine and proxy calls, proposals, status, update handover) | Length-prefixed protobuf frames, 2 MiB cap, a deadline in every request | 07, 11, 17 |
| Pack manifest fields | `schema/pack-manifest` | 22 format, 11 activation, 24 signing |
| Telemetry kit closure & ABI config | `[kit]` forbidden-crate table (`contracts/architecture.toml`), `contracts/limits.toml [kit]`, signed `AgentDeclaration` | `check-architecture.mjs`, `26` |
| Port traits and test kit | `grdr-ports`, `grdr-ports-testkit` | 20, 21 |
| `architecture.toml`, `surfaces.toml`, `support.toml`, `limits.toml`, `dist.toml`, `brand/brand.toml` | Repository data read by CI, the architecture lint and the distribution build | 24, 30, 33 |
| Contract ranges and the `compat` block (section 7, D-71) | `provides` and `requires` in each component's build manifest; `compat` in the release manifest | 22, 24 |
| Interface system (P17, D-69) | `interface/` registries and language tokens; generated `grdr-messages` and `@grdr/i18n` | 27, 28, 34 |

## Behaviour by deployment shape

| Aspect | Standalone | Platform, self-hosted | Platform, hosted | Embedded |
|---|---|---|---|---|
| Endpoint processes | Daemon, engine, uplink (update fetches only), updater; proxy (OTLP receiver, plus the model listener and MCP broker where enabled); `grdr-infer` where the ML tier is enabled | Same, enrolled | Same | L0: none (content only). L1: feed emitter. L2: broker library in the partner's shim. L3: `libgrdr_kit` in process or `grdr-kit-service` + `grdr-kit-hook` + `grdr-kit-mcp` (observe-only) |
| Server | None | `embedded` or `ha`; `distributed` above the `ha` ceiling, which requires the distributed load test (D-33, D-58) | `distributed`, cells behind `router` | L4: `ingest` and `detect` over the partner's lake. L5, L6: as platform |
| Organisation | Random id from install | From the device credential | Same | Supplied by the host |
| Trust roots | Project root; local deployment root | Project and operator roots | Project and cell roots; organisation signature for widening | Host-supplied; none embedded |
| Network | Update fetches from `updates.sources`, can be off | Operator's server | Loonaro cell | None to Loonaro; none at all from the L3 libraries |

Self-hosting is the default way to run the platform. The hosted column requires the hosted service's preconditions (D-63): on-call cover, a written incident-reporting process, and infrastructure funded by revenue, sponsorship or donated cloud credits. Embedded options L2 to L6 each require an embedding partner (D-41). Every other column also works in a network with no route to the internet (P16): update sources, IdP, KMS and time source are configuration pointing inside the network, and with `network.mode = "isolated"` no process dials outside the operator's allow-list (24 section 3).

## Extension points

These are the mechanisms P14 asks for: each capability is one of them plus content, and the product's own behaviour ships as default content and configuration on top. A vendor, agent, rule, threshold, workflow or integration written into code where one of these would carry it is a design defect, and `eval-architecture` fails the change.

| Extension point | Contract | Lives in | Class now | Versioning rule | Kit and tier |
|---|---|---|---|---|---|
| Content packs | Pack manifest and per-kind schema; cannot introduce a command, path to execute, URL to fetch, environment variable to set or MCP server to start; host patterns, environment variable names and path templates are allowed as typed match fields (P7) | Content repository | Experimental; beta once the server's packages freeze (section 7) | `format_version`, `min_engine`, `requires_capabilities`; an unknown construct is not evaluable, never a failed load | Production interpreter in CI; maturity tiers |
| Agent adapters | Manifest: fingerprints, config locations, managed-source probes, dialect match tables, tested version range, housekeeping profile, achievable failure mode | Content repository; translators in `grdr-agents` | Experimental | Pack rule, plus the tested agent version range: a version outside it drops to Watch (D-10) | Payload replay, start-the-agent proof, 24-hour canary (D-49) |
| Integration manifests | Declarative match and field tables; the only integration tier on sensors (D-40) | Content repository | Experimental | Pack rule; each mapping table carries its own version and golden files | Golden files |
| WebAssembly components | A component world with explicit grants, server only | Contrib | Experimental; requires the `grdr-integrations` host on the server (D-40) | World version carried in its pack kind; fixed by RFC before the first component ships | Grant conformance |
| Verdict providers | `grdr.provider.v1alpha1`: minimised payload in; DENY or STEP_UP out; one MODIFY provider per action class; deadline; deny-wins merge | Out of process | Experimental | Protobuf rule (section 7); the provider's registration names the package version | Provider kit (D-60) |
| Detector packs | Pack kind with YARA-X rules and patterns that emit facts and advisory labels with recorded origin | Content repository | Experimental | Pack rule | Corpus precision gate (16) |
| Store, bus, blob adapters | Sealed port traits and adapter traits (`grdr_ports::adapter`) | Main for the profile adapters, contrib otherwise | Beta once the server's packages freeze (section 7) | Crate semver against `grdr-ports`; a trait change is an RFC and a new kit version; an adapter states the kit version it passed | `grdr-ports-testkit` against the reference adapter; Tier 2 |
| Sandbox and sensor back ends | `SandboxBackend`; `SensorBackend` (`SensorHostConfig` for kit Observe mode) | Main for Tier 1, else contrib | Experimental | Port rule (`grdr-sensor-host`) | Sandbox conformance suite (D-21); kit e2e suite (`26`) |
| Judge back ends | `JudgeBackend`: typed fields out, no egress (D-29) | Contrib | Experimental; the seam is in the core, and an adapter requires the review stage and an organisation's chosen judge back end (D-29) | Port rule | Recall canaries |
| SDK instrumentation | Declare a bespoke agent and emit claims over the local socket or OTLP (D-24) | `sdk/` | Experimental | SDK semver; the wire is `grdr.decide` or a pinned OTel dialect (P10) | Claim-versus-observation scenario |

**Add an agent adapter.** (1) Copy `agents/_template/` in the content repository. (2) Fill fingerprints, config locations and the managed-source probe table. (3) Record hook payloads per tool with `grdr adapter record` and map fields to action classes. (4) State the tested version range and achievable failure mode. (5) Run `grdr adapter test`: it replays the payloads, starts the pinned agent and proves a canary tool call fires. (6) Open the pull request at Tier 3; promotion follows section 12. Only a dialect with different framing needs code, and then a translator in `grdr-agents`.

**Add a detection.** (1) Write a Sigma rule against the published log-source taxonomy, or a session rule if it must set an enforcing label. (2) Add an attack fixture and run the benign corpus. (3) Declare fields and data classes read. (4) `grdr content test` loads it in every supported engine. (5) Open the pull request in the content repository; once the evaluators its tier requires pass and CI is green, it is squash-merged and enters in Watch (D-61).

**Add an integration.** (1) Pick the family: export sink, ingest dialect or response target. (2) Write the manifest: field mapping, limits and the configuration keys the operator must supply. The destination is configuration, never pack data (P7). (3) Add golden input and output files and run `grdr content test`. (4) If a manifest cannot express it, propose a server-side WebAssembly component (requires the integrations host); do not add code to the core.

**Add a storage adapter.** (1) Implement the port's adapter trait (`grdr_ports::adapter`) and `Fixture` behind a `testkit` feature in a contrib crate (`docs/product/how-to/write-a-storage-adapter.md`). (2) Run `grdr-ports-testkit`: semantics, crash points, tenant-context enforcement, differential runs against the reference adapter. (3) Add it to a `dist.toml` (with `not_applicable` limited to optional faults) and run its conformance suite in its own cargo invocation via the distribution build. (4) Name a maintainer. It is Tier 2 and never part of a named profile.

## Security and privacy

- **Privilege follows the graph.** ARCH-004 makes a content parser in a privileged process a build failure. The engine sandbox has no network and one writable directory.
- **Verification is separate from evaluation** (section 4 item 4): only verified bundles reach `Engine::load`.
- **Supply chain.** Licence allow-list in `cargo deny`; `cargo vet`; a minimum release age of 3 days for patch and minor releases and 7 for majors through Dependabot's cooldown (`.github/dependabot.yml`; no account beyond the repository, owner instruction 23) and Cargo's `min-publish-age` (stabilised for Rust 1.100 per brief 32's verification; confirm on release); security fixes skip the delay once `eval-security` has read the diff; seven-day patch target (D-62; owner instruction 22).
- **Extensions cannot widen.** Packs are data with declared reads; WebAssembly components get explicit grants; a contrib adapter reaches a sensor only through a rebuilt, re-signed distribution.
- **Privacy by construction.** `data_class` on every field drives the capture filter, `LogSafe` and export mappings (P8; 04, 16).

## Test and evaluation strategy

| Property | Test | Oracle |
|---|---|---|
| Lint rules hold | A fixture crate per rule that must fail | Exact error code and fix text |
| Core purity | Build layer 1 for `wasm32-unknown-unknown`; run golden vectors under a strict system-call filter | No call beyond memory and exit |
| Determinism and replay | Golden vectors across core and kit bindings (`sdk/conformance/kit-events/`), fuzzed sequences and recorded sessions | Byte equality of outputs and snapshots; kit vectors equal across Rust, C ABI, Go and .NET |
| Port adapters | `grdr-ports-testkit` | Differential against the reference adapter |
| Profile closure | Enumerate adapter combinations | Only three profiles start; the rest stop with `GRDR-CFG-0007` |
| Topologies | Kill, suspend and starve each process in both topologies | Harness canary independent of the product: zero silent fail-open; Degraded within 60 s (target) |
| Compatibility | `buf breaking`; semver and header diffs; pack corpus per engine; the compatibility matrix from `support.toml` (section 7); archive round trip | No break; byte-identical archive; `grdr-compat` refuses every combination outside the declared ranges |
| Outsider build (S-22) | Clean free hosted CI runners on three systems (D-64) | The gates green under 15 minutes |
| Egress | Every shape in a network namespace, standalone and isolated mode included | Observed destinations equal `grdr egress` and `grdr server egress`; in isolated mode zero packets and zero DNS queries leave the allow-list |
| Recovery | 11 section 6's fault suite (kill, stall, disk full, clock jump, network partition, corrupt input) for every process; a fuzz target for every parser | The process resumes from its journal; zero silent fail-open; every degradation recorded |
| Embedded (Telemetry kit) | `[kit]` forbidden-crate closure walk; exported symbol check (`grdr_kit_*` only); zero `aws-lc` symbols in static library; Miri/ASan boundary run; 3-OS e2e | Zero forbidden crates or network syscalls; permissive licences (`deny.embedded.toml`); zero verdict outputs |

## Work breakdown

The `Requires` column is filled only where ordering matters.

| ID | Issue | Acceptance | Requires |
|---|---|---|---|
| **A** | **Skeleton and gates** | | |
| A1 | Workspace with the 24 starting crates, metadata, `architecture.toml`, and the workspace lints of section 10 | `cargo metadata` matches section 2, including the same-layer edge list | |
| A2 | Architecture lint rules 001 to 025 with fixtures (014 and 015 bite once server and port code exist, 017 to 024 once the registries do); `cargo deny` allow-list and do-not-use list as data | Each fixture fails with its code and fix text; `serde_json` under `grdr-daemon` fails; adding `ferrisetw` or an AGPL crate fails | A1 |
| A3 | The gates under 15 minutes on clean runners | S-22 passes | A1, A2 |
| **B** | **Core contract** | | |
| B1 | `Engine` API; `wasm32` and C ABI skeletons | Determinism test green on three targets | |
| B2 | `grdr-fastpath` evaluator and table compiler | Differential test against `grdr-core` on the floor subset | B1 |
| B3 | `embedded` build profile and the `fips` variant | Closure and symbol scans pass, S-21 run; FIPS builds on Linux and Windows with the bound module version in the SBOM | B1, B2 |
| **C** | **Endpoint topology** | | |
| C1 | Daemon hub, peer authentication, label projection, engine supervision and sandbox on Linux, macOS and Windows | Killing the engine yields floor-table answers and Degraded; a label set by a session rule is visible to the next floor lookup; the engine cannot open a socket or a file outside its directory | B1 |
| C2 | Both topologies in the installer; `grdr console serve` | Fault-injection suite green in each; S-17 passes | C1 |
| C3 | Proxy as parser host, decisions from the engine | A label set by a hook is visible to a proxy decision in the same session | C1; the MCP broker and explicit proxy (17) |
| C4 | `grdr egress`, `grdr server egress`, the `Dialer` and the CI egress assertion | Every shape in a network namespace reaches only destinations its egress command lists; with updates off standalone sends no packet; with `network.mode = "isolated"` zero packets and zero DNS queries leave the allow-list; an outbound network socket opened outside `grdr-wire`'s `Dialer`, or a local endpoint opened outside `peer_auth::open` over `grdr-ipc-os`'s `Connector`, fails archlint (ARCH-025) | C1 |
| **D** | **Conventions** | | |
| D1 | Error register, `LogSafe`, `Meter`, `Clock`, `Entropy`, `limits.toml`, `RetryPolicy` and `retry::run` | Disallowed-method fixtures fail; no content-class field loggable; every queue names a limit; a fixture with `unwrap`, a retry loop or a literal bound fails | |
| D3 | `grdr-strings`, `grdr-messages` and the interface generator (`grdr-interface-gen`) | A missing token or a wrongly typed argument fails the build; `en-XA` renders through every Rust surface | |
| D2 | Configuration schema, resolver, `explain` | Property test against a reference resolver; MDM lock honoured | |
| **E** | **Ports and profiles** | | |
| E1 | Port traits, reference adapters, test kit | Kit passes on references | |
| E2 | `Target` trait, profile resolver, lease singletons; `dist.toml` and the distribution build | Profile-closure test green; a sample contrib adapter builds and passes the kit | E1; `grdr-server` |
| **F** | **Compatibility and tiers** | | |
| F1 | `buf` module, breaking gate, evolution rules as lint | A renumbered field fails | |
| F2 | Pack corpus against every supported engine; skew drill | Unknown construct reported, not failed; an N-1 shim gets verdicts from an N daemon | C1; `grdr-update` |
| F3 | `surfaces.toml`, `support.toml`; promotion to beta | Published tables match the files; RFC accepted; freeze before the server's first release | F1 |
| F4 | Host contract kits | External pilot runs all three | B3; an embedding partner |
| F5 | Build-manifest ranges, the `compat` block, `grdr-compat` and the compatibility matrix | A pack outside an engine's range, an N+2 sensor and a driver interface outside its range are each refused before activation with the component and contract named | F1, F2 |
| **G** | **Extension kits** | | |
| G1 | `grdr adapter record` and `test`; template | A new agent added by manifest only, with no Rust change | C1 |
| G2 | `grdr content test`; guide for the four how-tos | A contributor outside the team lands a Watch detection from the guide alone | G1 |

## Risks, open questions and spikes

| Item | Risk or question | Settled by |
|---|---|---|
| Modules inside `grdr-core` | A `use`-path lint is weaker than a crate boundary | More than two ARCH-013 violations a month: split all five at once |
| Hub latency | Every decision crosses the daemon twice | S-04; if the hop costs over 2 ms at p99, the shim gets a daemon-brokered channel to the engine |
| Decoders in privileged processes | ARCH-004 admits the protobuf codec in the daemon and TUF metadata in the on-demand updater | Both fuzzed continuously, size-capped in `limits.toml` and inside the D-62 review scope (`eval-security` and `eval-adversarial` on different models, plus any free external audit that arrives) |
| Codec | Unknown-field preservation differs between Rust protobuf codecs (c5 F9) | 04's spike SP-1, required before `grdr-proto` fixes its codec: byte-identical archive across bindings |
| TUF client | `tough` has had no commits since July 2026 | Before `grdr-update` is built, choose `tough` or a minimal client checked against TUF conformance vectors |
| Settled: engine deadline for a hook request | 07 sets the caller's `deadline_ms` minus 50 ms and 12 defers to it | One entry in `limits.toml`, owned by 07 |
| Settled: `grdr-mcp` as the stdio wrapper | 17 uses the name as assigned here | 17 |
| Settled: which root signs detection content in standalone | The project `content` role in every shape; the local root signs only the device's own layers | 22 section 6 |

## Deviations from the spine and objections

No objections. Five readings, recorded so they can be overruled:

1. **D-42 and D-43 say the daemon serves the local console.** Resolved by R-03: the spine names `grdr console serve`, an unprivileged per-logon-session process, and the daemon binds no TCP port.
2. **P6's two-adapter limit** is applied per profile for server ports and per operating system for endpoint ports. Resolved by R-66: the spine counts it that way, and Keys has `local` and `kms` (D-35).
3. **Spine section 5 lists `grdr-analyze`, `grdr-session`, `grdr-policy`, `grdr-detect` and `grdr-discover` in layer 1.** Open. They start as modules of `grdr-core` under ARCH-013, which is how the workspace stays at about twenty crates.
4. **Names coined here** (open) for units the spine describes without naming: `grdr-mcp-proto`, `grdr-update`, `grdr-store-local`, `grdr-agents`, `grdr-compat` and the adapter crates in section 2. "Standalone" is a runtime mode (D-01), not a build profile. The build profile `embedded` shares its name with a server profile; renaming one is the architect's call.
5. **Pack verification sits in `grdr-updater`.** Resolved by R-04: the updater verifies and writes the last-known-good store; the daemon checks each pack's digest against the updater's signed index before loading.

## Sources

Research briefs: `08-oss-agent-security.md`, `10-oss-sensor-blocks.md`, `11-oss-platform-blocks.md`, `23-schemas-transport.md`, `24-platform-architecture.md`, `27-embed-oem.md`, `31-agentdev-operating-model.md`, `32-agentdev-quality.md`, `37-sensor-engineering.md`, `h05-open-source-sweep.md`.

Review notes: `l10`, `l09`, `c9`, `c1`, `l08`, `c5`, `00-resolution.md`, `02-owner-answers.md`.

Primary URLs, through the briefs: https://www.crowdstrike.com/wp-content/uploads/2024/08/Channel-File-291-Incident-Root-Cause-Analysis-08.06.2024.pdf ; https://www.microsoft.com/en-us/security/blog/2018/10/26/windows-defender-antivirus-can-now-run-in-a-sandbox/ ; https://github.com/VirusTotal/yara-x ; https://github.com/timescale/rsigma/security/advisories ; https://github.com/northpolesec/santa/security/advisories ; https://github.com/awslabs/tough/security/advisories ; https://github.com/rustls/rustls/releases ; https://doc.rust-lang.org/beta/cargo/reference/unstable.html#min-publish-age ; https://openai.com/index/harness-engineering/ . No fact was added from outside the briefs, the review notes, documents 04, 07 and 12, the owner's instructions of 2026-11-11 and the scale, air-gap and cohesion reviews of that date.
