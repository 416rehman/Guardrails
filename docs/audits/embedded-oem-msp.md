---
id: audit-embedded-oem-msp
type: explanation
personas:
  - operator
  - extender
  - contributor
shapes:
  - self-hosted
  - standalone
  - embedded
  - msp
covers:
  - audit
  - embedding
  - white-label
  - provider
owner_squad: ecosystem
stability: beta
title: Audit - embedded, white-label, OEM and MSP use
---

# Audit: embedded, white-label, OEM and MSP use

> **Supersession note:** The L3 embedded policy-engine plan and issues `#480`, `#481`, `#482`, and `#483` examined below were closed as not planned by owner decision. `docs/design/26-embedding-oem-and-white-label.md` and `docs/decisions/ADR-0058-telemetry-kit-boundary.md` replace that plan with the output-only Agent Telemetry Kit (`grdr-kit`, specification at `docs/spec/telemetry-kit/`). Engine findings in this audit (the `HostProfile`, `grdr-ffi`, `grdr-wasm`, `grdr-fastpath-ffi`, `grdr.embed.v1alpha1`, and sidecar engine findings) are preserved below as historical record and superseded by ADR-0058. White-label (`#484`, `#485`), partner content relay (`#486`), `dist.toml` (`#487`), and provider tier (`#488` onward) findings remain active.

Flow 14 of the audit epic (#202), audit issue #225. Standing instructions: `docs/product/MANDATE.md`. Governing designs: `docs/design/26-embedding-oem-and-white-label.md`, `docs/design/21-tenancy-keys-and-access.md` (section 16), `docs/design/32-saas-operations-and-economics.md`, `docs/design/36-legal-brand-and-commercial.md` (sections 2, 7, 8).

The owner's reference point was Avira: a vendor that other companies build into their own products and resell under their own name. The question was whether a partner can do that with Guardrails today, and whether a managed service provider can run it for many customers. The short answer for this version is **no, on both counts**:

- **The embedding interfaces are not the ones the specification promises [Superseded by ADR-0058; `#480` to `#483` closed not planned].** `docs/spec/host-contract/c-abi.md` (now replaced by `docs/spec/telemetry-kit/`) described a versioned engine library with handles, load, step, snapshot and restore, and a protected-process fast path that loads verified tables. What shipped was one JSON-in, JSON-out call that forgot everything between calls, a fast-path crate that could not be built as a library, and a WebAssembly crate that could not be built for WebAssembly.
- **Rebranding is a manual edit across installers, packages and programs.** The brand file exists and some programs read it (seven separate readers), but the Windows installer, the service list, the Linux packages, the Helm charts, exported events and command-line help carry "Guardrails" as literals. The check meant to stop this (ARCH-009) is not implemented.
- **A partner cannot run its own content and update channel.** There is no relay, the content signing key is compiled in, and the distribution file's update sources and default channel are parsed and thrown away.
- **The provider tier has no runtime co-branding, provisioning, limits, usage records, customer moves or PSA wiring.** Code for usage statements and customer moves exists in `grdr-saas`, but no program uses that crate.

Earlier audits already filed the MSP and embedding foundations: organisations as records (#441), provider staff access (#448), the real provider workbench (#370), the host policy API (#369), host-registered agents (#386), the host event feed (#419), host-signed-in users (#451), the host trace API (#261), per-customer trace usage (#260), cross-customer inventory (#330), browser extension branding (#282) and the ABI description (#339). This audit builds on those and files what they do not cover.

## Environment and what was run

| Item | Value |
|---|---|
| Host | Windows 11 Pro 10.0.26300, Git Bash, Python 3.11 |
| Commit | `origin/main` at `dab25e5` |
| Build | `cargo test --locked -p grdr-ffi -p grdr-fastpath-ffi -p grdr-wasm`, then `cargo rustc --locked -p <crate> --lib --crate-type cdylib` for `grdr-ffi` and `grdr-fastpath-ffi`, `--crate-type staticlib` for `grdr-fastpath-ffi`, and `--target wasm32-unknown-unknown --crate-type cdylib` for `grdr-wasm`, all with `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0` (debug, 22 minutes cold) |
| Sample host | A Python `ctypes` host written for the test (kept in the audit scratch area, not committed), loading `grdr_ffi.dll` the way a partner's native product would |
| Dependency closure | `cargo tree --locked -p grdr-wasm --target wasm32-unknown-unknown -i getrandom` |
| Server, Docker, WSL | Available, not started. The embedding steps need no server. The MSP steps were read in code: the identity audit (`docs/audits/identity-tenancy.md`) already ran the server and recorded its single-organisation and provider behaviour, and the disk had about 49 GB free, short of a second full server build alongside this one. |
| Web console | Not built; provider workbench read in code (`web/apps/console/src/pages/ProviderWorkbenchPage.tsx`, `programs/grdr-server/src/store/surfaces_provider.rs`) |

Steps run for real:

1. **Unit tests of the three embedding crates.** All passed. Each crate has one round-trip test of its current surface, and none tests the specified interface.
2. **Build each as a library a host can link.**
   - `grdr-ffi` as `cdylib`: built (the crate's `Cargo.toml` declares no `cdylib` or `staticlib`, so only the explicit `cargo rustc` produces one).
   - `grdr-fastpath-ffi` as `cdylib` and as `staticlib`: both fail with "`#[panic_handler]` function required, but not found" and "unwinding panics are not supported without std".
   - `grdr-wasm` for `wasm32-unknown-unknown`: fails in `getrandom 0.4.3` ("The wasm32/64-unknown-unknown are not supported by default"). `cargo tree` shows `getrandom` and the C library `aws-lc-sys` arrive through `grdr-crypto`, which `grdr-model` and `grdr-core` depend on.
3. **Drive the engine library from the sample host.**
   - Checked the 14 functions of `c-abi.md` section 3: none is exported. The library exports `grdr_ffi_eval_json`, `grdr_ffi_essentials_pack_json` and `grdr_ffi_free_string`.
   - A write to `.claude/settings.json` with no packs: `deny` by `essentials.agent-control-files`. An ordinary write: `allow`.
   - The same protected write with one host pack that has no rules: `allow`. The built-in floor applies only when the host passes no packs.
   - Six credential reads in one session: the same `step_up` six times; each call starts an empty session, so session rules never see earlier calls.
   - Null input: a null pointer with no status or diagnostic. Malformed JSON: a `GRDR-MODEL-0001` error document returned in the same channel as a result.
   - 2,000 calls: 65.7 ms mean per call in the debug build, with the packs re-sent and re-processed on every call because there is no load step.
4. Deleted the build output of this worktree (`target/`) after the run.

Everything else below is read in code and marked as such.

## Walkthrough

### 1. Embed as a library, through C and through WebAssembly

The design offers a partner seven options, from content only (L0) to a rebuilt product (L6), and puts the engine behind three artefacts with the same bytes: a C library, an import-free WebAssembly module and a sidecar process (docs/design/26 sections 1 to 3).

- **Engine C library (run).** Not the specified interface (step 3 above): no version check, no handle, no load, no session state, no snapshot, no status codes, JSON of internal Rust types instead of the `grdr.embed.v1alpha1` messages, and an engine closure that reads OS randomness and links a C crypto library. (#480)
- **Fast path (run).** Cannot be linked at all. Its one function takes up to 1,024 rule structs on every call, each with a single text pattern, so the rows `grdr-core` compiles cannot be expressed; the binary floor format already in `grdr-fastpath` is not used; status codes are a private set. (#481)
- **WebAssembly (run).** Cannot be built for WebAssembly, exports nothing even if it could, reads the clock in `compile_floor_json`, and duplicates the C library's request types with different fields. The browser extension carries a third binding (`platform/browser-ext/wasm-core`) outside the workspace. (#482)
- **Sidecar (code).** `EngineService` is defined in `contracts/proto/grdr/embed/v1alpha1/engine.proto` with three of the seven calls the design names, and nothing serves it; `grdr-engine` has no `--sidecar` mode. (#483)
- **Describing the interface.** #339 already covers a generated, checked ABI description; it should describe the interface of #480 and #481, not the current one.

### 2. Full white-label branding: names, icons, colours, wording, install paths

Two routes exist on paper: a rebuilt product from a replaced brand file and distribution file (L6 rebuilt), and a runtime co-brand profile on the provider tier (L6 co-brand).

- **Rebuilt (code and scan).** `contracts/interface/brand/brand.toml` holds names, hosts, addresses, macOS and Windows identities, assets and tokens, and is read by `grdr`, `grdr-hook`, `grdr-acp`, `grdr-daemon`, `grdr-broker`, `grdr-sensor-macos`, `grdr-export` and `grdr-schema`, each with its own parser. But:
  - The Windows installer (`deploy/packaging/wix/Package.wxs`, 13 literals), the services list (`deploy/packaging/windows/grdr-services.json`), the deb and rpm package files and the Helm charts carry the brand as literals, and the installer's data folder (`Guardrails`) disagrees with the brand file's (`grdr`). (#484)
  - Exported OCSF events name the product with literals (`programs/grdr-server/src/exports.rs`); CLI help, the tray, the updater, the web page titles and the desktop window title are literals. (#484, desktop strings in #394)
  - The brand file lacks the rebuild keys the design lists: CLI and binary names, per-OS paths, the policy registry key, ETW and journald identifiers, signing. (#484)
  - ARCH-009, the check that no brand string appears outside the brand file, is written in docs/design/03 and implemented nowhere; a scan found brand literals in more than 40 non-test files. (#485)
  - The brand file mixes the source repository's identity (`[repository]`) with the product brand. (#485)
  - Windows WFP and ETW names (#288), browser extension names and ids (#282) and the daemon's data folders across programs (#457) are filed already.
- **Co-brand (code).** There is no branding profile at run time: no message, no method, no reader in the server, console, tray or desktop. Every organisation on a server sees the compiled brand. (#488)

### 3. Host contract: what the host controls, what stays stable

- **Host profile and assurance (code).** `HostProfile` exists in the proto and in `grdr-core`'s detection engine, but no embedding interface accepts one, so a host cannot declare its event classes, actuators or tamper level and get a derived assurance record (part of #480's `load`).
- **Policy, agents, events, users, traces from the host.** Filed already: #369, #386, #419, #451, #261.
- **Stability classes (code).** `contracts/surfaces.toml` marks `grdr-ffi`, `grdr-fastpath-ffi` and `grdr-wasm` `experimental`, which matches the design's rule that nothing is stable before an external embed pilot. A host cannot read the class or the ABI version at run time, and there is no version negotiation (#480, #481). The `grdr.embed.v1alpha1` package name carries the class on the wire.
- **Conformance kits and registry (code).** No golden vectors, scenario pack, provider kit or `registry/` exist; golden vector 1 is part of #480's acceptance.

### 4. MSP: tenants, delegated access, per-customer settings, billing and usage

- **Tenants (run by the identity audit).** One literal organisation (#441). The provider workbench lists seeded companies (#370). Provider staff access is a label (#448).
- **Provisioning and limits (code).** No `CreateProvider`, `SetQuota`, `GetUsage` or `SuspendOrganisation` (docs/design/21 section 16), no parent provider for a distributor or OEM, and the plan limits in `contracts/plans.toml` are read only by doc and architecture scripts. (#489)
- **Per-customer settings.** Partner-locked policy is #369; branding is #488.
- **Usage and billing (code).** `grdr-saas` has a usage ledger, signed monthly statements, verification and billing adapters, but no program depends on it; meter kinds and billing vendors are Rust enums. (#490; trace usage in #260)
- **PSA and RMM (code).** `TicketVendor { Jira, ServiceNow, ConnectWisePsa, HaloPsa }` is a compile-time list no program uses; there is no per-customer company mapping, no ticket status sync and no per-customer install command. (#492)

### 5. Moving a customer between providers or to self-hosting

- **Code.** `grdr-saas/src/portability.rs` has an organisation bundle, import, staged migration states and signed device redirects; nothing calls them. There is no customer claim of a provider-originated organisation, which docs/design/36 section 8 makes the provider's duty to honour. Machines cannot be moved to another server without re-enrolling by hand. (#491; export and delete on one server in #441)

### 6. Licensing, telemetry and update channels an OEM controls

- **Licensing (code).** Everything is Apache-2.0 with no licence keys or feature gates (P11, `contracts/plans.toml` "ZERO code-path toggles"). An OEM has nothing to unlock and no licence server to replace, which is simpler than Avira or Bitdefender. What a reseller still needs is per-customer limits and usage records, which are #489 and #490.
- **Telemetry (code).** `deploy/release/dist.toml` sets `phone_home = false` and `telemetry_origin = ""`, and `grdr-ports` refuses `phone_home = true`. No program contacts the project. This meets the OEM agreement's "no call to Loonaro" (docs/design/36 section 7). The partner's own view of its installs is the host event feed (#419).
- **Update and content channel (code).** No `grdr content relay`; the content signer is compiled into `grdr-comply` from `packs/trust-roots.toml`; `dist.toml`'s `channel_default`, `[trust]` and `[[updates.sources]]` are parsed and dropped; the updater has no channel, ring, hold or pin; there is no `official-only` switch. (#486)
- **Distribution file (code).** A hand-written line parser with a fixed key list, origins written twice, and nothing written into installed configuration. (#487)

## Perspectives

| Perspective | What they get today | What they need next | Issues |
|---|---|---|---|
| Enterprise platform team embedding in a developer portal | A JSON call that works for one stateless decision; no trace or policy API for hosts | A versioned engine library or sidecar with session state; host policy and trace APIs; its own brand on the portal pages | #480, #483, #369, #261, #488 |
| Air-gapped | No phone-home, which is right; but no way to relay and re-sign content offline, and a compiled-in content key | Relay with mirror and export directory; content roots from configuration; origins from the distribution file | #486, #487 |
| Standalone developer tool | Can link the C library after a manual crate-type override; WebAssembly unusable | A published shared and static library; an import-free module with a TypeScript loader | #480, #482 |
| Embedded / OEM white-label | Nothing that matches the spec; rebrand by hand-editing installers and packages; no own content channel | The specified C ABI, fast path and sidecar; installers and packages generated from the brand file; a check that keeps the rebrand clean; relay, rings and holds | #480, #481, #482, #483, #484, #485, #486, #487 |
| MSP | One organisation, a seeded workbench, no branding, no limits, no usage, no PSA | Co-brand profile; provisioning API with limits for its distributor; signed monthly usage per customer; PSA tickets and RMM install per customer; customer moves | #488, #489, #490, #491, #492, plus #441, #448, #370 |

## Competitor comparison (reference only)

Sources were read on 2026-11-29. This is reference only: we build our own capabilities, we do not integrate theirs.

| Capability | Avira / Gen Digital OEM | Bitdefender OEM and GravityZone | Sophos Central Partner | Huntress | Guardrails today |
|---|---|---|---|---|---|
| Engine as a library | SAVAPI, a cross-platform anti-malware SDK (Windows, Linux, macOS, BSD), usable with or without the vendor's cloud; Endpoint Protection SDK and a .NET package | 20+ OEM SDKs; partners drive the CST SDK in C and JSON | Not offered | Not offered | JSON stub; spec unimplemented (#480, #481, #482) |
| Service or sidecar mode | SAVAPI runs as a service that clients talk to | Endpoint SDK with a local agent controlled by JSON calls | Not applicable | Not applicable | None (#483) |
| Partner-run updates | Not stated publicly | "Update server" component that mirrors update locations into the partner's network; a Mirroring SDK | Vendor-run | Vendor-run | No relay, compiled-in content key (#486) |
| White-label | "White labelling" of finished products | OEM integration; console branding claims are third-party only | Not a focus | RMM partner branding belongs to the RMM | Manual rebuild; no runtime profile (#484, #485, #488) |
| Multi-tenant partner console | Not applicable | Parent-child companies with policy inheritance | One multi-tenant dashboard | Customer organisations in a partner portal | One organisation (#441) |
| Provisioning API | Not applicable | `createCompany`, `setMonthlySubscription`, `getLicenseInfo`, `setLicenseKey` (JSON-RPC) | `partner/v1/tenants` | API, webhooks and an MCP server | None (#489) |
| Usage and billing | Per agreement | `getMonthlyUsage`, monthly licence usage report | Monthly usage per customer, `partner/v1/billing/usage/{year}/{month}`, synced to Autotask and ConnectWise | Billing workflows through PSA integrations | Library only, unused (#490) |
| PSA and RMM | Not applicable | RMM integrations (NinjaOne and others) | Autotask, ConnectWise | ConnectWise, Autotask, HaloPSA, N-able, Datto, NinjaOne for deployment, tickets and billing | Enum of names, unused (#492) |
| Moving a customer | Not applicable | Not documented | Term to monthly conversion through the distributor | Not documented | Library only, unused (#491) |

Sources:
- Avira OEM and SAVAPI: https://oem.avira.com/ , https://oem.avira.com/index.php?p=savapi (returned 403 to the fetcher; summary from the search result), https://www.avastkorea.com/partners/oem-sdk.asp (Gen Digital now offers the Avira SDKs), https://github.com/sys4/savacli
- Bitdefender OEM: https://www.bitdefender.com/en-us/oem/endpoint-protection , https://download.bitdefender.com/resources/media/materials/2019/pan/en/Bitdefender-OEM-EndpointSecurity-crea2091-en_EN-interactive.pdf , https://www.bitdefender.com/files/Main/file/BitDefender_Business_Model_GTM.pdf
- Bitdefender GravityZone for partners: https://www.bitdefender.com/site/KnowledgeBase/viewarticle2012/2209/ , https://www.bitdefender.com/business/support/en/77211-144085-integrate-with-your-marketplace-via-apis.html , https://www.bitdefender.com/business/support/en/77211-199813-rmm-sdk-tools.html , https://www.bitdefender.com/en-mt/business/products/managed-service-providers-security
- Sophos Central Partner and MSP Flex: https://docs.sophos.com/central/Partner/help/en-us/AutotaskIntegration/AutotaskCustomerUsageAndOtherData/index.html , https://storage.googleapis.com/infinigate-assets/de/media/6f/78/7b/1598340946/sophos-msp-connect-flex-licensing-guide-na.pdf , https://github.com/n8xja/msp-partner-console
- Huntress: https://www.huntress.com/platform/integrations , https://www.huntress.com/partners/msps

Origin HQ and Bitdefender's agent protection, the standing references, publish nothing on OEM embedding or partner tenancy beyond the Bitdefender material above. Some partner detail (Avira update servers, Bitdefender OEM licence keys) is not public.

What to take from each, as patterns rather than integrations:
- **Avira SAVAPI:** one engine, offered as a library and as a local service, working with or without the vendor's cloud. That is our C ABI plus sidecar plus no phone-home.
- **Bitdefender OEM:** the partner runs a mirror of the vendor's updates inside its own network and controls its agents through a small JSON surface. That is our relay with re-signing and rings.
- **GravityZone:** company creation, subscription assignment and monthly usage are API calls a distributor's marketplace can drive. That is our provisioning API and usage statement.
- **Sophos Central Partner:** one monthly usage report per customer that flows straight into the MSP's PSA for invoicing.
- **Huntress:** PSA and RMM are where an MSP works; per-customer deployment, tickets and billing go through them.

## Findings

Severity: **High** means a capability this customer type needs before adopting is missing or broken. **Medium** means a control, duplication or refinement they will ask for next.

| # | Severity | Perspective | Finding | Issue |
|---|---|---|---|---|
| 1 | High | OEM, enterprise, standalone | Engine C library is a stateless JSON stub; none of the specified ABI exists; floor dropped when the host passes packs; randomness and C crypto in the closure; not built as a library | #480 |
| 2 | High | OEM | Fast-path library cannot be built as a static or shared library; per-call rule structs with one pattern; no table load, version or interest set | #481 |
| 3 | High | OEM, standalone, browser | WebAssembly crate does not build for WebAssembly, exports nothing, reads the clock; three duplicate bindings | #482 |
| 4 | Medium | OEM, enterprise | No sidecar mode; `EngineService` has three of seven calls and no server | #483 |
| 5 | High | OEM | Installers, packages, Helm charts, exports and CLI help carry the brand as literals; brand file lacks rebuild keys; data folder disagrees | #484 |
| 6 | Medium | OEM | Seven brand file readers; ARCH-009 unimplemented; brand-named code identifiers; repository identity inside the brand file | #485 |
| 7 | High | OEM, air-gapped, MSP | No partner content and update channel: no relay, compiled-in content key, unused channel and trust settings, no rings, holds or official-only switch | #486 |
| 8 | Medium | OEM, air-gapped | Distribution file mostly discarded by a hand-written parser; duplicated origins; nothing reaches installed configuration | #487 |
| 9 | High | MSP | No runtime co-brand profile (name, logo, colours, domain, mail sender) per provider or customer | #488 |
| 10 | High | MSP, OEM | No provisioning API, parent provider, per-customer limits or suspend for distributors and OEMs; plan limits unenforced | #489 |
| 11 | Medium | MSP | No usage records or signed monthly statements in the running server; meters and billing vendors are enums | #490 |
| 12 | Medium | MSP, enterprise | No customer claim, exit move or machine redirect between servers; portability code unused | #491 |
| 13 | Medium | MSP | No per-customer PSA ticketing, status sync or RMM install; ticket vendors are an unused enum | #492 |

Existing issues extended rather than duplicated (each has a comment linking this audit's issues):
- #339: describe the interface of #480 and #481, not today's.
- #144: its embedding part is split into #480 to #485.
- #370: workbench additions filed as #488, #489, #490, #492.
- #441: customer moves in #491, provider-originated organisations and limits in #489.
- #260: trace usage can be meters in the ledger of #490.
- #282: use the shared brand reader of #485.
- #457: installer data folder disagreement, fixed at the source by #484.

Suggested order:
1. #480 and #481, because every embedding option and the conformance kits stand on them; then #482 and #483 on the same contract.
2. #485 and #484, so a rebuild is checkable and complete; #487 alongside.
3. #486, the partner channel, once the distribution file is read whole.
4. After #441: #489, then #488, #490, #492 and #491.

## Hard-coded behaviour, duplicated sources of truth and coupled designs

Each finding issue carries an "Axiomatic design" section with its functional requirements, design parameters and design matrix. The cross-cutting cases:

**Hard-coded or compile-time-only behaviour that should be data on a general mechanism**

| What | Where | Should be | Issue |
|---|---|---|---|
| Brand names, folders, registry keys, service display names | `deploy/packaging/wix/Package.wxs`, `deploy/packaging/windows/grdr-services.json`, `deploy/packaging/{deb,rpm}/nfpm*.yaml`, `deploy/helm/*/Chart.yaml` | Generated from the brand file | #484 |
| OCSF product and vendor names | `programs/grdr-server/src/exports.rs` | Brand file values | #484 |
| Content signing key | `crates/grdr-comply/src/pack_loader.rs` (`include_str!` of `packs/trust-roots.toml`) | Roots from distribution configuration | #486 |
| Distribution file key list | `crates/grdr-ports/src/dist_parse.rs::validate_known_dist_field` | Typed schema over one TOML reader | #487 |
| "No packs means Essentials" fallback | `crates/grdr-ffi/src/lib.rs`, `crates/grdr-wasm/src/lib.rs` | Superseded by ADR-0058 (telemetry kit emits no verdicts; `#480`, `#482` closed) | #480 |
| Fast-path rule shape fixed to one needle | `crates/grdr-fastpath-ffi/src/lib.rs` | Superseded by ADR-0058 (L3 fast-path engine C ABI dropped; `#481` closed) | #481 |
| Meter kinds and billing vendors | `crates/grdr-saas/src/usage.rs` (`UsageSampleKind`), `billing.rs` (`BillingProvider`) | Meter catalogue and connector declarations | #490 |
| PSA ticket vendors | `crates/grdr-integrations/src/notifications.rs` (`TicketVendor`) | Connector declarations | #492 |

**Duplicated sources of truth**
- Brand values: seven separate readers of `brand.toml` and checked-in generated copies (#485); installer, services file and brand file each stating the Windows folders (#484).
- Engine bindings [Superseded by ADR-0058]: `FfiEvalRequest`, `WasmEvalInput` (`#482` closed not planned) versus the browser extension's own `wasm-core` (`grdr-browser-wasm`, kept).
- Update origins: `[endpoints]` and `[[updates.sources]]` in `dist.toml` (#487).
- Content trust: `packs/trust-roots.toml` and `dist.toml [trust]` (#486).
- Engine contract [Superseded by ADR-0058]: the written C ABI, the proto `EngineService` and the shipped JSON surface disagreed (`#480`, `#483` closed not planned).

**Coupled designs**
- `[Superseded by ADR-0058]` The fast-path C library's portability was coupled to `std` being absent (`#481` closed not planned).
- `[Superseded by ADR-0058]` The embedded engine closure was coupled to `grdr-crypto` through `grdr-model` (`#480`, `#482` closed not planned); the telemetry kit eliminates `aws-lc` symbols from static links (`ADR-0058`).
- Packaging facts are coupled to three hand-kept files that must change together for every rebrand (#484).

### Out of scope, noted for other audits

- The workspace has no shared TOML reader; at least ten crates hand-parse TOML (`grdr-compat`, `grdr-comply`, `grdr-conformance`, `grdr-core`, `grdr-agents`). #487 fixes the distribution file only; the rest belongs to the remaining-mechanisms audit.
- Upgrades and rollback in general belong to #214; #486 covers only the partner's channel above them.
- Identity for host products (#451) and provider staff (#448) belong to the identity audit (#220).
