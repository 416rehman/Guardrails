# ADR-0058: Protobuf is the only API schema; retire REST /v1

- **Status:** Accepted
- **Date:** 2026-12-07
- **Decided by:** Architecture (`D-38`, `#935`, Epic `#957`)
- **Spine:** [00-decisions.md](../design/00-decisions.md) (`D-38`), [23-api-policy-as-code-and-mcp-server.md](../design/23-api-policy-as-code-and-mcp-server.md), [03-system-architecture-and-modularity.md](../design/03-system-architecture-and-modularity.md)
- **Requires:** [07-control-points-and-hook-broker.md](../design/07-control-points-and-hook-broker.md), [12-policy-engine.md](../design/12-policy-engine.md), [15-identity-and-credential-broker.md](../design/15-identity-and-credential-broker.md), [17-network-proxy-mcp-broker-gateway-browser.md](../design/17-network-proxy-mcp-broker-gateway-browser.md), [20-server-platform-and-storage.md](../design/20-server-platform-and-storage.md), [21-tenancy-keys-and-access.md](../design/21-tenancy-keys-and-access.md), [25-integrations-imports-exports.md](../design/25-integrations-imports-exports.md), [27-web-console-ux.md](../design/27-web-console-ux.md), [32-saas-operations-and-economics.md](../design/32-saas-operations-and-economics.md), [34-documentation-support-and-lifecycle.md](../design/34-documentation-support-and-lifecycle.md)
- **RFC:** N/A (amends pre-release API contract decisions in [23-api-policy-as-code-and-mcp-server.md](../design/23-api-policy-as-code-and-mcp-server.md))
- **Work items:** `#935` (ADR and design amendment), `#936`-`#954` (Epic `#957`), `#229`, `#352`, `#369`, `#442`, `#489`, `#640`

## Context

[00-decisions.md](../design/00-decisions.md) (`D-38`) and [23-api-policy-as-code-and-mcp-server.md](../design/23-api-policy-as-code-and-mcp-server.md) already state that Protobuf is the single contract, served over Connect (HTTP POST JSON and binary protobuf), gRPC, and gRPC-Web without `google.api.http` REST transcoding. Despite that rule, pre-release implementation accumulated a parallel hand-maintained REST `/v1` router (`programs/grdr-server/src/rest/`), a hand route metadata registry (`rest/endpoints.json`), bespoke Connect/JSON serialization codecs with lowercase enum aliases and snake_case/camelCase dual shims, a separate TypeScript/Terraform generator (`sdk/tools/generate.mjs`), and design prose referencing `POST /v1/guard`, `POST /v1/ingest`, `POST /v1/enrolment/verify`, `GET /v1/gateway/assurance`, `GET /v1/route/org/{id}`, `GET /v1/capabilities`, `POST /v1/step-up:challenge`, `/v1/gitops-operations/{id}`, `GET /v1/organisations/*/outwardReceipts`, and `/v1/adapters/*`.

Keeping two API descriptions in parallel breaks single-source-of-truth governance (method scopes, audit classification, rate classes, data classification redaction, OpenAPI docs, SDKs, Terraform schemas, and MCP tool schemas drift apart) and contradicts pre-release engineering principle 1 (delete outdated paths rather than carrying shims). Only routes whose exact URL paths and JSON payloads are fixed by external open standards or third-party vendor integration specs belong outside Connect RPC procedures.

## Decision

Protobuf files under `contracts/proto/` are the sole contract schema for every Guardrails API, daemon IPC message, webhook event payload, Terraform schema, MCP tool schema, and generated OpenAPI specification. All hand `/v1` REST endpoints, duplicate JSON aliases, and parallel descriptor files are retired.

### 1. Code generation stack (`buf generate`)

Every language binding, IPC type, webhook schema, OpenAPI document, MCP input schema, and Terraform provider schema is generated from `contracts/proto/` descriptors with pinned toolchain versions in `contracts/proto/buf.gen.yaml` and `security/supply-chain/build-tools.toml`:

| Artefact | Toolchain / Stack | Governing choice |
|---|---|---|
| Rust server & client (`crates/grdr-proto`) | `connectrpc` (`0.9.1`, Apache-2.0) with `buffa` (`0.9.2`) | Primary codegen for Connect, gRPC, and gRPC-Web serving and `grdr-api-client`; replaces hand Connect codecs (`connect_codec.rs`, `connect_error.rs`). `tonic` (`0.14`, MIT) with `prost` (`0.14.6`) runs only in CI golden-vector conformance checks until `connectrpc` reaches 1.0, never as side-by-side runtime feature flags or duplicate handler sets |
| Daemon / host IPC (`crates/grdr-wire`) | Proto-generated Rust messages (`buffa`) | Generated from `grdr.decide.v1alpha1`, `grdr.local.v1alpha1`, `grdr.embed.v1alpha1`, `grdr.fleet.v1alpha1`, `grdr.ingest.v1alpha1`, `grdr.provider.v1alpha1`, `grdr.bootstrap.v1`, and internal `grdr.wire.v1alpha1` |
| TypeScript SDKs & UI clients | `protoc-gen-es` (v2) with `@connectrpc/connect-web` | Shared descriptor/client generation for published and console/operator internal packages |
| Go SDK & Terraform client | `protoc-gen-go` + `protoc-gen-connect-go` | Powers the Go SDK and Terraform provider RPC calls |
| Python API SDK | Settled by spike `SP-23-2` (`connect-python` vs `grpcio`) | Published as `grdr-api` on PyPI; distinct from `grdr` agent instrumentation SDK |
| OpenAPI 3.1 (per realm) | `protoc-gen-connect-openapi` (`v0.30.0`, `google.api.http` off, `allow-get` on for `NO_SIDE_EFFECTS`, streaming omitted) + realm filter & `ErrorReason` enrichment (`contracts/openapi/realms.toml`) | Emits two separate realm specs: `contracts/openapi/grdr-api.openapi.json` (console `api` listener) and `contracts/openapi/grdr-operator.openapi.json` (operator `operator` listener, `D-70`), each served at `GET /openapi.json` on its own listener. Standards-fixed SCIM and OAuth/OIDC routes live in separate hand-maintained specs (`scim.openapi.json`, `oauth-oidc.openapi.json`) |
| Webhook JSON Schemas | `protoc-gen-jsonschema` (JSON Schema draft 2020-12) | Generates `contracts/proto/gen/webhooks/` and `catalogue.json` from `(grdr.common.v1alpha1.webhook_event)` options on `grdr.api.integrations.v1alpha1` event messages |
| Terraform provider | Custom Go `buf generate` descriptor plugin (`protoc-gen-grdr-terraform`) over Connect-Go | Generates `terraform-plugin-framework` schemas and resource/data-source wiring from `(grdr.common.v1alpha1.terraform)` options on services, methods, messages, and fields (`create_only`, `sensitive_output`); replaces `sdk/tools/generate.mjs` and `endpoints.json` metadata |
| MCP tool schemas | Descriptor plugin / compiler step (JSON Schema 2020-12) | Derives `inputSchema` and `readOnlyHint` for `grdr.api.mcp.v1alpha1.McpToolService` from `(grdr.common.v1alpha1.mcp_tool)` and `(grdr.common.v1alpha1.mcp_exposed)` options |

### 2. Canonical proto3 JSON rule (no aliases)

Connect JSON handlers and clients use standard proto3 JSON encoding strictly:
- Output encodes field names in lowerCamelCase and enum values as full symbolic protobuf names (for example `"VERDICT_ALLOW"`).
- Input accepts canonical proto3 JSON (lowerCamelCase or original protobuf `snake_case` field names as specified by proto3 JSON, and full symbolic enum names) and rejects unknown fields with `INVALID_ARGUMENT`.
- Custom `(wire_name)` lowercase enum spellings, `#[serde(alias = "...")]` attributes, custom enum wire deserializers in Connect JSON paths, and frontend `normalize.ts` dual-case compatibility shims are removed with no pre-release aliases (`ADR` engineering principle 1).
- Non-Connect declarative inputs (YAML/TOML policy files, GitOps manifests, CLI flags) translate human-friendly or `(wire_name)` values at their own parser boundary via descriptor lookup before constructing protobuf requests.

### 3. Method and schema options (`contracts/proto/grdr/common/v1alpha1/options.proto`)

Proto options under `contracts/proto/grdr/common/v1alpha1/options.proto` (`grdr.common.v1alpha1` package) are the single source of truth for runtime enforcement and code generation:
- Existing `MethodOptions`: `scope` (`50001`), `audit` (`50002`), `rate_class` (`50003`), `confirm` (`50004`), `mcp_exposed` (`50005`).
- Extended governance and codegen options: `caller_kind` (principal class constraint), `collection` (`CollectionKind` for revision, ETag, and rate-limit tables), `webhook_event` (`MessageOptions`), `terraform` (`(grdr.common.v1alpha1.terraform)` on services, methods, messages, and fields including `create_only` and `sensitive_output`, replacing `terraform` blocks in `endpoints.json`), `mcp_tool` (`MethodOptions`), `required` and `limit_key` (`FieldOptions`).
- Hand-authored method metadata tables (`crates/grdr-proto/src/common/methods.rs` and `methods_surfaces.rs` `ALL_METHODS` `rpc!` macros) are retired; runtime dispatch and authorization consume generated descriptor metadata directly.

### 4. Device targets, verdict path, and new proto services

Every API previously exposed on a hand `/v1` route maps to an explicit protobuf service and package, strictly preserving console/tenant (`grdr.api.*`) vs operator (`grdr.operator.*`) realm isolation (`D-70`):

| Domain | Canonical proto service(s) & package | Retired `/v1` or duplicate paths |
|---|---|---|
| Device enrolment & check-in | `grdr.fleet.v1alpha1.EnrolService/Enrol`, `grdr.fleet.v1alpha1.FleetService/{CheckIn,Wait,PendingCommands}` (`D-36`) | `InventoryService/{EnrolDevice,DeviceCheckin}`, `POST /v1/enrolment/verify` |
| Telemetry ingest | `grdr.ingest.v1alpha1.IngestService/PushBatch` | `POST /v1/ingest`, `VerdictService/IngestBatch` |
| Gateway & SDK decision evaluation | `grdr.api.verdict.v1alpha1.VerdictService/Evaluate` (`CONTROL_POINT_GATEWAY`) | `POST /v1/guard`; `/v1/gateway/assurance` replaced by Connect inventory/gateway assurance RPC |
| Policy change & GitOps bindings | `grdr.api.policy.v1alpha1.PolicyChangeService`, `grdr.api.policy.v1alpha1.GitopsBindingService` (console realm side of `GitOpsService` in `#935`) | `/v1/policy-changes*`, `/v1/gitops-bindings*` |
| Operator GitOps & break-glass | `grdr.operator.v1alpha1.OperatorGitopsService` (operator realm side of `GitOpsService` in `#935`: `IssueGitopsOperationChallenge`, `AttestGitopsOperation`, `RequestEditAnyway`, `RequestBindingChange`, `GetGitopsBinding`, `UpsertGitopsBinding`, `ReconcileGitopsBundle`) | `/v1/gitops-operations/{id}:challenge`, `:attest` |
| Step-up challenges | `grdr.api.auth.v1alpha1.StepUpService/IssueStepUpChallenge` (console), `grdr.operator.v1alpha1.OperatorStepUpService/IssueStepUpChallenge` (operator), sharing `grdr.common.v1alpha1` messages | `POST /v1/step-up:challenge`, `/v1/operator/step-up:challenge` |
| Webhooks & change feed | `grdr.api.integrations.v1alpha1.WebhookEndpointService`, `grdr.api.integrations.v1alpha1.ChangeFeedService`, plus `WebhookEvent` envelope/payloads | `/v1/webhooks*`, `/v1/change-feed*` |
| Long-running operations | `grdr.api.operations.v1alpha1.OperationsService` (`operations.proto`), with operator-realm equivalents in `grdr.operator.v1alpha1` | `/v1/operations*` |
| Identity, receipts & workload federation | `grdr.api.identity.v1alpha1.IdentityService` (13 RPCs, including AIP-160 `LookupOutwardReceipts`, reusing `grdr.identity.v1alpha1` messages) | `GET /v1/organisations/*/outwardReceipts` and hand identity routes |
| Enterprise connect & onboarding | `grdr.api.connect.v1alpha1.ConnectService` (`AdmitDeploymentKey`, `EnrolWorkloadOidc`, `EnrolAttestedHardware`, `ValidateMdmArtifact`, `CheckGoldenImagePrepare`) | Hand connect routes in `federation/mod.rs` |
| Live console stream | `grdr.api.overview.v1alpha1.OverviewService/LiveEvents` | Hand event stream polling routes |
| Hosted MCP surface | `grdr.api.mcp.v1alpha1.McpToolService` (mounted behind `/mcp` only; never exposed as general Connect API) | Ad-hoc tool definitions |
| Multi-cell org routing | `RouterService/LookupOrganisationRoute` (`grdr.api.router.v1alpha1` or `grdr.fleet.v1alpha1`; `#640`) | `GET /v1/route/org/{id}` |
| Console capability discovery | BFF `/bff/session` and Connect RPCs | `GET /v1/capabilities` |

### 5. Packages and configuration naming

- **TypeScript packages:**
  - `@grdr/api` (`sdk/typescript/grdr-api`): published public TypeScript API client package on npm.
  - `@grdr/console-api` (`web/packages/api`, `"private": true`): internal workspace package for the customer console frontend.
  - `@grdr/operator-api` (`"private": true`): internal workspace package for the operator console frontend.
  - `@grdr/sdk` (`sdk/typescript/grdr-sdk`): browser/runtime wasm engine loader and agent instrumentation SDK (`07` section 12; Python `grdr`), unchanged.
- **Limits configuration (`contracts/limits.toml`):** Rename table `[server.rest]` to `[server.api]`. No REST `/v1` timeout or payload keys remain.

### 6. Standards-fixed hand HTTP routes

Only routes whose exact path or HTTP protocol shape is dictated by an external standard, vendor integration contract, browser cookie BFF security boundary, loopback console launch, OpenAPI discovery, or Kubernetes probe may exist outside Connect RPC. All such routes live in a single data manifest (`contracts/http-routes.toml`) that drives both Axum router registration and documentation generation. External vendor webhooks and gateway adapter plugins move off `/v1/adapters/...` to `/adapters/...`.

| Route pattern | Methods | Governing standard / contract | Owning module | Listener & plane | Auth / Trust boundary |
|---|---|---|---|---|---|
| `/bff/auth-methods`, `/bff/session` | `GET` | Browser BFF cookie contract (`D-42`, RFC 10017) | `grdr-server/src/bff/mod.rs` | Console & Operator HTTP | Optional / signed `__Host-` session cookie |
| `/auth/logout` | `POST` | Browser BFF session termination (`D-42`) | `grdr-server/src/bff/mod.rs` | Console & Operator HTTP | `__Host-` cookie + CSRF + `Sec-Fetch-Site` |
| `/bff/live` | `GET` | Server-Sent Events console stream | `grdr-server/src/bff/mod.rs` | Console HTTP only | `__Host-` session cookie |
| `/auth/login`, `/auth/callback` | `GET` | OpenID Connect Core 1.0 + PKCE (RFC 7636) | `grdr-server/src/bff/oidc.rs` | Console & Operator (when OIDC enabled) | Public start; PKCE + state cookie on callback |
| `/auth/saml/login`, `/auth/saml/metadata`, `/auth/saml/acs` | `GET` / `POST` | OASIS SAML 2.0 Web Browser SSO | `grdr-server/src/bff/saml.rs` | Console & Operator (when SAML enabled) | Public metadata/redirect; signed XML assertion on ACS |
| `/auth/webauthn/credentials`, `/auth/webauthn/credentials/{id}`, `/auth/webauthn/register/{start,finish}`, `/auth/webauthn/step-up/{start,finish}` | `GET` / `POST` / `DELETE` | W3C WebAuthn Level 2/3 (`#397`) | `grdr-server/src/bff/passkeys.rs` | Console & Operator (when passkeys & domain set) | Authenticated `__Host-` session + CSRF + UV challenge |
| `/auth/operator/bootstrap/{start,finish}`, `/auth/webauthn/login/{start,finish}` | `POST` | W3C WebAuthn Level 2/3 operator ceremony | `grdr-server/src/bff/bootstrap.rs` | Operator HTTP only (`operator_bootstrap`) | Single-use bootstrap token / WebAuthn assertion |
| `/_grdr/console/launch` | `GET`, `POST` | Loopback local console handshake | `grdr-server/src/console_launch.rs` | Console loopback only | Single-use cryptographic launch token |
| `/.well-known/openid-configuration` | `GET` | OpenID Connect Discovery 1.0 / RFC 8414 | `grdr-server/src/federation/mod.rs` | Console `api` | Public |
| `/.well-known/jwks.json` | `GET` | JSON Web Key Set (RFC 7517) | `grdr-server/src/federation/mod.rs` | Console `api` | Public |
| `/.well-known/oauth-protected-resource` | `GET` | OAuth 2.0 Protected Resource Metadata (RFC 9728) | `grdr-server/src/federation/mod.rs` | Console `api` | Public |
| `/.well-known/ssf-configuration` | `GET` | OpenID Shared Signals Framework 1.0 | `grdr-server/src/federation/mod.rs` | Console `api` | Public |
| `/.well-known/authzen-configuration` | `GET` | OpenID AuthZEN Authorization API 1.0 | `grdr-server/src/federation/mod.rs` / `decide` | `decide` / Console `api` | Public |
| `/clients/mcp-broker` | `GET` | MCP Client ID Metadata Document (2026-07-28) | `grdr-server/src/federation/mod.rs` | Console `api` | Public |
| `/oauth2/device_authorization` | `POST` | OAuth 2.0 Device Flow (RFC 8628) | `grdr-server/src/federation/mod.rs` | Console `api` | Client authentication / public client policy |
| `/oauth2/token` | `POST` | OAuth 2.0 / Token Exchange / JWT Grant (RFC 6749, 8628, 8693, 7523) | `grdr-server/src/federation/mod.rs` | Console `api` | Client assertion, mTLS, or device code |
| `/oauth2/status-list` | `GET` | IETF OAuth Token Status List | `grdr-server/src/federation/mod.rs` | Console `api` | Bearer / org auth |
| `/oauth2/device_authorize` | `POST` | OAuth 2.0 Device Flow user authorization | `grdr-server/src/federation/mod.rs` | Console `api` | Authenticated user session / token |
| `/oauth2/transaction-token` | `POST` | OAuth Transaction Tokens draft | `grdr-server/src/federation/mod.rs` | Console `api` | Workload identity / authenticated caller |
| `/access/v1/evaluation`, `/access/v1/evaluations` | `POST` | OpenID AuthZEN 1.0 (fixed spec path; shares `evaluate_and_record` core) | `federation/oidc_authzen.rs` / `grdr-proxy` | `decide`, `gateway`, Console `api` | Private-key JWT, mTLS, or deployment token |
| `/scim/v2/Users`, `/scim/v2/Users/{id}`, `/scim/v2/Groups`, `/scim/v2/Agents` | `GET`, `POST`, `PATCH`, `DELETE` | SCIM 2.0 (RFC 7643, 7644, 9865) | `grdr-server/src/federation/mod.rs` | Console `api` | SCIM org bearer token |
| `/ssf/streams`, `/ssf/poll`, `/ssf/events` | `GET`, `POST` | OpenID Shared Signals & CAEP 1.0 | `grdr-server/src/federation/mod.rs` | Console `api` | SSF bearer / Security Event Token |
| `/.well-known/oauth-protected-resource/mcp` | `GET` | RFC 9728 / MCP 2026-07-28 | `grdr-server/src/mcp_server/mod.rs` | Console `api` | Public |
| `/mcp/register` | `POST` | MCP 2026-07-28 (403 DCR refused; use CIMD) | `grdr-server/src/mcp_server/mod.rs` | Console `api` | Public (always denies registration) |
| `/mcp` | `POST` (`GET`/`DELETE` -> 405) | MCP Streamable HTTP JSON-RPC over `McpToolService` | `grdr-server/src/mcp_server/mod.rs` | Console `api` | Org-bound read-only OAuth bearer token |
| `/adapters/anthropic/inference-hooks/{instance}` | `POST` | Anthropic inference hook signature & payload (moved off `/v1`) | `grdr-server/src/vpa/mod.rs` | Server `vpa` / `decide` | Vendor HMAC/Ed25519 signature + instance key |
| `/adapters/copilot-studio/{instance}/validate`, `/adapters/copilot-studio/{instance}/analyze-tool-execution` | `POST` | Microsoft Copilot Studio External Security Provider (moved off `/v1`) | `grdr-server/src/vpa/mod.rs` | Server `vpa` / `decide` | Microsoft Entra JWT + instance binding |
| `/adapters/chat/{instance}/callback` | `POST` | Slack, Teams, Discord interactive webhook callback (moved off `/v1`) | `grdr-server/src/chat/mod.rs` | Console `api` | Platform signing secret verification |
| `/beta/litellm_basic_guardrail_api` | `POST` | LiteLLM Generic Guardrail server contract | `grdr-server/src/gateway/mod.rs`, `grdr-proxy/src/gateway.rs` | `gateway` / `grdr-proxy`, Console `api` | Session instance token or shared deployment secret; service-account bearer token on the server |
| `/adapters/agentgateway`, `/adapters/agent-router`, `/adapters/kong` | `POST` | External proxy plugin callbacks in `gateway_adapters.json` (moved off `/v1`) | `grdr-server/src/gateway/mod.rs`, `grdr-proxy/src/gateway.rs` | `gateway` / `grdr-proxy`, Console `api` | Session instance token or shared deployment secret; service-account bearer token on the server |
| `/v1/traces`, `/v1/logs`, `/v1/metrics` | `POST` | OpenTelemetry Protocol (OTLP/HTTP) default signal paths | `grdr-server/src/otlp_relay/mod.rs` | Console `api` | Service-account bearer token |
| `/openapi.json` | `GET` | OpenAPI 3.1 per-realm generated specification | `grdr-server` | `api` (`grdr-api`) & `operator` (`grdr-operator`) | Public / listener realm isolated (`D-70`) |
| `/livez`, `/readyz` | `GET` | Kubernetes-convention liveness & readiness probes | `grdr-server/src/listeners.rs` | Management listener | Unauthenticated internal health check |
| `/*` (SPA fallback when `--web-dir` is set) | `GET` | Static console asset delivery (`D-42`) | `grdr-server/src/startup.rs` | Console / Operator web listeners | Static public assets |

`POST /v1/guard` is retired in favour of `grdr.api.verdict.v1alpha1.VerdictService/Evaluate`, `GET /v1/gateway/assurance` becomes a Connect assurance RPC (on `InventoryService` or `GatewayService`), and every vendor adapter path moves off `/v1/adapters/...` to `/adapters/...`. Outside OpenID AuthZEN's spec-fixed `/access/v1/evaluation(s)`, no `/v1` HTTP route remains.

## Enforced by

- `buf lint`, `buf breaking`, and descriptor governance tests verifying `(grdr.common.v1alpha1.scope)`, `(grdr.common.v1alpha1.audit)`, `(grdr.common.v1alpha1.rate_class)`, `(grdr.common.v1alpha1.collection)`, and zero `(grdr.common.v1alpha1.mcp_exposed)` leakage on restricted services.
- CI `buf generate --dry-run` / drift check ensuring Rust (`buffa` + `connectrpc`), TypeScript, Go, Python, OpenAPI (`grdr-api.openapi.json` and `grdr-operator.openapi.json`), webhook JSON Schemas, Terraform provider schemas, and MCP tool schemas match `contracts/proto/`.
- CI golden-vector conformance test comparing `connectrpc` (`buffa`) handlers against `tonic` (`prost`) and verifying strict rejection of unknown JSON keys, uppercase/lowercase enum aliases, and hand `/v1` routes outside `contracts/http-routes.toml`.

## Consequences

- **Positive:** One contract drives wire serialization, Rust/TS/Go/Python SDKs, OpenAPI docs per realm, webhook schemas, Terraform resources, and MCP tool definitions without parallel metadata files or drift.
- **Negative / Migration:** Existing tests, CLI/daemon adapters, web packages, and design documents referencing `/v1/*` routes, `[server.rest]`, or lowercase enum aliases must migrate across Epic `#957` (`#936`-`#954`) in coordinated slices with no compatibility shims.

## Alternatives rejected

- **Keep hand `/v1` REST alongside Connect (`endpoints.json` + `google.api.http` transcoding):** Doubles router, auth, rate-limit, idempotency, OpenAPI, and test surface area for zero new capability, because Connect unary POST JSON already handles browsers, curl, and external partners.
- **Maintain side-by-side `prost` and `buffa` runtime codecs in `grdr-proto`:** Duplicates generated types and build time across every crate; `tonic` + `prost` belongs exclusively in CI golden-vector tests.
- **Relax proto3 JSON parsing with `serde` aliases during transition:** Perpetuates two wire representations pre-release and masks caller bugs.

## Revisit when

- `connectrpc` reaches `1.0` (retire the parallel `tonic` golden-vector harness in CI or promote it to an optional conformance check).
- An external open standard adopts a path prefix incompatible with `contracts/http-routes.toml` registration.
