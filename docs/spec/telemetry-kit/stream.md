<!-- SPDX-License-Identifier: Apache-2.0 OR CC-BY-4.0 -->

# Telemetry Kit Out-of-Process Stream (`grdr-kit-service`)

This document specifies the out-of-process telemetry kit service (`programs/grdr-kit-service`) and the client protocol used by `grdr_kit_connect` (and its zero-cgo Go / .NET connect implementations). It replaces the embedded engine sidecar (`EngineService`) dropped by `ADR-0058`.

## 1. Purpose and Isolation Boundaries

Vendors that choose not to load a third-party `cdylib` or `staticlib` into their security agent process run `grdr-kit-service` as a dedicated low-privilege local daemon/service. It runs the same `grdr-kit` collectors (`grdr-discover`, `grdr-kit-hook` endpoint, `grdr-kit-mcp` opt-in relay, `grdr-sensor-host` Observe mode) and streams identical post-filter encoded frames to authorized local subscribers.

- **Local-only IPC:** `grdr-kit-service` never opens any TCP listener or remote network socket (`P16`, `ADR-0058`).
- **Endpoint resolution:** The canonical pipe or socket path is resolved once from `grdr_wire::endpoint` via a dedicated `EndpointServiceKind::Kit` slug (overridable by explicit service config / `--endpoint`).
  - **Windows:** Named pipe via `grdr-ipc-os` `WindowsNamedPipeAcceptor::bind`, constructed with `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, and an explicit SDDL DACL generated purely from `allowed_principals`.
  - **Linux and macOS:** Unix domain socket via `grdr-ipc-os` `UnixDomainAcceptor`, bound in a restricted directory with socket mode `0660` and the configured group.

## 2. Deny-by-Default Peer Authentication

Transport ACLs are the first gate; OS kernel peer verification (`grdr-peer-os` + `grdr-wire::peer_auth`) is the mandatory second gate on every accepted connection and client open (`ARCH-025`, `ARCH-028`, `docs/design/11-endpoint-engineering.md`).

### Service Policy (`allowed_principals` and `require_signed_client`)

- **Deny by default:** If the service configuration lists an empty `allowed_principals`, **no subscriber can connect** (`grdr-kit-service` refuses all connections and logs one `GRDR-KIT-<NNNN>` startup warning).
- **`allowed_principals` allow-list:** Data list of permitted Windows SIDs (for example LocalSystem or a vendor service SID) or Unix UIDs/GIDs evaluated through `grdr-peer-os` `PeerAuthPolicy` / `evaluate_peer_auth`. Non-matching peers are refused before protocol decode with `GRDR_KIT_E_AUTH`.
- **Optional `require_signed_client`:** When configured as data in service configuration, the service also checks caller executable identity (`ExeIdentity` / OS trust verification):
  - Windows: Authenticode signer subject.
  - macOS: Apple Team ID and signing identifier (`signing_id`).
  - Linux: executable path and expected SHA-256 digest.

### Mutual Server Verification (`verify_server_peer`)

To close endpoint-squatting attacks (`TM-4`), every client (`grdr_kit_connect`, Go `Connect` mode, .NET `Kit.Connect`) opens the local endpoint strictly through `grdr_wire::peer_auth::open` (over `grdr-ipc-os` `Connector` in native mode) and runs `verify_server_peer`:
- Refuses any endpoint owned by an unexpected user or service SID with `GRDR_KIT_E_AUTH` before reading `KitHello` or transmitting `KitSubscribe`.

## 3. Framed Wire Protocol (`grdr.kit.v1alpha1`)

Messages travel inside `grdr-wire` `AuthenticatedChannel` length-prefixed frames bounded by `max_frame_bytes` (`contracts/limits.toml`) with credit-based flow control (`AuthenticatedChannel::send_credit_grant`). Oversized or malformed frames drop the subscriber connection and record `GRDR_KIT_E_RESOURCE` / `GRDR_KIT_E_DECODE` without affecting collectors or other subscribers.

All four protocol messages live in `contracts/proto/grdr/kit/v1alpha1/` and carry `DataClass` options (`ARCH-007` / `ADR-0007`) with zero verdict or policy fields:

| Message | Direction | Contract |
|---|---|---|
| `KitHello` | Client -> Service -> Client | Version range negotiation (`D-71`). Client sends `expected_abi`, accepted `abi_range`, and accepted `kit_schema_rev` range. Service replies with its active `abi_version` and `kit_schema_rev`. Non-overlapping ranges fail immediately with `GRDR_KIT_E_VERSION` and close the stream cleanly. |
| `KitSubscribe` | Client -> Service | Selects `encoding` (`PROTOBUF`, `JSON`, `OCSF_1_9`, `OCSF_1_3`), optional `event_class_filter[]`, and requested `CaptureLevel`. **Ceiling invariant (`P8`):** the subscriber's requested `CaptureLevel` may equal or narrow (make stricter) the service's configured level, never raise it. Requesting a level looser than the service ceiling is refused with `GRDR_KIT_E_CONFIG`. |
| `KitEvent` | Service -> Client | Carries the exact same encoded `KitEvent` payload bytes (or ProtoJSON / OCSF bytes matching `KitSubscribe.encoding`) produced after the shared capture filter as the in-process `grdr_kit_event_cb`. Subscribers share per-subscriber bounded rings sized from `contracts/limits.toml`: one slow subscriber drops its own oldest frames without stalling collection or starving sibling subscribers. |
| `KitHealth` | Service -> Client | Periodic and edge-triggered health frame reporting unavailable/degraded event sources (`reason`, missing privilege/entitlement/tier) and per-subscriber queue overflow drops (`drop_count`, `first_dropped_seq`, `last_dropped_seq`). |

## 4. OS Service Descriptors

`programs/grdr-kit-service` ships service descriptor templates generated from data (`SOCKET_UNIT_TEMPLATES` / `deploy/packaging/`) so the endpoint socket path comes from one single source:
- **Linux:** `systemd` `.service` and socket-activated `.socket` units running under a dedicated low-privilege service account granting only enabled sensor capabilities.
- **macOS:** `launchd` `.plist` descriptor for low-privilege background execution.
- **Windows:** Windows Service definition running under a dedicated service SID with SDDL-scoped pipe ownership.
