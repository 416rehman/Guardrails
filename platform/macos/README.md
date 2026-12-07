# macOS Native Container App, Network Extension & Endpoint Security (`platform/macos/`)

This directory scaffolds the macOS System Extensions and Container App wrapping the `grdr-sensor-macos` Rust static library (`libgrdr_sensor_macos.a`) over its `catch_unwind`-guarded fixed `#[repr(C)]` ABI, whose header [`contracts/abi/grdr_sensor_macos.h`](../../contracts/abi/grdr_sensor_macos.h) is generated from the Rust crate.

## Layout

- `Bridge/`: `module.modulemap` exposing the generated `grdr_macos_*` header to Swift as the `GrdrSensorMacOSBridge` module. Regenerate the header after an interface change with `GRDR_WRITE_ABI=1 cargo test -p grdr-sensor-macos --test abi`.
- `ContainerApp/`: `com.guardrailshq.grdr` menu-bar / activation host invoking `OSSystemExtensionRequest` to activate the Network Extension and Endpoint Security system extensions. A first install activates at once; an upgrade of the Network Extension waits for the screen to sleep, the Mac to wake or the session to restart, so open connections are not dropped.
- `NetworkExtension/`: `com.guardrailshq.grdr.netext` (`NEFilterDataProvider` Inspector grade + multi-record TLS ClientHello SNI peek + QUIC UDP/443 drop, opt-in `NEDNSProxyProvider` UDP/TCP resolver, opt-in `NETransparentProxyProvider` audit-token routed relay). Under default-deny only destinations an Allow rule names leave; a flow that ends before its ClientHello is complete is decided on what is known. DNS answers name only the flows of the process that asked (uid, audit session, pid). Flow verdicts and DNS answers of agent processes are queued for the daemon (`drainFlowTelemetry`).
- `EndpointSecurityExtension/`: `com.guardrailshq.grdr.esext` (4 isolated `es_new_client` concerns with inverted muting, `ES_DEADLINE_MISS_MODE_FAIL_OPEN` on macOS 27 and later, `es_new_descendants_client` supervisor for macOS 27+, and audit-token/Team-ID verified XPC daemon bridge). `AUTH_OPEN` is answered with `es_respond_flags_result`; an exec allow is cached only for a root-owned, hardened-runtime binary that no agent-scoped rule restricts. `AUTH_EXEC` telemetry carries bounded argv, working directory, script and cdhash.

## XPC callers

The ES extension answers ping, ABI version and client status to any peer signed with our Team ID, including the container app. Every method that changes enforcement, reveals session data or drains telemetry answers only root peers signed as the daemon or one of our system extensions. The Network Extension accepts only root peers signed as the daemon or the ES extension.

## External Blockers (`[EXT]`)

- `[EXT]` **Apple Developer Program Membership & Team ID (`DEVELOPMENT_TEAM`):** Activating a System Extension (`OSSystemExtensionRequest`), code-signing `.app`/`.appex`/`.systemextension` bundles, notarizing `.pkg` installers, and using `NetworkExtension` entitlements (`com.apple.developer.networking.networkextension`) require an enrolled paid Apple Developer Program account and organization Team ID (aligned with `contracts/interface/brand/brand.toml` `com.guardrailshq.grdr.*`).
- `[EXT]` **Endpoint Security Entitlement Approval (`com.apple.developer.endpoint-security.client`):** Deploying `EndpointSecurityExtension` and `es_new_descendants_client` on SIP-enabled customer Macs requires Apple's manual per-bundle-ID entitlement approval (`com.apple.developer.endpoint-security.client` in provisioning profile). Until granted, builds targeting SIP-off lab guests use `GRDR_MACOS_ES=1`.
- `[EXT]` **macOS Xcode/Swift Toolchain Build:** Building and signing the Xcode/SwiftPM `.app` and `.systemextension` bundles requires macOS (`Xcode 16+` / Swift 6 SDK) with `cargo build --release -p grdr-sensor-macos` built first to produce `target/release/libgrdr_sensor_macos.a`.

## Build Steps on macOS

```bash
cargo build --release -p grdr-sensor-macos
swift build --package-path platform/macos -c release -Xlinker -L../../target/release
```

SwiftPM builds three executables whose names match each bundle's `CFBundleExecutable`: `GuardrailsADR` (container app), `GrdrNetworkExtension` (calls `NEProvider.startSystemExtensionMode()`) and `GrdrEndpointSecurityExtension`. Each is placed in its signed `.app` or `.systemextension` bundle with the matching `Info.plist` and entitlements.
