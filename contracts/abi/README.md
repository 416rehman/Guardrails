# abi

Checked-in C headers and machine-readable JSON descriptions of the Guardrails C interfaces, for programs and Swift extensions calling into Rust crates through foreign-function bindings.

## Who uses it

Platform extensions and external integrators calling Guardrails over C ABI boundaries, and contributors changing the exported C functions or structs.

## What is here

- `grdr_sensor_macos.h` and `grdr_sensor_macos.abi.json`: the interface the macOS Swift extensions call in [`grdr-sensor-macos`](../../crates/grdr-sensor-macos/) (`grdr_macos_*`), imported through `platform/macos/Bridge/module.modulemap`.

Each file is generated from the Rust crates by [`grdr-cabi-testkit`](../../crates/grdr-cabi-testkit/) so the checked-in headers and struct layouts cannot drift from the compiled code. New C surfaces (such as the telemetry kit's `grdr_kit.h`) use [`grdr-cabi-testkit`](../../crates/grdr-cabi-testkit/) in the same way. Do not edit these files by hand.

## Use it

Verify that the checked-in files match the crates:

```sh
cargo test -p grdr-sensor-macos --test abi --locked
```

Regenerate them after an intentional interface change:

```sh
GRDR_WRITE_ABI=1 cargo test -p grdr-sensor-macos --test abi --locked
```

## Status

The ABI descriptions use schema `grdr.abi.v1alpha1` on 64-bit targets and can change before a stable release.

## Related

- [`grdr-cabi-testkit`](../../crates/grdr-cabi-testkit/): the shared C header and ABI JSON generator.
- [`grdr-sensor-macos`](../../crates/grdr-sensor-macos/): the macOS Endpoint Security and Network Extension bridge.
