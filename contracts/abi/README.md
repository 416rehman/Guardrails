# abi

Checked-in C headers and machine-readable JSON descriptions of the Guardrails C interfaces, for programs written in other languages that embed Guardrails decisions.

## Who uses it

Integrators calling Guardrails from C, C++, Go or another language through foreign-function bindings, and contributors changing the exported C functions or structs.

## What is here

- `grdr.h` and `grdr.abi.json`: the JSON decision interface exported by [`grdr-ffi`](../../crates/grdr-ffi/) (`grdr_ffi_eval_json`, `grdr_ffi_essentials_pack_json`, `grdr_ffi_free_string`, and the 1 MiB input limit `GRDR_FFI_MAX_JSON_BYTES`).
- `grdr_sensor_macos.h` and `grdr_sensor_macos.abi.json`: the interface the macOS Swift extensions call in [`grdr-sensor-macos`](../../crates/grdr-sensor-macos/) (`grdr_macos_*`), imported through `platform/macos/Bridge/module.modulemap`.
- `grdr_fastpath.h` and `grdr_fastpath.abi.json`: the allocation-free floor check and host-profile check exported by [`grdr-fastpath-ffi`](../../crates/grdr-fastpath-ffi/) (`grdr_fastpath_eval_rules`, `grdr_fastpath_assess_host_profile`, and their constants, enums and structs).

Each file is generated from the Rust crates by [`grdr-cabi-testkit`](../../crates/grdr-cabi-testkit/) so the checked-in headers and struct layouts cannot drift from the compiled code. New C surfaces (such as the telemetry kit's `grdr_kit.h`) use [`grdr-cabi-testkit`](../../crates/grdr-cabi-testkit/) in the same way. Do not edit these files by hand.

## Use it

Verify that the checked-in files match the crates:

```sh
cargo test -p grdr-ffi --test abi --locked
cargo test -p grdr-fastpath-ffi --test abi --locked
cargo test -p grdr-sensor-macos --test abi --locked
```

Regenerate them after an intentional interface change:

```sh
GRDR_WRITE_ABI=1 cargo test -p grdr-ffi --test abi --locked
GRDR_WRITE_ABI=1 cargo test -p grdr-fastpath-ffi --test abi --locked
GRDR_WRITE_ABI=1 cargo test -p grdr-sensor-macos --test abi --locked
```

## Status

The ABI descriptions use schema `grdr.abi.v1alpha1` on 64-bit targets and can change before a stable release.

## Related

- [`grdr-cabi-testkit`](../../crates/grdr-cabi-testkit/): the shared C header and ABI JSON generator.
- [`grdr-ffi`](../../crates/grdr-ffi/): the JSON decision engine library.
- [`grdr-fastpath-ffi`](../../crates/grdr-fastpath-ffi/): the fast floor-check library.
