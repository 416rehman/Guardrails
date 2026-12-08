# grdr-cabi-testkit

A test helper that generates C headers and machine-readable ABI descriptions from Rust FFI crates, and fails the test build whenever the checked-in files drift from the code.

## Who uses it

Contributors maintaining an exported C interface or adding a new C library surface, and CI. It is a test-only tool crate (`dev-dependencies`) and is not compiled into any shipped library or executable.

## What it generates

For each C-exporting crate, `tests/abi.rs` declares the exported constants, enums, opaque types, `#[repr(C)]` structs, and `extern "C"` functions using `Abi` and the `abi_enum!`, `abi_struct!`, and `abi_fn!` macros. From that single description, `grdr-cabi-testkit` builds two checked-in files in [`contracts/abi/`](../../contracts/abi/):

- `<name>.h`: a C and C++ compatible header with include guards, fixed-width integer types, enums, struct definitions, and function prototypes.
- `<name>.abi.json`: a 64-bit JSON description (`grdr.abi.v1alpha1`) recording enum values, struct sizes, alignments, field offsets, and function signatures.

The compiler checks every macro reference against the real Rust symbols and layouts, so missing fields, changed types, or mismatched signatures fail to compile or fail the drift test.

## Use it

1. Add `grdr-cabi-testkit = { workspace = true }` under `[dev-dependencies]` in your crate's `Cargo.toml`.
2. Add `tests/abi.rs` describing your surface with `Abi`, `abi_enum!`, `abi_struct!`, and `abi_fn!`, and call `declared_abi().check_files(&abi_dir, "<name>")` where `abi_dir` points to `contracts/abi`.
3. Verify that the checked-in files match the code:

```sh
cargo test -p <crate> --test abi --locked
```

When a checked-in `.h` or `.abi.json` file differs from the Rust definitions or is missing, `check_files` fails the test and prints the exact regenerate command.

4. Regenerate the checked-in header and JSON after an intentional ABI change:

```sh
GRDR_WRITE_ABI=1 cargo test -p <crate> --test abi --locked
```

Run the testkit's own unit tests:

```sh
cargo test -p grdr-cabi-testkit --locked
```

## Related

- [`contracts/abi/`](../../contracts/abi/): the generated C headers and ABI JSON descriptions.
- [`grdr-sensor-macos`](../grdr-sensor-macos/): macOS native interface built with this testkit.
