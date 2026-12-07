# ADR-0034: Each FFI crate generates its C header in its own drift test, with layout and signature checks compiled into every build of the library

- Status: accepted, amended by [ADR-0058](ADR-0058-telemetry-kit-boundary.md) (real `tests/abi.rs` + shared `abi_support` / `grdr-cabi-testkit`; engine FFI crates superseded)
- Date: 2026-11-21
- Decided by: chief architect
- Spine: D-02, D-60, D-61, D-63, D-71, P8, P9, P14
- Requires: #2 (the FFI crates in the workspace); the items of the Enforced by section; #1668 and #1741 for the CI part of the protection of the contract and the header list
- RFC: 0004 (`rfcs/0004-c-header-generation-and-drift-check.md`), accepted on #474 as revision 6
- Work items: #474, #1776, #1777, #1778, #1779, #1780, #1781, #1784, #1817; #418, #388 and #247 apply it; #1588 adds the `embedded` profile to the header list

## Context
EM-2 (#418) originally asked for `grdr_fastpath.h`, #388 for `grdr.h`, and #247 for `grdr_sensor_macos.h` (`grdr_macos.h`) (`[all engine C bindings and host-contract docs superseded by ADR-0058]`; active headers are `contracts/abi/grdr_sensor_macos.h` and `contracts/abi/grdr_kit.h` per `docs/spec/telemetry-kit/c-abi.md`). Design/26 section 3 and design/03 section 7 gate each C ABI on a generated header diffed in CI.

The constraints:
- The static kit / C ABI closures follow `[kit]` in `contracts/architecture.toml` (superseding the former `grdr-fastpath-ffi` / `grdr-fastpath` closure of design/26 draft 4, per ADR-0058).
- cbindgen is MPL-2.0, which `supply-chain/licences.toml` keeps out of the libraries and closures it names.
- ADR-0029 removed `xtask`.
- The shipped libraries are built in configurations the test build differs from: the `embedded` profile's `panic = "abort"` (design/03 section 8), which Cargo ignores for tests; features a dev-dependency turns on in the test build but not in the shipped one; and aarch64 targets where `c_char` is unsigned.

RFC 0004 went through four review rounds: the persona council, `eval-architecture`, `eval-diff`, `eval-acceptance`, `eval-security` and `eval-adversarial`. After the third, the owner narrowed its promise to accidental drift, because a test that runs code its writer controls cannot defend against that writer. Round 4 found that the shipped configuration was never checked. Revision 6 closes that for layout and signatures in the library itself, and the session holding the owner's delegation ruled that it is decided without a further round. `eval-security` passed revision 6 on the second model (#474, comment 7069562494); its minor findings are must-fail cases of #1778 and #1779.

## Decision
Instead of per-crate `tests/header_drift.rs`, layout-assert C files, generated `src/<file>_abi.rs`, `[[c_header]]` rows in `surfaces.toml`, or a separate multi-compiler `c-headers` CI job (none of which were built), the repository implements C header generation and drift checking through each C-exporting crate's `tests/abi.rs` backed by the shared `abi_support` helper (originally inside `crates/grdr-fastpath-ffi/tests/abi_support/mod.rs` [crate superseded by ADR-0058], shared via `#[path]` and extracted into the internal `tool` crate `crates/grdr-cabi-testkit` per `#970`):

- Each native C surface crate (`crates/grdr-sensor-macos/tests/abi.rs` generating `contracts/abi/grdr_sensor_macos.h` + `.abi.json`, and `crates/grdr-kit/tests/abi.rs` generating `contracts/abi/grdr_kit.h` + `.abi.json` under `#986`; earlier engine crates `grdr-fastpath-ffi` and `grdr-ffi` superseded by ADR-0058) describes its constants, enums, opaque handles, `#[repr(C)]` structs, and `extern "C"` exports using `Abi`, `FuncDesc`, `StructDesc`, `EnumDesc`, and the `abi_fn!` / `abi_struct!` / `abi_enum!` macros (`grdr.abi.v1alpha1`).
- `check_files` renders the deterministic C header and `.abi.json` descriptor into the caller-supplied `contracts/abi/` directory. Setting `GRDR_WRITE_ABI=1` rewrites the checked-in artefacts; any normal `cargo test -p <crate> --test abi --locked` run fails immediately if either `.h` or `.abi.json` drifts from the Rust descriptors.
- `grdr-cabi-testkit` is an internal `layer = "tool"` crate (`publish = false`, std-only, zero external dependencies, zero `unsafe`).

The promise remains accidental drift (`HDR-1`..`HDR-5` goals upheld without generated `.c` harness files, maintaining `D-72` Rust-only native code):
- review of every pull request that changes an ABI descriptor, a C-exporting crate's source or manifest, or a generated `contracts/abi/*` file. For trust-core crates (`crates/grdr-kit` C ABI boundary, `crates/grdr-sensor-macos`; historically `grdr-fastpath-ffi` and `grdr-ffi` [superseded by ADR-0058]), that is `eval-security`, `eval-adversarial` and two passing evaluators on different models (D-63). For `grdr-cabi-testkit`, it is the high-tier evaluators of `.claude/risk-tiers.toml` (#1777);
- exported-symbol verification on release cdylib builds (`#991`);
- protection of `docs/spec/telemetry-kit/**` and `contracts/surfaces.toml` (superseding `spec/host-contract/**` per ADR-0058).

What remains is accepted for an experimental surface (D-60), and is not claimed as closed: a hostile change to the ABI behind the same exported symbol, by a writer who also passes that review.

No third-party dependency, licence change, public crate or same-layer edge is added. The `grdr_status` block of `grdr.h` and `grdr_fastpath.h` is one piece of default content, so the two blocks are identical.

## Enforced by
- The drift test of each FFI crate, `HDR-1` to `HDR-5`, the generated `src/<file>_abi.rs`, the pack pragmas, the fence rule and the testkit's seeded unit tests: #1778. From `eval-security`'s revision 6 findings, #1778 also asserts constant and status values in the generated file, requires the generated module's two lines exactly, reads contract fences by default deny, and applies the `c_char` rule to types, not lines. Its acceptance includes eval-adversarial round 4's P1, P1e, F1 to F3, X4 and D1 and eval-security round 4's packing case as must-fail cases.
- Compile-time checks of the descriptor and their `compile_fail` doctests: #1778, and #418 for `grdr_fp_arena_size`.
- `c-headers` steps 1, 2, 3 and 5: #1779. Its acceptance includes eval-adversarial round 4's P1 and P1e, eval-security round 4's F1 and packing case, and the sketch's T1 as must-fail cases. Step 4, the export tables: #1784.
- Review of every change to a descriptor, an FFI crate's source or manifest, or a generated file, by the evaluators the Decision names, on each pull request: `security/trust-core.paths` and the high-tier rows of #1777.
- The protection of `docs/spec/telemetry-kit/**` (replacing `spec/host-contract/**`, superseded by ADR-0058) and `contracts/surfaces.toml`: review today, under ADR-0035; #1668's write-set job and `rfc-required` (#1741), both pending while open.
- High tier for `crates/grdr-cabi-testkit/**`, `crates/*/tests/abi.rs`, and `contracts/abi/*`.
- `ARCH-001` over the testkit's `layer = "tool"`, and `[kit]` closure + `deny.embedded.toml` checks (replacing the earlier `grdr-fastpath-ffi` tree check [superseded by ADR-0058]).
- #1771, the cross-release compatibility check, as a gate of the first release that ships a header and of any move out of experimental.

## Consequences
- Changing an exported function takes three hand edits and a bless: the contract (an issue first, since it is protected), the Rust, and the descriptor. The bless sets `RUSTFLAGS="--cfg grdr_bless"`, which rebuilds the crate's dependencies once.
- Exports live at the top level of `src/lib.rs`, so #418's modules hold implementations only.
- The FFI libraries do not build for a 32-bit target until that target has its checks and its compiler leg.
- The test reads `spec/` and `surfaces.toml` from the crate directory, so a published FFI crate excludes `tests/header_drift.rs` from its package.
- Embedders get a committed header and a layout source they can compile without Rust, with the data class and encoding beside each field and a layout that survives their packing.
- Not covered, as RFC 0004 section 10 states:
  - a hostile change to the ABI behind the same exported symbol, by a writer who also passes trust-core review. It is accepted while the surface is experimental (D-60);
  - a target or profile the header's row does not list. Only the library's own layout and signature checks run there, not the drift test;
  - whether a field's data class is right. The contract states it and `HDR-3` holds the descriptor to it, but its correctness is review of the protected contract;
  - behaviour, which is #418's and #388's tests;
  - compilers off Linux on a pull request. A pull request compiles the headers with gcc and clang only. MSVC and Apple clang run in the dispatched run on the head, on pushes to `main` and nightly, and never in a private copy.

## Alternatives rejected
- A hand-written header parsed against the crate's source: two parsers, a new dependency, and no layout check (RFC 0004, Alternative a).
- cbindgen as a dependency or in `build.rs`: dev graph cost, no layout or contract check, and the fast-path closure (b1, b2). As a pinned tool it stays the fallback (b3).
- An `xtask` tool: removed by ADR-0029 (b4).
- The testkit as a public layer 1 crate: design/03's `tool` layer already covers it (i).
- A C compile inside `cargo test`, or a CI job with its own system list (j, m).
- A line-based scan of `src/lib.rs` as the export check, or rustdoc JSON as the compiler's view: broken from several directions, or unstable on the pinned toolchain (o, p).
- A drift test that defends against a hostile descriptor writer: the test runs that writer's code, so each closed route opened another (s).

## Revisit when
- A C header is to leave experimental (D-60). The hostile-writer residual was accepted for an experimental surface only, so it is decided again before the header's `class` changes.
- #1668 or #1741 is closed without landing, which leaves the contract and the header list protected by review alone.
- The drift tests and `c-headers` together give a false failure that the stated rules cannot remove.
- A header needs a C construct the descriptor cannot express.
- For the last two, the fallback is cbindgen as a pinned tool (RFC 0004, Alternative b3), through a new RFC.
