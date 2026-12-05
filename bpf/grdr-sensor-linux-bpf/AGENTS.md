# grdr-sensor-linux-bpf

layer: 3   privilege: privileged   renders: none
surface: internal   squad: linux   trust core: yes
stability: not applicable (internal crate)
design: docs/design/10-sensor-linux-containers-ci.md sections 2 and 3; notes: none (internal crate)

## Purpose
The Linux kernel programs, licensed `GPL-2.0-only OR BSD-2-Clause` (ADR-0004), outside the workspace and built to one object the back end loads, never a Cargo dependency (design/10 section 3). The same crate holds the decision functions the programs call, so a host test of them is a test of the kernel logic.

## Invariants
- Dependency edges: none. `aya-ebpf` is optional behind the `kernel-programs` feature and used only by the `grdr-sensor-linux-kernel` binary. No crate depends on this one (design/10 R2).
- Checked or saturating arithmetic: `#![deny(clippy::arithmetic_side_effects)]` at the crate root (ADR-0022).
- No panic path in non-test code: the clippy deny lints of its own `[lints]` table, a copy of the root's.
- `unsafe_code` is `deny` in its own `[lints]` table; each helper call that needs `unsafe` takes a `// SAFETY:` comment.
- Formats no text a person or an agent reads (`renders = "none"`).
- Trust core: `bpf/**` in security/trust-core.paths (D-63).
- Not a workspace member: the root `exclude` and its own empty `[workspace]` table.
- Line 1 of `src/lib.rs` is `// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause` and line 2 is `// SPDX-FileCopyrightText: <holder>`, the `[legal] copyright_holder` of `contracts/interface/brand/brand.toml`; the object's licence string is `Dual BSD/GPL`.
- Programs are written in Rust with aya-ebpf and never in C (owner rule). A hook aya cannot express, such as `fmod_ret`, is left out and the probe drops that host to the next tier.
- `src/abi` is everything that crosses the kernel and user-space boundary (map layouts, ring frames, the FNV-1a key hash). Its files use only `core` and `super::` paths, because `grdr-sensor-linux` compiles the same tree with `#[path]`.
- Capacities come from `[endpoint.linux_sensor]` of `contracts/limits.toml`: `build.rs` writes them into `limits.rs`, so the object cannot carry a stale number. The loader sets the same values again.
- Program names carry the attach point: `lsm_<hook>`, `tp_<raw tracepoint>`, `cgroup_<attach type>`. The back end derives the hook from the name, so the object is the one source for what attaches.
- Every program function is `#[inline(always)]`: the verifier rejects a non-inlined global function that takes a struct argument.
- Kernel struct offsets come from the running kernel's BTF through `kernel_layout` (`LAYOUT_FIELD_SOURCES`), never from compiled-in offsets. A program that finds the layout not ready allows and emits nothing.
- Sources that may be absent are `usize` with zero for none: an `Option` payload is undefined when `None`, and the verifier rejects copying it.
- Every task id in a map or a frame is the tgid in the initial PID namespace. A sensor inside another PID namespace must register agent roots from the tgid in the exec event, never from its own `getpid`.
- A lineage entry is removed when the last thread of the group exits, not when the leader does. Fork depth saturates at `MAX_LINEAGE_DEPTH` and stays in the session; a full lineage table marks only that session's cgroup in `session_overflow`.
- A DNS entry is keyed by cgroup and never allows a connect on its own; the cgroup needs a `domain_policy` rule. A TCP rule does not allow UDP: the protocol comes from the socket type.
- Frames are reserved in place in the ring at the full size of their channel and zero padded. Sequence numbers count per CPU in 32 bits with the CPU id in the low `SEQ_CPU_BITS` bits, advanced with an atomic add.
- Policy decisions live in `evaluate` and `net_maps` behind `PolicyView`; the in-memory model and the kernel maps share them.
- A sandboxed task whose namespaces or cgroup differ from its recorded ones is an escape; a recorded id of zero is not compared.
- CI builds the signed `.o` the back end loads (ARCH-011). `.github/workflows/kernel-object.yml` formats and lints the crate and the programs, and builds and loads the object on x86_64 and aarch64 for every change under `bpf/`. The `kernel-object` job of `.github/workflows/release.yml` builds the object from the tagged source, signs its manifest with the release key (`grdr-kernel-object-sign`) and publishes `grdr-kernel-object-<version>-<arch>.o` with its `.sha256`, `.manifest.json` and `.manifest.sig`, each cosign-signed with build provenance.

## Allowed dependencies
The library has none. `aya-ebpf` is an optional dependency behind the `kernel-programs` feature, used only by the `grdr-sensor-linux-kernel` binary. No crate depends on this one (design/10 R2).

## How to test
- `cargo fmt --manifest-path bpf/grdr-sensor-linux-bpf/Cargo.toml -- --check`
- `cargo clippy --locked --manifest-path bpf/grdr-sensor-linux-bpf/Cargo.toml -- -D warnings`
- `cargo test --locked --manifest-path bpf/grdr-sensor-linux-bpf/Cargo.toml`
- Build the object (Linux, nightly with `rust-src`, `bpf-linker` 0.13): `RUSTFLAGS='-C target-cpu=v3 -C link-arg=--btf' cargo +nightly build --release --manifest-path bpf/grdr-sensor-linux-bpf/Cargo.toml --features kernel-programs --bin grdr-sensor-linux-kernel --target bpfel-unknown-none -Z build-std=core`
- Lint the programs: the same command with `clippy -- -D warnings` in place of `build`.
- Load it into a kernel as root with bpffs mounted: `GRDR_KERNEL_OBJECT=<object> cargo test -p grdr-sensor-linux --test kernel_programs -- --test-threads=1`
- Oracle: the kernel verifier on the design/10 section 14 matrix, and the reference model in `evaluate`, which the kernel programs call themselves.
- Fuzz target: `fuzz_sensor_linux_ring_frame` decodes ring frames with this crate `abi::wire_codec` through the back end. The programs read kernel memory, not external input, so they have no parser to fuzz.

## Data classes
Reads: kernel task, file, socket and cgroup structures through BPF helpers. Writes: ring frames (paths, command names and the first 256 bytes of argv, Restricted) and map entries. Logs: none; the programs write no log.

## Limits
Bounds in `contracts/limits.toml` section `endpoint.linux_sensor`: `dns_map_max_entries`, `expectation_map_max_entries`, `protected_inodes_max_entries`, `proc_lineage_max_entries`, `net_scope_policy_max_entries`, `broker_sockets_max_entries`, `self_protect_max_entries`, `session_cgroups_max_entries` and `ringbuf_size_per_cpu_bytes`. The wire format sizes (`MAX_PATH_LEN`, `MAX_ARGV_PREVIEW_LEN` and the other `MAX_*` of `abi::wire`) are part of the frame format, not tunable bounds.

## Do not
- Enable kernel enforcement before S-12 and the D-63 review.
- Add a dependency, or a path into the sensor crate, to `abi`: it must stay `core`-only.
