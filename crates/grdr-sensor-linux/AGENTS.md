# grdr-sensor-linux

layer: 3   privilege: privileged   renders: none
surface: internal   squad: linux   trust core: yes
stability: not applicable (internal crate)
design: docs/design/10-sensor-linux-containers-ci.md sections 1 to 7 and 10; notes: none (internal crate)

## Purpose
The Linux sensor back end: it implements `SensorPort` for the kernel object and procfs (design/10 Interfaces) and only collects and enforces (D-20). It runs in the daemon, loads and attaches the kernel object, writes the enforcement maps, reads the ring buffers, brokers fanotify and seccomp-unotify holds for session scopes, interposes DNS, and reads container identity from the CRI socket.

## Invariants
- Dependency edges: layers 0 to 2 only (`grdr-schema`, `grdr-crypto`, `grdr-model`, `grdr-ports`). Same-layer edges: none (ARCH-002).
- Checked or saturating arithmetic: `#![deny(clippy::arithmetic_side_effects)]` at the crate root (ADR-0022).
- No panic path in non-test code: the workspace clippy deny lints (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and the rest of the root table).
- OS adapter crate: `unsafe_code` is `deny`; each `unsafe` item takes a reasoned `#[allow]`, a `// SAFETY:` comment and an entry in `security/unsafe-register.toml`.
- The kernel object is loaded through `aya` (Linux only): `kernel_trust` decides whether the file may load, `kernel_object` loads and sizes the maps, `kernel_attach` attaches and pins, `kernel_maps` writes policy and reads rings.
- A kernel object loads only when a manifest signed by the release key names its SHA-256 and the host architecture. Every file in that check is opened with `openat2` and `RESOLVE_NO_SYMLINKS`, belongs to root or the loader user, and sits under directories that group and other cannot write.
- Map and ring capacities come from `[endpoint.linux_sensor]` of `contracts/limits.toml`: the object crate generates its defaults from the file at build time and the loader sets them through `set_max_entries`. No capacity is a constant in this crate.
- `kernel_abi` includes the object crate `abi` source tree with `#[path]`, so the map layouts and the ring frame codec are one source for the object and for this crate. A drift between them is a compile error, not a runtime surprise.
- Kernel struct offsets are resolved from `/sys/kernel/btf/vmlinux` (`kernel_btf`) and written to the `kernel_layout` map before any program attaches.
- A DNS answer labels an address only when its owner is the question name or a name its CNAME chain reaches, and only for the cgroup that asked. Its lifetime is capped by `dns_ttl_max_secs`. A label alone never allows a connect: the session needs a `domain_policy` rule for the name.
- fanotify answers an open outside a session scope at once. A session open waits on its own thread with its own deadline (`fanotify_hold_max_ms`), so one held open never delays another.
- seccomp `CONTINUE` is allowed only for syscalls the launcher names as pointer-free; the default list is empty.
- `seccomp_connect` answers the `connect` and address-bearing `sendto` notifications of a launched tree and never continues the call: it copies the address and buffer out once, checks the address against the launch policy (loopback proxy port, proxy bridge socket), and makes the call itself on a `pidfd_getfd` duplicate of the tree's socket. A UNIX path is pinned with `openat2` (`RESOLVE_NO_SYMLINKS`, `O_PATH`) and used through `/proc/self/fd/<n>`, so nothing swapped in after the check is reached; the pinned socket must have one name and the identity (device, inode) of a socket the launcher bound (`ConnectPolicy::known_sockets`). The notification names a thread, so the pidfd is opened for that thread (`PIDFD_THREAD`) and, where the kernel refuses the flag, for its thread group. Every memory read is bracketed by `NOTIF_ID_VALID`. Anything else fails with `EPERM`.
- CRI is spoken with `h2` and `prost`; the socket peer is checked with `SO_PEERCRED` after connect.
- A `seccheck` peer is bound to one pod before anything is allocated for it: `SO_PEERCRED` gives its pid, its executable must be one the operator lists and its cgroup must name one pod uid (`seccheck_peer`). The daemon accepts only points for containers the runtime lists in that pod. No text the sandbox sends names the agent or orders events: the agent comes from the pod, and a sandbox clock outside the ingest skew window is replaced by the receive time.
- Formats no text a person or an agent reads (`renders = "none"`).
- Never sets a provenance grade; the daemon stamps it.
- The probe never branches on distribution name or version (design/10 section 1).
- Kernel enforcement needs S-12 and the D-63 review (D-19).

## Allowed dependencies
Layers 0 to 2. `aya` (Linux only) for the kernel object; `h2`, `http`, `bytes`, `prost` and `tokio` for the CRI client; `libc` for the system calls aya does not wrap. Same-layer edges in architecture.toml: none.

## How to test
- `cargo test --locked -p grdr-sensor-linux`
- With a built kernel object, as root and with bpffs mounted (the object build command is in `bpf/grdr-sensor-linux-bpf/AGENTS.md`): `GRDR_KERNEL_OBJECT=<object> cargo test -p grdr-sensor-linux --test kernel_programs -- --test-threads=1`. `grdr-kernel-object-sign --object <file> --sequence <n>` (the release job; seed on standard input) writes the signed manifest and signature beside an object. Set `GRDR_REQUIRE_KERNEL_TESTS=1` and the tests fail, not skip, when the object is missing; the `kernel-object` workflow does so on x86_64 and aarch64.
- Oracle: the kernel verifier, and the shared decision functions of the object crate (`evaluate`, `net_maps`), whose host tests the privileged test repeats against a real kernel. CRI is checked against an in-process `h2` server.
- Fuzz targets (`fuzz/fuzz_targets`): `fuzz_sensor_linux_ring_frame` (the ring decoder), `fuzz_sensor_linux_dns` (the DNS packet parser and bailiwick filter), `fuzz_sensor_linux_fanotify` (event metadata), `fuzz_sensor_linux_seccheck` (gVisor seccheck packets and handshakes) and `fuzz_sensor_linux_cri` (the CRI response frame). No differential target yet: no second implementation exists.

## Data classes
Reads: process names, paths, command lines and destination addresses of observed processes (Restricted); container ids, labels and annotations from the CRI runtime; kernel BTF. Writes: pinned maps and links under bpffs, and the ring and decision state it hands the daemon. Logs: LogSafe only; untrusted text passes `sanitize_log_fragment`.

## Limits
Bounds in `contracts/limits.toml` section `endpoint.linux_sensor`: `catalogue_file_max_bytes`, `seccheck_frame_max_bytes`, `seccheck_connections_max`, `seccheck_accept_poll_ms`, `seccheck_queue_max`, `seccheck_pending_max`, `seccheck_memory_max_bytes`, `seccheck_read_timeout_ms`, `cri_field_max_bytes`, `cri_annotations_max`, `cri_containers_max`, `cri_request_timeout_ms`, `cri_message_max_bytes`, `dns_map_max_entries`, `dns_ttl_max_secs`, `dns_upstream_timeout_ms`, `dns_listen_poll_ms`, `dns_failure_backoff_ms`, `dns_message_max_bytes`, `expectation_map_max_entries`, `protected_inodes_max_entries`, `proc_lineage_max_entries`, `net_scope_policy_max_entries`, `broker_sockets_max_entries`, `self_protect_max_entries`, `session_cgroups_max_entries`, `ringbuf_size_per_cpu_bytes`, `fanotify_hold_max_ms`, `fanotify_worker_threads`, `store_watch_processes_max`, `store_watch_findings_max`, `trampoline_cap` and `trampoline_slots_enforce`.

## Do not
- Take a Cargo dependency on `grdr-sensor-linux-bpf`: the object is built separately and loaded (design/10 section 3). The `abi` source tree is shared by path, not by dependency.
- Depend on `grdr-core` or another content parser: it is in the daemon's closure (ARCH-004).
- Load an object that no signed manifest names, or read one through a path that can contain a symlink.
- Let a decision wait on a user for an open outside a session scope (design/10 R7, SR-15).
