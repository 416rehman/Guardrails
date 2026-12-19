# grdr-daemon

layer: 4   privilege: privileged   renders: none
surface: internal   squad: endpoint   trust core: yes
stability: not applicable (internal crate)
design: docs/design/03-system-architecture-and-modularity.md sections 1 and 4; docs/design/11-endpoint-engineering.md section 1; notes: none (internal crate)

## Purpose
The minimal core of design/03 section 1: process tree, floor-table evaluation, actuators, peer authentication, spool and key handles. It never interprets payload content or reaches a network.

## Invariants
- Dependency edges: none yet. Every edge goes to a lower layer or is a same-layer edge of `architecture.toml` (`cargo metadata`; ARCH-001 once #1580 lands).
- Checked or saturating arithmetic: `#![deny(clippy::arithmetic_side_effects)]` at the crate root (ADR-0022).
- No panic path in non-test code: the workspace clippy deny lints (`unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and the rest of the root table).
- No `unsafe`: the workspace lints forbid it.
- Trust core: `programs/grdr-daemon/**` in security/trust-core.paths.
- Its closure holds no content parser, only the generated protobuf codec (ARCH-004).
- Binds no TCP listener and reaches no network (design/11 section 14).
- Exposes only `decide`, `local`, `sensor-ingest` and `provider`, each peer-checked (design/11 section 1).
- The only writer of every lane (R-08).
- Every trusted key carries purposes: `--pinned-key` takes `<purpose>[,<purpose>]:<key_id>=<base64>`, each verifier asks for the keys of its own purpose (`grdr_model::keys_for`), and a check-in reply delegates only what a fleet key signs, within the pinned fleet key's purposes, and never changes the keys the operator pinned; the one way a check-in key changes is a `FleetKeyRotation` statement signed by the pinned fleet key itself, judged in `key_rotation` (`GRDR-DAEM-0023` when dropped), which adds the successor with at most the old key's fleet-delegable purposes. Given any `--pinned-key`, the pins are the complete set of operator pins: a key pinned before and not now, and any persisted check-in or kernel-object key, is dropped at start, and the change is written to the snapshot before serving (`pinned_keys::pin_at_start`).

## Allowed dependencies
Layers 0 to 3, wiring only, minus every content parser (ARCH-004). Same-layer edges: none (no program depends on another).

## How to test
- `cargo test --locked -p grdr-daemon`
- Oracle: none yet; the crate has no behaviour (first content #1536).
- Fuzz and differential targets: none yet: no code reads input (first content #1536).

## Data classes
Reads: none yet. Writes: none yet (first content #1536). Logs: LogSafe only.

## Limits
Bounds in contracts/limits.toml: the `[endpoint.linux_sensor]` keys named under Linux node sensor.

## Linux node sensor

With no `GRDR_KERNEL_OBJECT` the daemon polls procfs and reports `linux-ebpf` as unavailable; the pod listing and the gVisor seccheck consumer (`grdr_sensor_host::linux_pods`) run with either sensor. With one, `node_sensor` builds the [`grdr_sensor_host::LinuxSensorConfig`] for `SensorHost`, which loads the signed object and reads its rings; a failure to load leaves procfs in place and reports `kernel_object_failed`. Each setting below is read once at start (`node_settings`); the Helm chart of `grdr-node-sensor` sets them from its values.

| Variable | Meaning |
|---|---|
| `GRDR_KERNEL_OBJECT` | Path of the signed kernel object. Unset turns the kernel node off. |
| `GRDR_CRI_SOCKET` | CRI runtime socket. The runtime kind (containerd, CRI-O, Docker) is what the runtime names itself in the CRI `Version` call, never its path; a runtime this sensor does not know is refused. Unset turns container marking off. |
| `GRDR_CLUSTER_NAME` | Cluster name stamped on container identities. Optional. |
| `GRDR_CLUSTER_UID` | Cluster uid (the `kube-system` namespace uid) carried in the workload of every pod event. Optional. |
| `GRDR_NODE_NAME` | Node name carried in the workload of every pod event. |
| `GRDR_AGENT_POD_LABEL` | Pod label whose value `true` marks an agent pod, beside the `agents.x-k8s.io` annotations. Only agent pods are collected from seccheck. |
| `GRDR_SECCHECK_SOCKET`, `GRDR_SECCHECK_PEER_EXES`, `GRDR_SECCHECK_RUNTIME_HANDLERS` | The seccheck socket, the comma-separated executable names a peer must run (`runsc`), and the runtime handlers whose pods must stream (`seccheck_unconnected` names the ones that do not). The socket needs the other two and `GRDR_CRI_SOCKET`. |
| `GRDR_FANOTIFY_PATHS` | Colon-separated paths whose opens are held for sessions. Needs `CAP_SYS_ADMIN` and the host PID namespace: fanotify reports host pids, which the lineage table is keyed by. Unset turns the hold off. |
| `GRDR_DNS_LISTEN`, `GRDR_DNS_UPSTREAM`, `GRDR_DNS_CGROUP` | Address the DNS interposer listens on, the resolver it forwards to, and the cgroup directory whose processes it answers for. All three or none. The listen address must be loopback or `GRDR_POD_IP`. |
| `GRDR_POD_IP` | The pod's own address, set by the chart from the downward API. The DNS interposer may listen on it. |
| `GRDR_HOST_NETWORK` | `true` when the pod shares the node's network; the DNS interposer may then listen on loopback only. |

The release key of kernel objects is not an environment setting. It is the key `grdr-kernel-object-manifest` in the daemon's trusted-key store, pinned for the `kernel-object` purpose by the chart (`--pinned-key kernel-object:grdr-kernel-object-manifest=<key>`); without it the object does not load, and a key pinned for any other purpose does not count. The manifest carries a sequence number, and the daemon keeps the highest it accepted in `kernel-object.sequence` under its state directory and refuses a lower one.

The chart also sets `GRDR_SERVER_URL`; the node sensor does not read it.

A seccheck peer is bound to its pod before it gets a buffer or a thread: `SO_PEERCRED` gives its pid, `/proc/<pid>/exe` must be one of `GRDR_SECCHECK_PEER_EXES`, and its cgroup names the pod uid. Its points are forwarded only for agent containers the CRI lists in that pod; a container not listed yet is held for two listings, and everything else is counted as `seccheck_unattributed`. Each attempt id is the stream nonce, its sequence and the point kind, never the sandbox's clock.

Coverage is reported per source, and a gap never reads as full: `linux-ebpf` (programs the kernel could not host), `linux-self-protection` (daemon not in the initial PID namespace, so it cannot protect itself), `linux-fanotify` (failed to start, or reduced when pids cannot be placed, in which case every open of a marked path is held as a session's), `linux-dns` (failed to start), `linux-cri` (CRI listing failed or returned an unknown runtime), `linux-seccheck` (failed to start, dropped, unattributed or unconnected points). A fanotify, DNS or CRI failure never stops the kernel node. A start that fails after the programs attach unpins them.

Bounds come from `[endpoint.linux_sensor]` of `contracts/limits.toml`: `kernel_object_max_bytes` and `kernel_btf_max_bytes` (file reads), `ring_drain_frames_max` (frames drained per daemon tick), `fanotify_hold_max_ms` (deadline of each held open, counted from when it is read), `fanotify_poll_ms` (wait of the fanotify thread), `cri_poll_interval_s`, `cri_field_max_bytes`, `cri_annotations_max`, `cgroup_scan_entries_max`, `seccheck_frame_max_bytes`, `seccheck_connections_max`, `seccheck_queue_max`, `seccheck_pending_max` (points held per stream for a container not listed yet) and `seccheck_memory_max_bytes` (the budget the other four must fit), `dns_workers` (relay threads), `dns_peer_queries_per_s` and `dns_peers_max` (per-peer rate and the peers tracked), `dns_listen_poll_ms` (how long a relay thread waits for a query before it checks for a stop), `dns_upstream_timeout_ms` (the wait for the upstream's answer to one query; an upstream that does not answer fails that query alone and pauses no thread) and `dns_failure_backoff_ms` (the pause after a failure of this host, such as a socket error).

## Do not
- Depend on `grdr-core` (ARCH-004).
