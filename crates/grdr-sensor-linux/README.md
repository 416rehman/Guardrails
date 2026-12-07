# grdr-sensor-linux

The Linux sensor of Guardrails ADR. It watches what coding agents do on a Linux host or node, and where the kernel allows it, stops the actions your policy denies.

This crate is internal. It ships inside the Guardrails daemon and is not a library you depend on. This page says what it does on your machine and what it needs.

## What it does

- **Sees agent activity.** It loads a small set of kernel programs that report process starts (with the command line and the namespaces), file opens, network connects and attempts to tamper with Guardrails itself. Each report is tied to the agent session that caused it.
- **Keeps working without the kernel programs.** On a host that cannot load them it reads `/proc` and tells processes apart by process id and start time, so a reused process id is reported as the new process it is.
- **Blocks what policy denies, where the host can.** On a host with the BPF LSM it denies file, exec, socket and signal actions synchronously. Without the BPF LSM it still controls network connects through cgroup programs and holds opens of protected files through fanotify. It tells you which of these it could turn on (`grdr doctor`).
- **Holds an action for approval only inside an agent session.** A file open outside a session is never delayed.
- **Keeps agent traffic on named destinations.** An agent connects only to the addresses its policy allows, either listed directly or reached through a domain name your policy allows for that session.
- **Reads container identity.** On Kubernetes nodes it asks the container runtime which pods run and ties each agent container to its session. The node is the device; each event of a pod's process carries the pod (cluster name and uid, node, namespace, pod name and uid, container, image digest, runtime class) as its workload, and the server keeps it with the event.
- **Sees inside gVisor sandboxes.** Kernel programs on the host cannot see into a `runsc` sandbox, so the node takes the sandbox's own `seccheck` stream instead: process starts, file opens and network connects, with `kubectl exec` sessions kept apart from the workload's. The stream is asynchronous, so these actions are observed, never held. Each sandbox may speak only for its own pod's containers, and only agent pods are collected; points it cannot place are counted, never dropped silently.

## What it needs

- Linux 5.8 or later with BTF (`/sys/kernel/btf/vmlinux`). For synchronous denial, the BPF LSM in the active LSM list (`lsm=...,bpf`). Without it the sensor runs in the weaker modes above.
- The daemon runs as root (or with `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_RESOURCE`) and a mounted bpffs at `/sys/fs/bpf`.
- A kernel object signed by the Guardrails release key. The sensor refuses an object whose digest does not match its signed manifest, and one stored where an unprivileged user could replace it.

## What it does not do

- It does not enforce anything until the kernel review of design decision D-63 has passed. Until then every program runs in observe mode.
- It does not hold an approval for processes that are not part of an agent session.
- It sends nothing off the host. The daemon decides what leaves.

## Settings

The limits that size its tables, timeouts and queues are in `[endpoint.linux_sensor]` of `contracts/limits.toml`. They are read when the daemon starts; change them in a release, not on a running host.

## For contributors

Read `AGENTS.md` in this directory for the invariants, the tests (including the privileged kernel tests) and the fuzz targets. The kernel programs are in `bpf/grdr-sensor-linux-bpf`.
