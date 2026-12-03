# grdr-sensor-linux-bpf

The kernel programs of the Guardrails ADR Linux sensor, written in Rust with `aya-ebpf` and licensed `GPL-2.0-only OR BSD-2-Clause` so the kernel accepts them. The rest of Guardrails is Apache-2.0 and loads these programs as a separate file.

This is internal to Guardrails. You do not build or run it yourself; the release ships it as `grdr-sensor-linux-kernel`, signed.

## What the programs do

26 programs in nine families, attached to one object. The `bpf` hook has two programs because the kernel added a parameter to it: the loader attaches the one that matches the running kernel and reports the other as skipped.


| Family | What it watches | Mode |
|---|---|---|
| exec, fork, exit | process start (with command line and namespaces), fork, exit | observe |
| cgroup network | connect and send of an agent session, plus an egress backstop | observe, then enforce |
| file | open, create, unlink, rename, truncate, remove directory | observe, then enforce |
| exec check, socket, task | exec, socket connect and bind, ptrace, kill, module and BPF loads | observe, then enforce |
| io_uring guard, IPC edge | io_uring commands, connects to broker sockets such as Docker and systemd | observe, then enforce |

Every program reports to a ring buffer the daemon reads. A program denies only when the daemon has switched its family to enforce, and only for processes in an agent session. Processes outside a session are never denied.

## What the host needs

Linux with BTF. The file, exec, socket and task programs attach as BPF LSM hooks, which needs `bpf` in the active LSM list; without it the sensor uses the network programs and fanotify instead. A hook the running kernel does not have is skipped, and the daemon reports which ones.

## Kernel offsets

The programs read kernel structures. The daemon looks up each field offset in the running kernel BTF and writes it to a map before it attaches anything, so one object serves every kernel build.

## For contributors

`AGENTS.md` has the invariants and the commands to build and test the object. The tree `src/abi` is shared with the user-space sensor and holds every layout that crosses the kernel boundary.
