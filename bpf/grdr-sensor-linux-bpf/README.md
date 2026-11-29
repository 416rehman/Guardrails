# grdr-sensor-linux-bpf

The shared definitions and decision logic for the Linux kernel sensor: which kernel hooks Guardrails uses, the format of the events they emit, and the in-kernel rules for protected files and process lineage.

## Who uses it

Contributors working on the Linux sensor. It is not a dependency of any other crate and is built on its own, outside the main workspace.

## What it holds

- **Hook inventory** (`hook_inventory`): the list of kernel hooks and the minimum kernel version each needs. They are hooks into the Linux security layer (BPF-LSM) for program execution, file open, unlink and rename, socket connect and bind, ptrace and setuid (kernel 5.7 or newer with BPF-LSM enabled), plus tracepoints for process exec and exit, a ptrace fallback and cgroup connect hooks for IPv4 and IPv6.
- **Map inventory** (`map_inventory`): the event ring buffers (exec, file, net, ipc, health), the process-lineage map, the expectation map, the protected-paths map and the hook configuration.
- **Event wire format** (`wire`, `wire_codec`): a fixed binary frame that starts with the bytes `GRDR`, with a version number and fixed maximum lengths for every field. [`grdr-sensor-linux`](../../crates/grdr-sensor-linux/) decodes it.
- **Lineage table** (`LineageTable`): tracks which processes descend from an agent, with a fixed capacity and depth.
- **Hook policy** (`HookPolicyState`): protected files (identified by device and file number, called an inode) and per-process expectations, and the allow, observe or deny result for a file open.

The crate is `no_std` and has no dependencies.

## Use it

```sh
cargo test --manifest-path bpf/grdr-sensor-linux-bpf/Cargo.toml
cargo clippy --locked --manifest-path bpf/grdr-sensor-linux-bpf/Cargo.toml -- -D warnings
```

## Status

This crate holds the logic and the specification. It does not yet build a loadable kernel object: there is no BPF program source and no loader in this repository, so nothing here attaches to a running kernel today.

## Licence

`GPL-2.0-only OR BSD-2-Clause`. See [`bpf/README.md`](../README.md).

## Related

- [`grdr-sensor-linux`](../../crates/grdr-sensor-linux/): reads the events.
- [`deploy/helm/grdr-node-sensor`](../../deploy/helm/grdr-node-sensor/): the Kubernetes chart for the node sensor.
