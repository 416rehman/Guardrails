# grdr-sensor-linux

The Linux side of seeing what agents do: reads process activity from `/proc` and decodes the event format defined in [`bpf/grdr-sensor-linux-bpf`](../../bpf/grdr-sensor-linux-bpf/).

## Who uses it

The endpoint launcher `grdr-run`. It implements the `SensorPort` trait from [`grdr-ports`](../grdr-ports/).

## What it does

- **Procfs sensor** (`LinuxProcSensor`): scans `/proc` for new processes and turns each into an action attempt, refusing symlinked `/proc` roots and reading files within a size limit.
- **Ring-buffer decoder** (`RingbufDecoder`, `decode_raw_frame`): validates and decodes the fixed-format event frames the kernel sensor emits, with limits on every field, and counts anything it drops.
- **Agent catalogue** (`HarnessCatalogue`): matches processes to known agents by rules loaded from data.
- **Containers** (`normalize_cri_metadata`): turns container runtime metadata (containerd, CRI-O and Docker) into a workload identity.
- **Host probe** (`probe_host_capabilities`, `classify_host_tier`): reports which kernel features are available and what level of coverage that gives.
- `GRDR-SENSOR-NNNN` error codes.

## Use it

```sh
cargo test -p grdr-sensor-linux --locked
```

## Limits

- It does not load kernel programs. The kernel side is [`bpf/grdr-sensor-linux-bpf`](../../bpf/grdr-sensor-linux-bpf/), which today holds the definitions and logic but no loadable program, so the live event path is not connected yet. Only the `/proc` scan works end to end.
- The `/proc` scan only sees processes that are still running when it looks.

## Related

- [`grdr-sensor-macos`](../grdr-sensor-macos/) and [`grdr-sensor-windows`](../grdr-sensor-windows/): the equivalents for the other systems.
- [`deploy/helm/grdr-node-sensor`](../../deploy/helm/grdr-node-sensor/): the Helm chart for Kubernetes nodes.
