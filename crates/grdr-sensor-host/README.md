# grdr-sensor-host

Composes the per-OS endpoint telemetry sensors into a single pollable host interface outside the daemon runtime.

## Overview

`grdr-sensor-host` selects and starts the native OS sensor for the current platform from a plain [`SensorHostConfig`] data structure:

- **Linux**: Loads the signed eBPF kernel object (falling back to procfs polling when no kernel object is configured, no kernel-object trust key is present, or attach fails), drains ring buffers up to configured limits, tracks agent-store inodes, reconciles container session cgroups, enriches actions with Kubernetes pod workloads from CRI, optionally consumes the gVisor `seccheck` stream when `LinuxPodConfig.seccheck` is configured, and optionally starts the fanotify hold and DNS interposer fronts when running in `Mediate` mode.
- **macOS**: Starts `MacOsTier1EventSource::live()` wrapped in `MacOsSensor` and reports Tier-1 coverage.
- **Windows**: Resolves `WindowsEtwConfig` (defaulting to `default_etw_session_descriptor()` or verifying a signed `etw-sources.json` override), starts `LiveWindowsEtwSource::new(...)` wrapped in `WindowsSensor`, reports ETW session coverage, and forwards tamper findings to the configured sink. With `WindowsWslConfig::Serve` it also hosts the WSL2 guests of the machine: their events join `poll`, refused handshakes report on `wsl-guest-host`, and each guest is a `wsl-guest:<vm>:<session>:<distribution>` coverage source that reads `wsl_guest_missing` until its heartbeat arrives, when its own sensors report unavailable, and again when it stops.

## Modes and Output

The host operates under `SensorMode`:

- `SensorMode::Observe`: Observes host activity only. Never starts the fanotify hold, DNS interposer, or kernel-object enforcement modes, and requires no open decider. If fanotify or DNS settings are supplied while in `Observe`, neither front starts and coverage reports them as not started due to mode.
- `SensorMode::Mediate(decider)`: Enables the interactive Linux mediation fronts using the supplied `OpenDecider`.

A report below full coverage names its condition (`sensor-reduced` or `sensor-unavailable`) and a `SensorReasonCode`. Both come from the health registry in [`schema/health.toml`](../../schema/health.toml) through `grdr-schema`, so each has the language tokens the CLI and console show.

Callers create a `SensorHost`, invoke `poll(max)` to retrieve `grdr_model::ActionAttempt` telemetry events, inspect `reports()` for `SensorReport` coverage status, and receive findings through `FindingsSink`.

## Verification

```sh
cargo test -p grdr-sensor-host --locked
```
