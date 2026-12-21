# grdr-sensor-windows

The Rust logic behind the Windows sensor: event tracing, firewall filters, the optional kernel driver's protocol and the plans for containing tools.

## Who uses it

The endpoint launcher `grdr-run` on Windows, and the native components in [`platform/windows`](../../platform/windows/).

## What it does

- **Event tracing** (`etw`, `win_etw`): opens one Windows trace session using a signed list of event sources. Each provider is enabled only for the event keywords listed in the manifest, so busy providers such as Kernel-File do not flood the session.
- **Firewall** (`wfp`, `win_wfp`): builds, applies and removes Windows Filtering Platform filters. A contained session can reach only the local proxy (TCP to `127.0.0.1` or `::1`) and accepts no inbound connections. `WfpFenceRegistry` keeps session filters in force: it re-creates any that are missing at start and after the Base Filtering Engine restarts, which `WfpBfeWatch` reports.
- **AMSI support**: the pipe server that evaluates script content streamed by `grdr_amsi.dll`, and the shared table of agent processes (`AmsiLineageWriter`), keyed on process id and creation time.
- **WSL2 guests** (`WslGuestHost`): serves the enrolment pipe the WSL plugin asks for tokens and the Hyper-V socket guests connect to. An accepted guest keeps its connection and streams heartbeats, sensor health status frames, and bounded events from its Linux sensor. The host reads the virtual machine ID from the Hyper-V socket, validates the guest-sent distribution name during enrolment, and attaches the machine's device, WSL session, VM, and validated distribution from its own record. Pre-auth handshake slots and authenticated stream slots are budgeted separately with per-VM failure backoff, and refusals are counted and reported. Each guest is keyed by VM and session and reads as a coverage gap (`WslGuestHealth`) until its heartbeat arrives, when its sensors report unavailable, and again when the heartbeat stops. Frame size, rate, silence and queue bounds are the `wsl_stream_*` keys of `contracts/limits.toml`.
- **Log parsing**: reads Sysmon events and PowerShell script block events (4104) from their XML and normalises them, with a capture level that controls how much text is kept.
- **Driver protocol** (`driver_seam`): the message format, deadlines and boot guard for the optional kernel driver. When no driver is present a user-mode fallback is used (`FallbackUserModeDriverSeam`).
- **Containment plans** (`plan_tool_containment`): job object, write-restricted token and deny-ACE plans for a tool's process.
- **Dev Drive probe**: finds every volume, including ones mounted on a folder, reads its Dev Drive state with native Windows calls and reports which file-system filters a trusted Dev Drive detaches. A volume it cannot read reports coverage `unknown`.

## Use it

```sh
cargo test -p grdr-sensor-windows --locked
```

Most of the Windows-specific code compiles and runs only on Windows.

## Windows names and event sources

The [brand manifest](../../contracts/interface/brand/brand.toml) supplies the trace session name and GUID, the firewall labels, and the script scanner display name for branded builds.

The [built-in event-source manifest](../../contracts/interface/brand/etw-sources.json) lists the sources collected by default. An administrator can replace that list without rebuilding the sensor. Start from the built-in JSON, keep the sources the endpoint should collect, and add any compatible providers by GUID. An added provider can use an existing `decoder_id` when it emits the same kind of event. The manifest also specifies each source's trust grade, whether the sensor collects it only for agent processes and their descendants, whether its payload is expected to carry the emitting process ID, and the non-zero hex keyword masks it enables (`keywords`).

Place `etw-sources.json` and `etw-sources.sig` in the daemon's data directory and restart the daemon. Sign the exact JSON bytes with an Ed25519 key authorized for `etw-sources` using the Guardrails signature domain `grdr.collector.etw.v1`. The signature file contains the base64 signature. With a standard Ed25519 signer, the signed message is `grdr.sig.v1`, a zero byte, the signature domain, a zero byte, and the exact JSON bytes. Pin the public key with `--pinned-key etw-sources:<key-id>=<base64-public-key>`, alongside any pins the daemon already needs.

When both files are absent, the daemon uses the signed built-in list. If either file is present but the replacement is incomplete, invalid, or untrusted, the daemon reports event tracing as unavailable. Signature verification runs locally and works offline.

## Limits

Loading the kernel driver on a production machine needs Microsoft driver signing, which is outside this repository. See the [`platform/windows`](../../platform/windows/) README.

## Related

- [`grdr-os-service`](../grdr-os-service/): runs the sensor as a Windows service.
- [`grdr-sensor-linux`](../grdr-sensor-linux/), [`grdr-sensor-macos`](../grdr-sensor-macos/).
