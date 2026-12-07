# grdr-sensor-windows

The Rust logic behind the Windows sensor: event tracing, firewall filters, the optional kernel driver's protocol and the plans for containing tools.

## Who uses it

The endpoint launcher `grdr-run` on Windows, and the native components in [`platform/windows`](../../platform/windows/).

## What it does

- **Event tracing** (`etw`, `win_etw`): sets up Event Tracing for Windows sessions and providers, within a limit on how many sessions it opens. Each provider is enabled only for the event keywords listed in `manifest/etw-providers.json`, so busy providers such as Kernel-File do not flood the session.
- **Firewall** (`wfp`, `win_wfp`): builds, applies and removes Windows Filtering Platform filters. A contained session can reach only the local proxy (TCP to `127.0.0.1` or `::1`) and accepts no inbound connections. `WfpFenceRegistry` keeps session filters in force: it re-creates any that are missing at start and after the Base Filtering Engine restarts, which `WfpBfeWatch` reports.
- **AMSI support**: the pipe server that evaluates script content streamed by `grdr_amsi.dll`, and the shared table of agent processes (`AmsiLineageWriter`), keyed on process id and creation time.
- **Log parsing**: reads Sysmon events and PowerShell script block events (4104) from their XML and normalises them, with a capture level that controls how much text is kept.
- **Driver protocol** (`driver_seam`): the message format, deadlines and boot guard for the optional kernel driver. When no driver is present a user-mode fallback is used (`FallbackUserModeDriverSeam`).
- **Containment plans** (`plan_tool_containment`): job object, write-restricted token and deny-ACE plans for a tool's process.
- **Dev Drive probe**: finds every volume, including ones mounted on a folder, reads its Dev Drive state with native Windows calls and reports which file-system filters a trusted Dev Drive detaches. A volume it cannot read reports coverage `unknown`.

## Use it

```sh
cargo test -p grdr-sensor-windows --locked
```

Most of the Windows-specific code compiles and runs only on Windows.

## Limits

Loading the kernel driver on a production machine needs Microsoft driver signing, which is outside this repository. See the [`platform/windows`](../../platform/windows/) README.

## Related

- [`grdr-os-service`](../grdr-os-service/): runs the sensor as a Windows service.
- [`grdr-sensor-linux`](../grdr-sensor-linux/), [`grdr-sensor-macos`](../grdr-sensor-macos/).
