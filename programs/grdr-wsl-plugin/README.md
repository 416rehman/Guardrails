# Windows Subsystem for Linux 2 plugin

`grdr_wsl.dll` is an optional Windows plugin that enrolls Windows Subsystem for
Linux 2 (WSL2) guest sessions with the Guardrails service on the host.

The plugin obtains a one-time enrollment token from the Guardrails service and
passes it to the packaged [guest helper](../grdr-wsl-guest/README.md). If
enrollment fails, the WSL2 distribution can still start.

See the [Windows component guide](../../platform/windows/README.md) for build
and signing requirements.
