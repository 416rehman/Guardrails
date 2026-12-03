# WSL2 guest enrollment helper

The Guardrails [WSL2 plugin](../grdr-wsl-plugin/README.md) starts this Linux helper
when a monitored Windows Subsystem for Linux 2 (WSL2) guest boots. The helper
sends the guest's session ID and one-time enrollment token to Guardrails on the
Windows host over a virtual socket, then exits.

The plugin supplies the token and connection settings automatically. See the
[Windows component guide](../../platform/windows/README.md) for build targets.
