# WSL2 guest helper

The Guardrails [WSL2 plugin](../grdr-wsl-plugin/README.md) starts this Linux helper
when a monitored Windows Subsystem for Linux 2 (WSL2) guest boots. The helper
sends the guest's session ID and one-time enrollment token to Guardrails on the
Windows host over a virtual socket.

Once the host accepts the enrollment, the helper tells the plugin, keeps the
connection open and sends the activity its Linux sensor sees. It runs in the root
namespace of the WSL2 virtual machine, so one helper covers every distribution and
container in that machine, Docker Desktop's included. A heartbeat tells the host the
helper is alive.

The host decides which virtual machine, distribution and session each event belongs
to; the helper cannot claim them. If the connection drops, or the heartbeat stops
for longer than `wsl_stream_heartbeat_timeout_ms`, Guardrails reports the guest as
missing in the sensor coverage until it streams again. The helper does not reconnect
by itself: a new connection needs a new one-time token, which only the plugin can
fetch when a distribution starts.

The plugin supplies the token and connection settings automatically. The stream
budgets (`wsl_stream_*`, `wsl_guest_poll_ms`) are in `contracts/limits.toml`. See the
[Windows component guide](../../platform/windows/README.md) for build targets.

```sh
cargo test -p grdr-wsl-guest --locked
```
