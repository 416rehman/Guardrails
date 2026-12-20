# grdr-run

The launcher that starts an agent, or one of its tools, inside a contained environment after the daemon approves the launch.

## Who uses it

Developers and IT staff who want an agent confined to a workspace.

## Use it

```sh
cargo run -p grdr-run -- --session s1 --agent claude-code --workspace ./my-project -- claude
```

Preview the plan without starting anything:

```sh
cargo run -p grdr-run -- --session s1 --workspace ./my-project --exec-mode plan-json -- claude
```

Main options: `--strategy` (`delegate`, `wrap-tools`, `wrap-agent`, `request-only`; default `wrap-agent`), `--profile user|protected`, `--tool-call` (needed for `wrap-tools`), `--native-sandbox` (the agent already sandboxes itself), `--protect-path`, `--state-dir`, `--decide-socket`, `--proxy-port` and `--supervise` (macOS descendants supervisor).

For everyday use, `grdr run -- <command>` in [`grdr`](../grdr/) is simpler.

## What it does

- Asks the daemon whether this launch is allowed; if the daemon is unavailable it uses the signed floor file. Both see the whole program, arguments and workspace path, never a shortened or redacted copy, and the floor file matches a wrapped tool on its full command line. A launch too large for one decision request (`endpoint.ipc.max_frame_bytes`) is refused with `GRDR-RUN-0007` instead of being cut short. Secrets are redacted only from the reason it reports for a refused launch.
- Builds a containment plan for the operating system: Linux namespaces, a system-call filter and file-access limits, macOS Seatbelt, or a Windows job object and restricted token (see [`grdr-sandbox-engine`](../../crates/grdr-sandbox-engine/)).
- On Linux, the system calls the filter blocks come from [`packs/lists/seccomp-syscalls.yaml`](../../packs/lists/), and the plan is refused when the list is longer than `endpoint.sandbox.seccomp_denied_rules_max`.
- Starts the process under that plan.

## Limits

Each platform's containment runs only on that platform. The `--supervise` mode needs a recent macOS and the Endpoint Security entitlement described in [`platform/macos`](../../platform/macos/).

## Related

- [`grdr-daemon`](../grdr-daemon/): the approver.
- [`grdr-sensor-linux`](../../crates/grdr-sensor-linux/), [`grdr-sensor-macos`](../../crates/grdr-sensor-macos/), [`grdr-sensor-windows`](../../crates/grdr-sensor-windows/): per-platform sensors it uses.
