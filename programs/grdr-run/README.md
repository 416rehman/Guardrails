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

Main options: `--strategy` (`delegate`, `wrap-tools`, `wrap-agent`, `request-only`; default `wrap-agent`), `--profile user|protected`, `--tool-call` (needed for `wrap-tools`), `--native-sandbox` (the agent already sandboxes itself), `--protect-path`, `--state-dir`, `--decide-socket`, `--proxy-port`, `--inspect-tls`, `--proxy-control-endpoint` and `--supervise` (macOS descendants supervisor).

For everyday use, `grdr run -- <command>` in [`grdr`](../grdr/) is simpler.

Inspect a session's encrypted traffic through the proxy (the proxy must have selective TLS interception on):

```sh
cargo run -p grdr-run -- --session s1 --workspace ./my-project --proxy-port 18080 --inspect-tls -- claude
```

## What it does

- Asks the daemon whether this launch is allowed; if the daemon is unavailable it uses the signed floor file. Both see the whole program, arguments and workspace path, never a shortened or redacted copy, and the floor file matches a wrapped tool on its full command line. A launch too large for one decision request (`endpoint.ipc.max_frame_bytes`) is refused with `GRDR-RUN-0007` instead of being cut short. Secrets are redacted only from the reason it reports for a refused launch.
- Builds a containment plan for the operating system: Linux namespaces, a system-call filter and file-access limits, macOS Seatbelt, or a Windows job object and restricted token (see [`grdr-sandbox-engine`](../../crates/grdr-sandbox-engine/)).
- On Linux, the system calls the filter blocks come from [`packs/lists/seccomp-syscalls.yaml`](../../packs/lists/), and the plan is refused when the list is longer than `endpoint.sandbox.seccomp_denied_rules_max`.
- Starts the process under that plan.
- Steers the session to the proxy and reports how. The route (`unsteered`, `configured` or `contained`), how it treats QUIC and what it cannot see are declared in `manifests/steering_routes.json` and printed in the `steering` field of the plan. A `configured` route sets the proxy variables only, so a client that ignores them, speaks QUIC, uses Encrypted Client Hello or goes through its own proxy is not seen: the plan lists `net-indirect` as a could-not-look reason. A `contained` route (Protected profile, agent wrapped, with the Linux network namespace, the macOS Seatbelt profile or the Windows sandbox filters) leaves the session only the proxy, so UDP/443 is blocked and QUIC clients fall back to TCP through it. The `redirected` route needs the OS programmes in `contracts/plan/preconditions.toml` and is not available yet.
- With `--inspect-tls`, asks the proxy to write its read-only CA bundle, grants the session read access to that one file and starts it with the trust variables the proxy names (the coexistence pack's `trust_bundle_env_vars`). The CA is never added to an operating system or browser store. If the proxy cannot export the bundle the launch stops with `GRDR-RUN-0008`; a session is never started believing it is inspected when it is not. `--exec-mode plan-json` does not contact the proxy.

## Limits

- `--inspect-tls` talks to the proxy's control endpoint with the launcher's own identity. In the User profile pass `--proxy-control-endpoint` (or set `GRDR_LOCAL_ENDPOINT`); the Protected profile's endpoint accepts only the service identities, so a user-run launcher is refused there. A macOS session under a Seatbelt profile cannot be given read access to the bundle yet and is refused.

- Each platform's containment runs only on that platform. The `--supervise` mode needs a recent macOS and the Endpoint Security entitlement described in [`platform/macos`](../../platform/macos/).

## Related

- [`grdr-daemon`](../grdr-daemon/): the approver.
- [`grdr-sensor-linux`](../../crates/grdr-sensor-linux/), [`grdr-sensor-macos`](../../crates/grdr-sensor-macos/), [`grdr-sensor-windows`](../../crates/grdr-sensor-windows/): per-platform sensors it uses.
