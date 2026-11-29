# grdr-sandbox-engine

Runs a command with limits: a cleaned environment, only the folders you allow, and on each operating system the strongest containment it offers.

## Who uses it

`grdr run`, the `grdr-run` launcher and the Model Context Protocol (MCP) broker, whenever an agent or a tool should be contained.

## What it does

- Three containment modes: `ObserveOnly`, `SanitizedEnv` (strip secret-looking environment variables, keep an allow-list) and `WorkspaceContained` (also limit file access to the workspace and listed paths).
- **Linux**: a deny-list of system calls (a seccomp filter), file-access limits (Landlock, a Linux feature that restricts which files a process can touch), `bwrap` arguments, cgroup v2 memory and process limits and optional network isolation.
- **macOS**: builds and validates a Seatbelt profile and applies it to the child before it starts.
- **Windows**: job-object limits and a restricted token, with the sandbox SID as a setting.
- `execute_contained_command` starts the program, and returns a report of which mechanisms were actually applied (`SandboxReport`).
- `GRDR-SANDBOX-NNNN` error codes.

## Use it

```sh
cargo test -p grdr-sandbox-engine --locked
```

For a real launch, use the CLI: `grdr run -- <command>` (see [`programs/grdr`](../../programs/grdr/)).

## Limits

- Each platform's containment compiles and runs only on that platform. On any other operating system `execute_contained_command` returns an error.
- Containment is only as strong as the operating system feature underneath; check the report to see what was applied.

## Related

- [`grdr-run`](../../programs/grdr-run/): the launcher that builds the plan.
