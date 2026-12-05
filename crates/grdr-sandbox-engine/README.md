# grdr-sandbox-engine

Runs a command with limits: a cleaned environment, only the folders you allow, and on each operating system the strongest containment it offers.

## Who uses it

`grdr run`, the `grdr-run` launcher, the daemon when it starts the engine, and the Model Context Protocol (MCP) broker when it starts an MCP server, whenever an agent, a tool or a Guardrails worker should be contained.

## What it does

- Three containment modes: `ObserveOnly`, `SanitizedEnv` (strip secret-looking environment variables, keep an allow-list) and `WorkspaceContained` (also limit file access to the workspace and listed paths).
- **Linux**: a deny-list of system calls (a seccomp filter, read from `packs/lists/seccomp-syscalls.yaml`), file-access limits (Landlock, a Linux feature that restricts which files a process can touch), `bwrap` arguments, cgroup v2 memory and process limits and optional network isolation. The filter kills a process that makes an x32 system call and refuses mounts (old and new mount interfaces), namespace creation, `userfaultfd` and `memfd_create`. Without `bwrap`, a contained process sees only its own `/proc` entry and host-wide files such as `/proc/cpuinfo`, never another process's entry.
- **macOS**: builds and validates a Seatbelt profile, which the system helper `/usr/bin/sandbox-exec` enters before it starts the program, so starting from a multithreaded process is safe.
- **Windows**: job-object limits and a restricted token, with the sandbox SID as a setting.
- `execute_contained_command` starts the program, and returns a report of which mechanisms were actually applied (`SandboxReport`).
- `spawn::prepare_contained_spawn` prepares a long-lived worker the caller starts itself, with piped input and output: the Linux limits are installed in the child before it runs, macOS runs it through the Seatbelt helper, and on Windows the process joins a job object as soon as it starts (`ContainedLaunch::attach`). `worker` holds the specs of the engine (writes only to its data directory, no TCP) and of wrapped MCP servers.
- `GRDR-SANDBOX-NNNN` error codes.

## Use it

```sh
cargo test -p grdr-sandbox-engine --locked
```

For a real launch, use the CLI: `grdr run -- <command>` (see [`programs/grdr`](../../programs/grdr/)).

## Limits

- Each platform's containment compiles and runs only on that platform. On any other operating system `execute_contained_command` returns an error.
- Containment is only as strong as the operating system feature underneath; check the report to see what was applied.
- A Linux launch without `bwrap` grants `/proc/self`, so the processes the contained program starts cannot read their own `/proc` entry. Launches through `bwrap` get a private `/proc` instead.
- Workers started with `prepare_contained_spawn` on Windows get a job object, not an AppContainer or a low-integrity token, and on macOS run without a Seatbelt profile until the engine profile is settled; the report says so.

## Related

- [`grdr-run`](../../programs/grdr-run/): the launcher that builds the plan.
