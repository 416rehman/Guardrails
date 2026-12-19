# grdr-sandbox-engine

Runs a command with limits: a cleaned environment, only the folders you allow, and on each operating system the strongest containment it offers.

## Who uses it

`grdr run`, the `grdr-run` launcher, the daemon when it starts the engine, and the Model Context Protocol (MCP) broker when it starts an MCP server, whenever an agent, a tool or a Guardrails worker should be contained.

## What it does

- Three containment modes: `ObserveOnly`, `SanitizedEnv` (strip secret-looking environment variables, keep an allow-list) and `WorkspaceContained` (also limit file access to the workspace and listed paths).
- **Linux**: a deny-list of system calls (a seccomp filter, read from `packs/lists/seccomp-syscalls.yaml`), file-access limits (Landlock, a Linux feature that restricts which files a process can touch), `bwrap` arguments, cgroup v2 memory and process limits and optional network isolation. The filter kills a process that makes an x32 system call and refuses mounts (old and new mount interfaces), `unshare`, `setns` and `userfaultfd`. Without `bwrap`, a contained process sees only its own `/proc` entry and host-wide files such as `/proc/cpuinfo`, never another process's entry.
- **macOS**: builds and validates a Seatbelt profile, which the system helper `/usr/bin/sandbox-exec` enters before it starts the program, so starting from a multithreaded process is safe. The profile is handed over as a private file (`-f`, mode `0600` in a fresh `0700` folder), never on the command line, and removed when the launch ends.
- **Windows**: ephemeral zero-capability AppContainer (with Low Integrity Label and workspace NTFS ACLs) or a restricted token, job-object limits, exploit mitigations, and WFP network blocks.
- `execute_contained_command` starts the program, and returns a report of which mechanisms were actually applied (`SandboxReport`).
- `spawn::prepare_contained_spawn` prepares a long-lived worker started via `ContainedCommand::spawn_contained`, with piped input and output. On Linux the child drops every capability, sets no-new-privileges and installs its Landlock ruleset and seccomp filter before it runs; macOS runs it through the Seatbelt helper; on Windows workspace-contained workers run inside an ephemeral zero-capability AppContainer at Low Integrity with scoped NTFS ACLs, anonymous job object, exploit mitigations, and explicit `HANDLE_LIST` pipes (`Al3Contained`). The report names every field of the spec the launch could not enforce.
- `worker` holds the specs of the engine and of wrapped MCP servers. Their system-call profiles are data in `packs/lists/sandbox-worker-profiles.yaml`: the engine also loses every socket call, `perf_event_open`, `memfd_create` and namespace-creating `clone`; an MCP server keeps its network and is picked a profile by its command line (browser automation servers keep the namespaces Chromium's own sandbox needs). On macOS the engine runs under a `deny default` profile with no network, and an MCP server under one that denies credential stores and agent control files.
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
- Spawned workers get no cgroup or job memory limit on Linux and macOS; a spec that asks for one is reported partial.

## Related

- [`grdr-run`](../../programs/grdr-run/): the launcher that builds the plan.
