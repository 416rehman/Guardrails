# grdr-os-service

How Guardrails programs run as operating-system services and recover from their own crashes.

## Who uses it

The daemon and the other endpoint programs it supervises.

## What it does

- Runs the Windows service under the Service Control Manager, reports when the daemon is ready, and relays reload and stop requests. On Unix it handles reload and stop signals, systemd notifications and socket activation, and launchd socket activation on macOS.
- **Crash-loop ladder** (`CrashLoopLadder`): after repeated crashes inside a time window it steps from restart, to quarantine of the suspect component, to safe mode, with fixed time windows and back-off (`CRASH_WINDOW_SECS`, `QUARANTINE_TTL_SECS`, `SAFE_MODE_BACKOFF_SECS`).
- **Boot-loop guard** (`BootLoopGuard`): counts unexplained reboots and turns off loading of the optional kernel component when there are too many.
- A memory probe for the program itself. On Linux, macOS, and Windows, the daemon also reads how much memory its running helpers have in RAM to enforce their memory limits.
- Access rules for the Windows named pipes the service exposes (`build_named_pipe_dacl`). Clients get read, write and synchronize only. A Protected pipe can admit AppContainer clients (`AppContainerClients::AllPackages`), which need an ACE of their own. On a user-session pipe the server and its clients are the same account, so any process of that user can still create a pipe instance; Owner Rights only stops it rewriting the access list. A same-user impostor is stopped by `FILE_FLAG_FIRST_PIPE_INSTANCE` on the first instance and by the client's check of the server's owner and process before it sends anything.
- `GRDR-SVC-NNNN` error codes.

## Use it

```sh
cargo test -p grdr-os-service --locked
```

Parts are specific to one platform and only compile and run there.

## Related

- [`grdr-daemon`](../../programs/grdr-daemon/): the main user.
- [`deploy/packaging`](../../deploy/packaging/): the unit files and installers that start the services.

On Windows, the service can store short-lived secrets in Credential Manager with process-bound protection.
