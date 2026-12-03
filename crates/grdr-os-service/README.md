# grdr-os-service

How Guardrails programs run as operating-system services and recover from their own crashes.

## Who uses it

The daemon and the other endpoint programs it supervises.

## What it does

- **Service control**: Windows Service Control Manager status and handler bridge, Unix signal handling (reload on `SIGHUP`, stop on `SIGTERM` or `SIGINT`), systemd notifications and socket activation, and launchd socket activation on macOS.
- **Crash-loop ladder** (`CrashLoopLadder`): after repeated crashes inside a time window it steps from restart, to quarantine of the suspect component, to safe mode, with fixed time windows and back-off (`CRASH_WINDOW_SECS`, `QUARANTINE_TTL_SECS`, `SAFE_MODE_BACKOFF_SECS`).
- **Boot-loop guard** (`BootLoopGuard`): counts unexplained reboots and turns off loading of the optional kernel component when there are too many.
- A memory probe for the program itself. On Linux, macOS, and Windows, the daemon also reads how much memory its running helpers have in RAM to enforce their memory limits.
- Access rules for the Windows named pipe that the service exposes.
- `GRDR-SVC-NNNN` error codes.

## Use it

```sh
cargo test -p grdr-os-service --locked
```

Parts are specific to one platform and only compile and run there.

## Related

- [`grdr-daemon`](../../programs/grdr-daemon/): the main user.
- [`deploy/packaging`](../../deploy/packaging/): the unit files and installers that start the services.
