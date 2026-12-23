# grdr-peer-os

Asks the operating system who is really on the other end of a local connection, and opens files without being fooled by symlinks.

## Who uses it

The daemon, the hook, the proxy, the Model Context Protocol (MCP) broker and the other endpoint programs. A program only trusts a verdict or a request after this crate says the peer is who it should be.

## What it does

- **Peer identity**: reads the caller's identity from the operating system (user and group on Unix, audit token on macOS, token and process details on Windows) and compares it with a policy (`evaluate_peer_auth`, `PeerAuthPolicy`). It returns either a verified peer or a refusal with a reason. The process stays pinned (pidfd on Linux, pid version on macOS, process handle on Windows) until the caller is verified, so a reused process ID cannot take its place. On macOS it also reports the login session and measures process age on the monotonic clock.
- **Socket user only**: `read_unix_socket_peer_ids` reads just the kernel-reported user and group of a Unix socket peer. It needs no view of the peer's process, so it also works when the peer runs in another PID namespace, such as a sidecar container in the same pod.
- **Loopback TCP connections** are matched to a process and its start time on Linux, Windows and macOS when the operating system allows the lookup. This lets the proxy keep a certificate exception specific to the process that needs it.
- **Process identity**: the executable's identity and the chain of parent processes. `process_name::adopt_launch_name` lets a helper started from an open file on Linux show its own name instead of the descriptor number.
- **Process table**: `process_table::list` lists the running processes with their command lines (Linux and Windows), within a cap and a deadline, for agent discovery to match against the catalogue.
- **Safe file access**: opens files and directories without following symlinks or Windows reparse points, checks that every parent directory is trusted, creates private directories and sets private file modes (`open_nofollow_file`, `verify_open_file_trust`, `create_private_dir_all`). `OpenNofollowAccess::ExecuteImage` opens a program so that, on Windows, nobody can change, rename or delete it while the handle is open.
- A `LocalFsPort` implementation built on those calls.
- **Windows package identity** (`win_package::current_package_full_name`): the full name of the package the process runs in, or nothing when it has none.
- **Multi-session hosts** (`win_session_host`): whether a Windows host serves several people at once (Terminal Server in application mode, or the multi-session edition). It applies the rule of the MSI launch condition, so the installer and the daemon refuse the same hosts.
- A read-only probe of the Windows Service Control Manager to confirm a server process is the real service.
- Windows access checks: conditional allow entries in access lists are checked like plain ones, and Windows binaries must carry a valid Microsoft signature whose certificate chain is checked for revocation against the locally cached revocation lists. When no list is cached, `endpoint.local_identity.tcb_revocation_offline` in `contracts/limits.toml` decides: `deny` (the default) refuses the binary; `allow_signature_only` accepts the signature alone and counts each such check (`tcb_revocation_downgrades`), which the daemon reports in its health. A certificate the list marks as revoked is refused under either setting.

## Use it

```sh
cargo test -p grdr-peer-os --locked
```

Parts are specific to one platform and only compile and run there.

## Related

- [`grdr-ipc-os`](../grdr-ipc-os/): the connections it inspects.
- [`grdr-wire`](../grdr-wire/): turns these facts into allow or refuse decisions for messages.
