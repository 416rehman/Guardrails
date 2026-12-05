# grdr-peer-os

Asks the operating system who is really on the other end of a local connection, and opens files without being fooled by symlinks.

## Who uses it

The daemon, the hook, the proxy, the Model Context Protocol (MCP) broker and the other endpoint programs. A program only trusts a verdict or a request after this crate says the peer is who it should be.

## What it does

- **Peer identity**: reads the caller's identity from the operating system (user and group on Unix, audit token on macOS, token and process details on Windows) and compares it with a policy (`evaluate_peer_auth`, `PeerAuthPolicy`). It returns either a verified peer or a refusal with a reason.
- **Loopback TCP connections** are matched to a process and its start time on Linux, Windows and macOS when the operating system allows the lookup. This lets the proxy keep a certificate exception specific to the process that needs it.
- **Process identity**: the executable's identity and the chain of parent processes. `process_name::adopt_launch_name` lets a helper started from an open file on Linux show its own name instead of the descriptor number.
- **Safe file access**: opens files and directories without following symlinks or Windows reparse points, checks that every parent directory is trusted, creates private directories and sets private file modes (`open_nofollow_file`, `verify_open_file_trust`, `create_private_dir_all`). `OpenNofollowAccess::ExecuteImage` opens a program so that, on Windows, nobody can change, rename or delete it while the handle is open.
- A `LocalFsPort` implementation built on those calls.
- A read-only probe of the Windows Service Control Manager to confirm a server process is the real service.

## Use it

```sh
cargo test -p grdr-peer-os --locked
```

Parts are specific to one platform and only compile and run there.

## Related

- [`grdr-ipc-os`](../grdr-ipc-os/): the connections it inspects.
- [`grdr-wire`](../grdr-wire/): turns these facts into allow or refuse decisions for messages.
