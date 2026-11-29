# grdr-ipc-os

The local connection layer: Unix domain sockets on Linux and macOS, named pipes on Windows, and pipes between a parent program and the child it starts.

## Who uses it

The daemon, the hook, the engine, the proxy, the uplink, the updater and the other endpoint programs.

## What it does

- Resolves and validates a local endpoint address for the operating system (`resolve_endpoint_address`, `LocalEndpointAddress`), including the socket path length limits of Linux and macOS.
- Opens a Unix socket server or a Windows named pipe server (the first instance of a pipe is claimed so no other process can pre-create it), and connects clients with a deadline.
- Carries length-prefixed Protobuf frames over any of these with a total deadline per call and a limit on the first frame (`ProtoIpcStream`, `IpcDeadline`).
- Creates anonymous stdio pipes for a supervised child process that work the same on Unix and Windows (`create_inherited_stdio_pair`).
- `GRDR-IPC-NNNN` error codes.

There are no network listeners here. Everything stays on the local machine.

## Use it

```sh
cargo test -p grdr-ipc-os --locked
```

## Related

- [`grdr-wire`](../grdr-wire/): the frame format and caller checks that run on top.
- [`grdr-peer-os`](../grdr-peer-os/): finds out who is on the other end of a connection.
