# Windows sensor message formats

This Rust library defines the messages that the Windows sensor exchanges with the
Guardrails helpers for the Antimalware Scan Interface (AMSI) and Windows
Subsystem for Linux 2 (WSL2).

`amsi_frame` defines scan request and reply messages, how large content is split
into overlapping parts, and the format for recording provider crashes.
`amsi_lineage` defines the shared table of agent processes the AMSI provider reads. `wsl_frame` defines the message that carries a one-time
enrollment token, validated distribution name (`[A-Za-z0-9._-]+`, up to 64 bytes), and the WSL session ID to the Windows host. `wsl_stream` defines the
frames a guest keeps sending on that connection afterwards: a heartbeat, a bounded
guest sensor health status frame, and the events its Linux sensor sees. Stream frames
name only the session ID; the host reads the VM ID from the Hyper-V socket and attaches
the session, VM, and validated distribution from the enrolment record.

The library only handles message encoding and decoding. See the
[Windows component guide](../../platform/windows/README.md) for installation and
build requirements.

```sh
cargo test -p grdr-windows-wire --locked
```
