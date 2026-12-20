# Windows sensor message formats

This Rust library defines the messages that the Windows sensor exchanges with the
Guardrails helpers for the Antimalware Scan Interface (AMSI) and Windows
Subsystem for Linux 2 (WSL2).

`amsi_frame` defines scan request and reply messages, how large content is split
into overlapping parts, and the format for recording provider crashes.
`amsi_lineage` defines the shared table of agent processes the AMSI provider reads. `wsl_frame` defines the message that carries a one-time
enrollment token and the WSL session ID to the Windows host. `wsl_stream` defines the
frames a guest keeps sending on that connection afterwards: a heartbeat and the events its
Linux sensor sees. A frame names no virtual machine or distribution; the host takes both
from the connection and the enrolment.

The library only handles message encoding and decoding. See the
[Windows component guide](../../platform/windows/README.md) for installation and
build requirements.

```sh
cargo test -p grdr-windows-wire --locked
```
