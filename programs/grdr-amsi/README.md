# Windows antimalware scanning provider

`grdr_amsi.dll` is an optional Antimalware Scan Interface (AMSI) provider for
Windows. It forwards scanned content from agent processes to the local
Guardrails service for evaluation. Large scripts are sent in overlapping parts of
at most 256 KiB, so content past the first part is still checked; the total sent
is capped by `amsi_max_stream_bytes` in `contracts/limits.toml`.

Only processes the service has marked as part of an agent session are scanned.
A process is identified by its process id and creation time, so a reused process
id is never mistaken for an earlier agent process.

The provider checks that the pipe belongs to the Guardrails service before
forwarding content. If the service is unavailable, untrusted, or too slow,
the Guardrails provider reports no detection.

Build and deployment requirements are in the
[Windows component guide](../../platform/windows/README.md).
