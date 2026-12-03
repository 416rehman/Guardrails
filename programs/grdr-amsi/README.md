# Windows antimalware scanning provider

`grdr_amsi.dll` is an optional Antimalware Scan Interface (AMSI) provider for
Windows. It forwards scanned content from agent processes to the local
Guardrails service for evaluation.

The provider checks that the pipe belongs to the Guardrails service before
forwarding content. If the service is unavailable, untrusted, or too slow,
the Guardrails provider reports no detection.

Build and deployment requirements are in the
[Windows component guide](../../platform/windows/README.md).
