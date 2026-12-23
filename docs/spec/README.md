# spec

Specifications for integrators.

| Contents | What it is |
| --- | --- |
| `telemetry-kit/` | The contract for integrating the Agent Telemetry Kit (`grdr-kit`): the C ABI (`c-abi.md`), out-of-process authenticated stream (`stream.md`), status codes (`status-codes.toml`), and machine-readable `contract.toml` (replaces `host-contract/`) |
| `host-identity/` | The contract for a host product that passes users it has already signed in: registering the host's key and bounds, the signed assertion, the RFC 8693 exchange at `/oauth2/token`, withdrawal and audit (experimental) |

The hook broker provider protocol is specified in `spec/hook-broker` at the repository root.
