# spec

Specifications for integrators.

| Contents | What it is |
| --- | --- |
| `event-feed.md` | The host event feed: `FeedService` Read and Follow, the opaque resumable cursor, gap records, retention and limits (`experimental`) |
| `telemetry-kit/` | The contract for integrating the Agent Telemetry Kit (`grdr-kit`): the C ABI (`c-abi.md`), out-of-process authenticated stream (`stream.md`), status codes (`status-codes.toml`), and machine-readable `contract.toml` (replaces `host-contract/`) |

The hook broker provider protocol is specified in `spec/hook-broker` at the repository root.
