# grdr-hook-capture

Capture-only AI coding agent hook payload parser, dialect detector, event classifier, and native "no opinion" response table with no verdict or daemon path.

## Who uses it

- Telemetry kit hook capture (`grdr-kit-hook`), which reads an agent hook call on stdin, forwards a typed observation to the local telemetry collector, and writes the agent's native `observe_response` without granting or denying permissions.
- The Guardrails deciding hook ([`grdr-hook`](../../programs/grdr-hook/)), which converts `HookObservation` into daemon decision frames, action classes, and dialect verdicts at its own boundary.

## What `capture_hook` returns

`capture_hook(raw, agent)` parses one RFC 8259 JSON object without `serde_json`, resolves the dialect from `--agent` or payload hints, classifies the event strictly from [`packs/catalogue/hook-classification.yaml`](../../packs/catalogue/hook-classification.yaml), and returns a `HookObservation`:

- `SessionStarted`: event listed in `classification.session_start_events`.
- `SessionEnded`: event listed in `classification.session_end_events`.
- `PromptSubmitted`: event listed in `classification.prompt_events` (excluding `mcp__*` / MCP tool calls, which emit `ToolCall`), carrying prompt byte length, SHA-256 digest, and extracted action fields (`tool_name`, `target`, `command_line`) for single-pass decision adapters while keeping raw content unredacted for downstream P8 filtering.
- `ToolCall`: pre- or post-phase tool call carrying tool name, target, command line, working directory, payload SHA-256, and `grdr_model::ActionClass`.
- `Other`: well-formed lifecycle event named in none of the classification lists (such as `PermissionRequest` without tool arguments), carrying `event_name`.

Every observation keeps raw unredacted content fields; P8 redaction and capture-level filtering run once downstream in [`grdr-model`](../grdr-model/). `observe_response(dialect)` returns the agent's catalogue `NativeResponse` (`stdout` body and `exit_code`) and never renders allow or deny.

## Bounds and security guarantees

All bounds load from [`contracts/limits.toml`](../../contracts/limits.toml) via `grdr-schema`:

- `endpoint.ipc.max_frame_bytes`: hard ceiling on raw stdin bytes (`GRDR-HOOK-0001`).
- `endpoint.hook.json_max_depth`: maximum JSON container nesting depth (`GRDR-HOOK-0003`).
- Duplicate keys in an object, conflicting root/non-MCP field aliases (`GRDR-HOOK-0006`), NUL bytes (`GRDR-HOOK-0003`), trailing bytes, and undeclared agents (`GRDR-HOOK-0005`) are rejected without panicking.

## Verify

```sh
cargo test -p grdr-hook-capture --locked
```

## Related

- [`packs/catalogue/agents/`](../../packs/catalogue/agents/): per-agent hook dialect and `observe_response` manifests.
- [`packs/catalogue/hook-classification.yaml`](../../packs/catalogue/hook-classification.yaml): shared event classification lists and payload field aliases.
- [`grdr-hook`](../../programs/grdr-hook/): endpoint hook shim enforcing daemon and floor verdicts over `grdr-hook-capture`.
