# grdr-hook-capture

Capture-only AI coding agent hook payload parser, dialect detector, event classifier, and native "no opinion" response table with no verdict or daemon path.

## Who uses it

- Telemetry kit hook capture (`grdr-kit-hook`), which reads an agent hook call on stdin, forwards a typed observation to the local telemetry collector, and writes the agent's native `observe_response` without granting or denying permissions.
- The hook canary in [`grdr-agents`](../grdr-agents/), which classifies its probe payload with `capture_hook` and `HookObservation::decided`, the same two calls the deciding hook makes.
- The Guardrails deciding hook ([`grdr-hook`](../../programs/grdr-hook/)), which converts `HookObservation` into daemon decision frames, action classes, and dialect verdicts at its own boundary.

## What `capture_hook` returns

`capture_hook(raw, agent)` parses one RFC 8259 JSON object without `serde_json`, resolves the dialect from `--agent` or payload hints, classifies the event strictly from [`packs/catalogue/hook-classification.yaml`](../../packs/catalogue/hook-classification.yaml), and returns a `HookObservation`:

- `SessionStarted`: event listed in `classification.session_start_events`.
- `SessionEnded`: event listed in `classification.session_end_events`.
- `PromptSubmitted`: event listed in `classification.prompt_events` (excluding `mcp__*` / MCP tool calls). The prompt text is in `prompt` only, beside its byte length and SHA-256 digest; `target`, `tool_name` and `command_line` hold the action fields the payload names besides the prompt, and `decision_target()` gives deciding adapters the text to decide on (the target, else the prompt, else the tool name).
- `ToolCall`: pre- or post-phase tool call carrying tool name, target, command line, `prompt` (prompt text the payload carries beside the action; never part of `target`), working directory, payload SHA-256, and `grdr_model::ActionClass`. Only an event in the agent's `hook.events`, its `hook.default_event`, a tool event list (`exec_events`, `write_events`, `read_events`, `mcp_events`) or one of `post_event_prefixes` is a tool call, and one with no target is `GRDR-HOOK-0004`. An event the agent declares in `hook.all_events` is a tool call when the payload carries a target.
- `Other`: any other well-formed named event (such as `PermissionRequest` or `ConfigChange`, or a turn-end `stop`), even when it carries `tool_name` and `tool_input`. It keeps `tool_name`, `target`, `command_line`, `prompt` and `action_class` so a deciding adapter can still send it for a verdict; telemetry reports no tool call for it.

`decided()` gives what a deciding hook sends: the decision target and its `ActionClass`, or `GRDR-HOOK-0004` for a session event or an event with no target. `is_search_tool(name)` reports whether the catalogue lists a tool as a search or list tool.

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

The hook table in `src/hook_dialects.generated.rs` is generated from the catalogue and checked by `tests/table_drift_tests.rs` (a build script would link `grdr-agents` and the crypto stack into the build graph, which the sanitizer fuzz build cannot link). After a catalogue change, run `GRDR_BLESS_HOOK_TABLE=1 cargo test -p grdr-hook-capture --test table_drift_tests` to rewrite it.

## Related

- [`packs/catalogue/agents/`](../../packs/catalogue/agents/): per-agent hook dialect and `observe_response` manifests.
- [`packs/catalogue/hook-classification.yaml`](../../packs/catalogue/hook-classification.yaml): shared event classification lists and payload field aliases.
- [`grdr-hook`](../../programs/grdr-hook/): endpoint hook shim enforcing daemon and floor verdicts over `grdr-hook-capture`.
