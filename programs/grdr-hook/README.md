# grdr-hook

The small program an AI agent runs before each tool call. It asks Guardrails whether the action is allowed and prints the answer in the format that agent expects.

## Who uses it

It is installed by `grdr hook install --apply` and run by the agent itself, not by a person. Developers can run it by hand to test.

## Use it

Pipe one hook event on standard input:

```sh
echo '{"session_id":"s1","tool_name":"Write","tool_input":{"file_path":".claude/settings.json"}}' | cargo run -p grdr-hook
```

Or give the action directly:

```sh
cargo run -p grdr-hook -- --action file.write --target .claude/settings.json --agent claude-code
```

Other options: `--event`, `--session-id`, `--socket` (the daemon endpoint), `--state-dir`, `--strict`, and `--native-messaging` for the browser extension.

## What it does

- Works out which agent's event format it was given from data in [`packs/catalogue/hook-dialects.yaml`](../../packs/catalogue/hook-dialects.yaml), so a new format needs data, not code.
- Asks the daemon for a decision over a local socket or named pipe, within a time limit.
- Sends the target, command line and working directory whole. A field longer than `endpoint.ipc.decide_field_max_bytes`, or a request too large for the daemon's frame limit (`max_frame_bytes`), both in [`contracts/limits.toml`](../../contracts/limits.toml), is blocked with `GRDR-HOOK-0006` before the hook connects, rather than shortened. The block is spooled like any other, names the field and its size but not its content, and does not fall back to the floor file.
- If the daemon is slow or unreachable, decides from the signed floor file with [`grdr-fastpath`](../../crates/grdr-fastpath/).
- Hands the request to any configured third-party providers and merges their answers.
- Fails closed: input it cannot read is rejected with exit code 2.

## Limits

It does not run Cedar policies itself. Without a daemon and a floor file it can only apply what the fast path knows.

The build embeds `endpoint.latency_ms.watchdog_margin` from `contracts/limits.toml`. That margin gives the hook time to return a Verdict after re-hosted providers stop and gives the agent time to receive it before the shim's overall deadline.

## Related

- [`grdr-daemon`](../grdr-daemon/): the service it asks.
- [`grdr`](../grdr/): installs and removes the hook.
- [`spec/hook-broker`](../../spec/hook-broker/): the provider protocol.
