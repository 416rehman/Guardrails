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

`--event` names the agent event the hook entry is installed for, such as `PreToolUse`; `grdr hook install` writes it into every entry. It fixes whether the check runs before or after the action: an entry installed for a pre-action event is always checked as pre-action, even if the payload names a post-action event, so it never takes the offline allow that post-action events get.

Other options: `--session-id`, `--socket` (the daemon endpoint), `--state-dir`, `--strict`, and `--native-messaging`, which reads each hook event as one length-prefixed message instead of plain text.

## Browser native host

A browser starts `grdr-hook` as the `grdr.browser` native messaging host when the Guardrails extension connects, passing the extension's identity: an origin such as `chrome-extension://<id>/` on Chrome and Edge (with `--parent-window=<handle>` on Windows), or the manifest path and extension ID on Firefox. No flag is needed. The host stays running for the browser session, reads the extension's `hello`, `decide` and `event` messages (a 4-byte little-endian length, then JSON) from standard input, and relays them to the daemon over the same local socket or pipe hooks use.

- Before it reads anything, it checks the extension's identity against `browser-extensions.allowlist` in its state directory. The daemon signs that list with the same key as the floor file, and the host refuses a list it cannot verify. An extension that is not listed gets exit code 2 and `GRDR-HOOK-0010`, and the host never connects to the daemon.
- The `hello` reply carries the daemon's identity, the policy revision and digest, and whether a degraded extension must fail closed, all signed by the daemon, plus the person's language when the host's environment names one.
- A `decide` answer comes from the daemon within the budget the extension asks for, held to `endpoint.latency_ms.shim_hang_max` less the watchdog margin. If the daemon cannot answer, the host decides from the signed floor file and records the decision in the offline spool like any hook.
- An `event` is recorded by the daemon as a claimed action with control point `browser`.
- If the daemon cannot be reached for the `hello`, the host exits with `GRDR-HOOK-0011`. The extension then runs on its own floor and retries with a growing delay.

## What it does

- Works out which agent's event format it was given from each agent's catalogue entry ([`packs/catalogue/agents`](../../packs/catalogue/agents/)) and [`packs/catalogue/hook-classification.yaml`](../../packs/catalogue/hook-classification.yaml), so a new format needs data, not code.
- Asks the daemon for a decision over a local socket or named pipe, within a time limit.
- Sends the target, command line and working directory whole. A field longer than `endpoint.ipc.decide_field_max_bytes`, or a request too large for the daemon's frame limit (`max_frame_bytes`), both in [`contracts/limits.toml`](../../contracts/limits.toml), is blocked with `GRDR-HOOK-0008` before the hook connects, rather than shortened. The block is spooled like any other, names the field and its size but not its content, and does not fall back to the floor file.
- If the daemon is slow or unreachable, decides from the signed floor file with [`grdr-fastpath`](../../crates/grdr-fastpath/).
- Hands the request to any configured third-party providers and merges their answers.
- Fails closed: input it cannot read is rejected with exit code 2. That includes a payload that says one thing twice (a repeated key, or two names for one field such as `command` and `cmd`, `tool_input` and `args`, or `session_id` and `sessionId`, refused as `GRDR-HOOK-0006`), a NUL character in any string, and nesting deeper than `endpoint.hook.json_max_depth`. The names of each field are listed under `fields` in [`hook-classification.yaml`](../../packs/catalogue/hook-classification.yaml). An MCP tool's own arguments are its business: if it passes, say, both `path` and `target`, the call is not refused and both values are checked.
- Ends a block the way the agent reads it, as its catalogue entry's `block_signal` says. Most agents block on exit status 2 and the reply is advisory. Claude Code acts on the reply JSON for confirmed pre-action events (`PreToolUse`, `UserPromptSubmit`, `ConfigChange`, `PermissionRequest`) and treats a non-zero exit as a failed hook, so those decisions end with status 0 while unconfirmed events and hook failures fall back to exit 2. Cline ignores the exit status and acts only on stdout `{"cancel": true}`, so every known-dialect error path for Cline writes `{"cancel": true, "errorMessage": "..."}` to stdout alongside exit 2; only unknown or unattributable invocations (`GRDR-HOOK-0005`) leave stdout empty with exit 2 because no agent format is known. An Ask is answered as a deny that tells the agent how to get approval, never as the agent's own prompt.
- While the daemon is unreachable, records each decision in `hook-offline-spool.jsonl` in its state directory (`endpoint.hook.offline_spool_cap_bytes`, oldest records dropped and counted past the cap). On a Protected install, each local caller writes into its own principal bucket under `<state_dir>/hook-spool/<principal>` (allocating an unguessable `<principal>-<hex>` fallback bucket and caching it in a private pointer file in the user's state directory if the canonical bucket name was claimed or corrupted by another account). The daemon seals those records into its audit spool in the background when it starts and every `endpoint.hook.offline_ingest_cadence_s` after. Each sealed record names the verified owner of the bucket and claim file (group-level `s-S-1-5-32-544` when Windows assigns Builtin Administrators as owner of an elevated admin bucket), and each closed batch writes a local `hook-offline` coverage-gap Finding to `findings-spool.jsonl` with the counts and truncation flag (pending an uplink reader to forward it to the console).

## Limits

It does not run Cedar policies itself. Without a daemon and a floor file it can only apply what the fast path knows.

The build embeds `endpoint.latency_ms.watchdog_margin` and `[endpoint.hook]` from `contracts/limits.toml`. That margin gives the hook time to return a Verdict after re-hosted providers stop and gives the agent time to receive it before the shim's overall deadline.

Run `cargo bench --locked -p grdr-hook --bench hook_lookup` to check release-build catalogue and interest-set lookups and the in-process hook fast path. The benchmark times batches of warmed operations and fails if any measured p95 batch average exceeds `endpoint.latency_ms.hook_lookup_us` in `contracts/limits.toml`. The Rust CI job runs the same command.

## Related

- [`grdr-hook-capture`](../../crates/grdr-hook-capture/): bounded hook payload parser and dialect classifier.
- [`grdr-daemon`](../grdr-daemon/): the service it asks.
- [`grdr`](../grdr/): installs and removes the hook.
- [`spec/hook-broker`](../../spec/hook-broker/): the provider protocol.
