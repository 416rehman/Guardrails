# grdr-messages

Builds the short messages that tell an agent or a person why something was blocked and what to do next.

## Who uses it

The server and the desktop UI, whenever a Verdict needs words.

## What it offers

- `format_agent_message`: a three-line plain-English notice for an agent, built from a verb (what happened), the action class, the rule, a reason and a next step. Output is capped at `MAX_AGENT_MESSAGE_CHARS` (600 characters) and has no Markdown or links.
- `format_protection_stopped_reason`: plain reason when the local protection service is unreachable, without exposing IPC pipe names or OS paths.
- `format_offline_floor_reason` and `format_offline_floor_unavailable_reason`: plain reasons for decisions answered by (or failing closed without) the signed offline rule set.
- `build_block_card`: the structured card a person sees when an action is held or blocked.
- `present_enum`: the label and description of an enum value such as a Mode or Verdict, in a chosen locale, taken from the shared registry.

`tests/cli_commands_exist.rs` checks that every `grdr <command>` named in these messages exists in `contracts/interface/cli.toml`.

Messages for agents stay in English on purpose, so agents get the same text in every locale.

## Use it

```sh
cargo test -p grdr-messages --locked
```

`src/generated.rs` is generated; see [`grdr-interface-gen`](../grdr-interface-gen/).

## Related

- [`grdr-strings`](../grdr-strings/): the text catalogue it reads.
- [`grdr-ui-model`](../grdr-ui-model/): uses these cards in the screens' data.
