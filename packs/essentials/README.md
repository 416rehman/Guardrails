# essentials

The default rule set. It protects the things an agent should rarely touch on a developer's machine, and it is built into the engine so a fresh install is protected before any pack is added.

## What it contains

- `rules/essentials.cedar`: the rules (below).
- `lists/protected-paths.yaml`: the path patterns the rules use.
- `session-rules.yaml`: rules over a whole session. After a session has seen untrusted input, an outbound network request needs step-up approval; after it has read a secret, sending data out needs a stronger approval.
- `tests/essentials-vectors.yaml`: test cases (an action and the Verdict it must get).
- `signature.json`: the signature that the engine checks before it uses the pack.

| Rule | Strongest Mode | What it stops |
| --- | --- | --- |
| `essentials.control-files.write` | Block | Writing or deleting agent hook settings and Guardrails files |
| `essentials.control-files.config-change` | Block | Changing Guardrails or monitoring configuration |
| `essentials.bypass-flags` | Block | Starting a command with flags that turn off hooks or permissions |
| `essentials.honeytoken.file`, `essentials.honeytoken.cred` | Block | Touching decoy credentials |
| `essentials.undetermined.control-files` | Ask | Editing control files from a process whose agent is unknown |
| `essentials.cred-store.read` | Ask | Reading credential stores and private keys |
| `essentials.delete-outside-workspace` | Ask | Recursive deletes outside the workspace |
| `essentials.elevate` | Ask | Privilege elevation |

All rules are `forbid` rules: nothing here grants access. The signed folder carries the first eight rules; the engine merges the annotated copy in [`../rules`](../rules/), which adds the unattributed-process rule.

## Use it

```sh
cargo run -p grdr -- check --action file.write --target .claude/settings.json
cargo test -p grdr-core --locked
```

## Related

- [`rules`](../rules/), [`lists`](../lists/): the annotated rules and shared lists.
- [`grdr-core`](../../crates/grdr-core/): the engine that loads it.
