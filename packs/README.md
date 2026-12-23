# packs

Content that tells Guardrails what to look for and what to do about it. A pack is a folder of data (Cedar policy files, YAML lists, detection rules) with a `pack.toml` that names the pack and lists every field of an action it reads. Packs are data, not code: you change what Guardrails enforces by changing or adding a pack.

## Who uses it

Security teams who want to read or change the rules, and contributors who add detections or support for a new agent.

## What is here

| Folder | What it holds |
| --- | --- |
| [`essentials`](#essentials) | The default rules every install gets: protect control files, credential stores and elevation |
| [`rules`](rules/) | The annotated copy of the Essentials rules that the engine loads with Modes and messages |
| [`base`](base/) | The baseline permit rules and the frozen-session rule |
| [`agents`](agents/) | Protect the hook and Guardrails control files, limit nested sub-agents |
| [`secrets`](secrets/) | Credential stores, inline secrets and decoy credentials |
| [`credential-locator`](credential-locator/) | Where credentials live on a machine, and rules for touching them |
| [`destructive`](destructive/) | Recursive deletes and disk-wiping commands |
| [`egress`](egress/) | Cloud metadata endpoints, uploads and unusual ports |
| [`dataflow`](dataflow/) | Sending data out after reading secrets or untrusted web content |
| [`elevate`](elevate/) | `sudo`, `doas`, `runas` and other privilege elevation |
| [`supply-chain`](supply-chain/) | Pipe-to-shell installs and package publishing |
| [`mcp`](mcp/) | Unpinned Model Context Protocol (MCP) servers and tools |
| [`cloud`](cloud/) | Cloud administration commands |
| [`detections`](#detections) | 46 detection rules in a Sigma-style format, and the response actions |
| [`l0`](l0/) | Detections compiled for other security tools (KQL, SPL, EQL, XQL, LogScale) |
| [`catalogue`](catalogue/) | The list of known agents, hook formats and model endpoints |
| [`artifact-inspection`](#artifact-inspection) | The rules that flag a risky skill, rule, plugin or command |
| [`building-blocks`](building-blocks/) | Agent SDKs and frameworks to spot in a workspace |
| [`compliance`](#compliance) | Frameworks, controls and evidence queries for audits |
| [`lists`](lists/) | Shared lists: protected paths, signal patterns, network endpoints and more |
| [`trust-roots.toml`](trust-roots.toml) | The public key of the signer whose packs Guardrails trusts |

## Modes

A rule never uses a stronger Mode than its `@max_mode` annotation allows. In the rule folders above, each `forbid` rule is either `Ask` (needs a person's approval) or `Block` (denied). `Watch` records without interfering and `Off` disables a rule; an operator or the policy screen chooses them per rule.

## Use it

Check the packs against their tests and manifests:

```sh
cargo test -p grdr-conformance --locked
cargo test -p grdr-core --locked
```

Add a rule or pack: [Adding a rule or pack](../resources/docs/content/extending/adding-a-rule-or-pack.md). Add an agent: [Adding an agent manifest](../resources/docs/content/extending/adding-an-agent-manifest.md).

## Status

Only the Essentials, compliance and detections packs carry a `signature.json` in this repository, and the engine builds Essentials in as its default. The other policy folders hold the rules and tests; the engine's own tests load them, and several of their lists are built into the engine.

## Signed packs

The `essentials`, `detections` and `compliance` packs are signed, and the loader rejects a pack folder that holds a file the signature does not list. So these three folders cannot carry a README of their own, and they are described here.

### artifact-inspection

What makes an installed skill, rule, plugin or command risky is data here, not code. Guardrails reads each item the catalogue says an agent has, runs these rules over its files and records the rule ids that matched, with each rule's severity and message. Policy reads the ids as a set (`resource.risk_rules.contains("has-scripts")`), and the console shows the messages. A new warning is a new rule in this pack, delivered like other packs, including to air-gapped sites.

- `rules/inspection.yaml`: the rules and the size bounds of a scan (`max_artifact_bytes`, `max_artifact_files`, which may not exceed the ceilings in `contracts/limits.toml`).
- `pack.toml`: the pack manifest.

Each rule has an `id` (starts with a lower-case letter or digit, then lower-case letters, digits and `-`), a `severity` (`low`, `medium`, `high` or `critical`), a plain-language `message` and a `match` list. A rule fires when any entry of its `match` list fires on any file of the item. An entry holds exactly one of:

| Entry | Fires when |
| --- | --- |
| `extensions` | a file has one of these extensions |
| `extensionless_prefix` | a file with no extension starts with this text, such as `#!` |
| `text_prefix` | a text file starts with this text (after an optional UTF-8 byte order mark), such as `#!` |
| `prefix_hex` | a file starts with these bytes, such as the header of a program binary |
| `text_contains` | a text file contains this text, ignoring case |
| `fence_labels` | a Markdown code block is labelled with one of these languages |
| `front_matter` | a `key` of the YAML front matter holds one of the `values`, as a single value or in a list |
| `code_points` | a text file holds a character in these `U+XXXX` or `U+XXXX-U+XXXX` ranges |

The built-in rules are `has-scripts`, `requests-broad-tools`, `bidi-obfuscation` and `invisible-characters`. The folder is a source folder until the release key signs it; a signed copy is loaded with `InspectionPack::load_signed_dir` and a copy that fails its signature, or holds a file the signature does not list, is refused whole.

### essentials

The default rule set. It protects the things an agent should rarely touch on a developer's machine, and it is built into the engine so a fresh install is protected before any pack is added.

### What it contains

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

All rules are `forbid` rules: nothing here grants access. The signed folder carries the first eight rules; the engine merges the annotated copy in [`../rules`](rules/), which adds the unattributed-process rule.

### Use it

```sh
cargo run -p grdr -- check --action file.write --target .claude/settings.json
cargo test -p grdr-core --locked
```

### Related

- [`rules`](rules/), [`lists`](lists/): the annotated rules and shared lists.
- [`grdr-core`](../crates/grdr-core/): the engine that loads it.

### detections

46 detection rules for agent behaviour that looks wrong, plus the list of response actions a rule can trigger. Where the policy packs decide whether one action is allowed, a detection looks at what happened and flags it.

### What it contains

- `rules/det-01-...yaml` to `det-46-...yaml`: one rule per file in a Sigma-style YAML format (`title`, `logsource`, `detection`, `falsepositives`, `tags`). 11 are marked `stable` and 35 `test`.
- `response-actions.yaml`: ten actions with what each needs, whether it can be undone and how far it can reach: deny, hold for a Grant, freeze or end a session, cut a session's network access, quarantine a config file, disable an artefact by digest, revoke brokered leases, capture evidence and restore workspace files. All are listed with `mode: simulate`.
- `pack.toml` and `signature.json`: the manifest and the signature.

Examples of what the rules look for: writes to agent control files, reading credential stores, shell commands that are hard to parse, a tool switch right after a denial, secrets read and then sent out, typosquatted packages, Model Context Protocol (MCP) tool drift, hidden Unicode in tool descriptions and tampering with the sensor.

### Use it

```sh
cargo test -p grdr-core --locked
cargo test -p grdr-conformance --locked
```

New rules start in `Watch` and need positive and negative test fixtures; see [Adding a rule or pack](../resources/docs/content/extending/adding-a-rule-or-pack.md).

### Status

35 of the 46 rules are still marked `test`. Every response action is marked `simulate` today.

### Related

- [`l0`](l0/): detections compiled for other tools.
- [`grdr-core`](../crates/grdr-core/): the engine that evaluates these rules.

### compliance

The control data behind Guardrails' audit evidence: which standards it maps to, what each Guardrails capability proves, and which evidence queries it may run.

### What it contains

- `controls/frameworks.yaml`: the controls of nine frameworks, each paraphrased and not copied: AICPA Trust Services Criteria (SOC (security operations team) 2), ISO/IEC 27001:2022, ISO/IEC 42001:2023, NIST SP 800-53 revision 5, the EU AI Act, the Singapore agentic AI governance framework, CSA AARM (a Cloud Security Alliance specification for agent runtime control), PCI DSS 4.0.1 and the HIPAA Security Rule.
- `controls/capabilities.yaml`: what Guardrails can show as evidence.
- `controls/crosswalks.yaml`: which capability supports which control.
- `pack.toml`: the evidence queries and the fields each is allowed to read, with the data class of each field.
- `signature.json`: the signature that the loader checks against [`../trust-roots.toml`](trust-roots.toml).

### Use it

```sh
cargo run -p grdr -- comply evidence
cargo run -p grdr -- comply export --format oscal-component
cargo test -p grdr-comply --locked
```

### Limits

A crosswalk shows where Guardrails supports a control. It does not mean you are compliant with the standard.

### Related

- [`grdr-comply`](../crates/grdr-comply/): loads and verifies this pack.
