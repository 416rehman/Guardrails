# l0

Guardrails detections in the query languages of other security tools, so a SOC (security operations team) can look for agent behaviour in the tools it already runs, with no Guardrails software on the endpoint.

## What it contains

- `portable-rules.yaml`: the source rule in a portable format. There is one today: a command that runs an encoded or nested payload (`-EncodedCommand`, `base64 -d`, `FromBase64String`) with an agent as the parent process.
- `compiled-kql.kql` (Microsoft Defender and Sentinel), `compiled-spl.spl` (Splunk), `compiled-eql.eql` (Elastic), `compiled-xql.xql` (Cortex XDR) and `compiled-logscale.logscale` (CrowdStrike LogScale): the same rule compiled for each.
- `coverage-manifest.json`: which target each file is for and how it was checked. All outputs are marked "syntax-checked": the syntax is checked, but the queries have not been run on live data.
- `pack.toml`: the manifest.

## Limits

These files are generated: the agent programs come from the catalogue agent entries (`packs/catalogue/agents/`) through [`lists/l0-agent-images.yaml`](../lists/l0-agent-images.yaml). Run `cargo run -p grdr-interface-gen` after changing an agent; do not edit them by hand.

Without the Guardrails sensor these rules only match direct children of known agent programs. The lineage tracking that follows deeper process trees needs the sensor.

## Use it

Copy the compiled file for your tool into a saved search or detection rule. The compiler is `compile_l0_target` in [`grdr-core`](../../crates/grdr-core/), and a test there checks that the files here match its output.

```sh
cargo test -p grdr-core --locked
```

## Related

- [`detections`](../detections/): the Guardrails rules these come from.
- [`lists/compile-targets.yaml`](../lists/): the formats used to compile deny rules for agents.
