# compliance

The control data behind Guardrails' audit evidence: which standards it maps to, what each Guardrails capability proves, and which evidence queries it may run.

## What it contains

- `controls/frameworks.yaml`: the controls of nine frameworks, each paraphrased and not copied: AICPA Trust Services Criteria (SOC (security operations team) 2), ISO/IEC 27001:2022, ISO/IEC 42001:2023, NIST SP 800-53 revision 5, the EU AI Act, the Singapore agentic AI governance framework, CSA AARM (a Cloud Security Alliance specification for agent runtime control), PCI DSS 4.0.1 and the HIPAA Security Rule.
- `controls/capabilities.yaml`: what Guardrails can show as evidence.
- `controls/crosswalks.yaml`: which capability supports which control.
- `pack.toml`: the evidence queries and the fields each is allowed to read, with the data class of each field.
- `signature.json`: the signature that the loader checks against [`../trust-roots.toml`](../trust-roots.toml).

## Use it

```sh
cargo run -p grdr -- comply evidence
cargo run -p grdr -- comply export --format oscal-component
cargo test -p grdr-comply --locked
```

## Limits

A crosswalk shows where Guardrails supports a control. It does not mean you are compliant with the standard.

## Related

- [`grdr-comply`](../../crates/grdr-comply/): loads and verifies this pack.
