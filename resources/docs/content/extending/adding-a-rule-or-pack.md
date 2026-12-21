---
id: adding-a-rule-or-pack
type: how-to
personas:
  - extender
shapes:
  - self-hosted
  - team
covers:
  - cedar
  - packs
owner_squad: policy
stability: beta
title: Adding a rule or policy pack
description: Write Cedar policies, sign a pack and replay it against benign and adversarial fixtures.
---

# Adding a Rule or Policy Pack

Policy rules and Essentials baselines evaluate typed actions against Cedar policies and signed packs.

## Safety & Review Invariants

- All content starts in `Watch` mode during initial validation before promotion (`CONTRIBUTING.md`).
- Never reproduce or paraphrase rules from `security/supply-chain/do-not-read.toml`.
- Provide inert positive (must match) and negative (must not false-positive) fixtures.
- Rules permitting `Block` or containment responses require two independent reviews per repository root `GOVERNANCE.md`.

## Inspection rules

A new warning about installed skills, rules or plugins is a rule in the [artifact-inspection pack](../../packs/README.md#artifact-inspection) (`packs/artifact-inspection/rules/inspection.yaml`), not Rust code. Add the rule, give it a severity and a one-line message, and add a fixture skill that raises it and one that does not to `crates/grdr-agents/src/inspection_tests.rs`.

## Verification Commands

```powershell
cargo test -p grdr-core -p grdr-engine --locked
node scripts/licence-lint.mjs
```
