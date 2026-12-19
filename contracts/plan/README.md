# contracts/plan

Machine-read build order, preconditions, risks, and technical spikes checked by repository verification scripts.

## What is here

- [`build-order.toml`](build-order.toml): ordered delivery slices, dependencies, and acceptance criteria.
- [`preconditions.toml`](preconditions.toml): external prerequisites and fallback behaviour while unmet.
- [`risks.toml`](risks.toml): tracked risks, triggers, owners, and response steps.
- [`spikes.toml`](spikes.toml): bounded experiments settling architectural or platform questions.

## Related

- [`../../scripts/check-docs.mjs`](../../scripts/check-docs.mjs): validates plan manifest structure and references.
- [`../../scripts/verify-deploy-artifacts.mjs`](../../scripts/verify-deploy-artifacts.mjs): checks plan manifest completeness alongside deployment artifacts.
