# runbooks

Operating procedures for the hosted Guardrails service. They are for the people who run the hosted service and are never published to the documentation site.

## Who uses it

Hosted-service operators: billing operations and trust and safety. Anyone who runs their own server uses the published runbooks in the documentation site (`resources/docs`) instead.

## What is here

| File | What it is |
| --- | --- |
| `RB-09-billing-reconciliation-halt.md` | Halt on meter drift and reconcile the invoice ledger |
| `RB-11-tenant-abuse-dunning-erasure.md` | Preserve data under dunning enforcement and block erasure under a legal hold |

## Use it

Each runbook has the same sections as the published ones: diagnosis, actions, verification, rollback and escalation. `node scripts/check-docs.mjs` checks them.

## Related

- [`docs/ops/saas-cells.md`](../../../docs/ops/saas-cells.md): how hosted cells are laid out.
- [`resources/docs`](../../../resources/docs/): the published runbooks and the rest of the user documentation.
