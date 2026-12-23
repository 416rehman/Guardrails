---
id: runbooks-index
type: explanation
personas:
  - operator
  - responder
shapes:
  - self-hosted
covers:
  - runbooks
owner_squad: platform
stability: beta
title: Runbooks
description: What each runbook covers and how the runbooks are laid out.
---

# runbooks

What an on-call operator does in a specific situation. Each runbook has the same sections: diagnosis, actions, verification, rollback and escalation.

| Contents | What it is |
| --- | --- |
| `RB-INDEX.md` | The list of runbooks |
| `RB-01` to `RB-08`, `RB-10` and `RB-12` | Restore a cell, roll back a release, move an organisation, split a cell, recover NATS JetStream, fail over PostgreSQL, rotate keys, use the kill switch, respond to an SLO alert and respond to a supply-chain alert |
| `sensor-coverage.md` | Restore an endpoint sensor that reports reduced or unavailable coverage |
| `FLEET-VERIFY.md` | Checks that a fleet is healthy |
