---
id: RB-08
actor: incident-commander
rto: 15m
rpo: 0m
---

# RB-08: Emergency Kill Switch and Scoped Containment

## Diagnosis

1. Confirm active misuse or a high-severity containment signal in Console Respond (`grdr.api.response.v1alpha1.ResponseService`).
2. Identify exact scope (single agent session, single device, or tenant org) before escalating containment scope.

## Actions

1. Freeze or kill each target with the Response RPC `SetContainment`. Every target gets its own containment record, so containing a second machine never ends the first. Watch the record move from `pending` to `in_force` once the endpoint confirms it; a record still `pending` after `kill_delivery_max_s` raises a Finding for the device that has not confirmed it.
2. Confirm hook and MCP proxy fail closed (`Block`) across targeted sessions.
3. Preserve forensic audit chains and collect a support bundle (`grdr support-bundle`) prior to releasing a record with `ReleaseContainment`. A release ends one record and leaves the others in force.

## Verification

- Verify `grdr status` reflects active isolation epoch and no targeted tool execution bypasses local enforcement.

## Rollback

Complete authenticated step-up approval in the Console or Desktop approval prompt and record a documented clearance reason before lifting kill switch.

## Escalation

Engage Trust & Safety and Customer Security Contact when cross-host lateral abuse is observed.
