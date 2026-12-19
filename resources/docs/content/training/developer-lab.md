---
id: developer-lab
type: tutorial
personas:
  - developer
shapes:
  - solo
  - team
covers:
  - cli
  - grdr-hook
  - receipts
owner_squad: platform
stability: beta
title: "Lab 1: developer endpoint enforcement and receipt audit"
description: Scan for agents, preview hook installation, block a control-file write and verify the receipt chain.
---

# Lab 1: Developer Endpoint Enforcement & Receipt Audit

## Objectives

1. Discover local AI harnesses via `cargo run -p grdr -- scan --json`.
2. Preview (without applying) Claude Code hook installation via `cargo run -p grdr -- hook install --agent claude-code`.
3. Evaluate a sensitive control-file write using `cargo run -p grdr -- check --action file.write --target .claude/settings.json` and confirm `Block` output.
4. Pipe an inert JSON hook event into `cargo run -p grdr-hook` and verify deterministic fail-closed evaluation.
5. Verify hash-chained local receipts using `cargo run -p grdr -- audit verify --json`.
