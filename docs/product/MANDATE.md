---
id: product-mandate
type: explanation
personas:
  - contributor
  - operator
shapes:
  - self-hosted
  - standalone
  - embedded
  - msp
covers:
  - mandate
  - audit
owner_squad: agent-kit
stability: beta
title: Product Mandate
---

# Product mandate

Standing instructions from the owner for everyone building Guardrails, human or agent. Work runs as a continuous `/grdr-build` + `/autopilot` loop: file issues, work them in parallel, land them, repeat. Do not stop at a demo.

## 1. Audit every flow end to end
Walk every flow the product offers, with nothing skipped:
- deployment, first-run setup, upgrades
- daily use
- adding an agent, skill, MCP server, user, or endpoint
- policy changes, rules, detections
- propagation: server to web UI, server to endpoint, endpoint to server, and every other path data or config takes
- every other service, feature, and mechanism

## 2. What each audit looks for
- Simplify: remove redundant complexity without losing functionality.
- Reduce friction and make the UX intuitive for end users, operators/admins, and developers.
- One source of truth: deduplicate config, data, and logic.
- Remove static, rigid, hardcoded behaviour; make it data-driven and configurable.

## 3. Every deployment perspective
Audit each flow as each of these customers, and note the controls and features they would want:
- enterprise
- air-gapped
- standalone (single developer or machine)
- embedded / integrated / library / white-label (OEM, the way Avira is embedded in other products)
- MSP (managing many tenants)

## 4. Think like a customer after this version
Ask what a team needs once it has used the product: blockers in their workflow, missing features, things their team needs. Examples:
- an inventory of skills and skill usage across the organisation
- making sure the browser is safe and compliant: no personal Claude account in use, account settings in the browser toggled correctly
- deep traces of agent sessions, not just high-level events, that still work at millions of trace lines, with strong visualisation and interactivity

## 5. Learn from competitors
Study how others solve the same problems, including their UI/UX: Origin HQ (deep tracing), Bitdefender's agent protection, and others. They are references only; we build our own capabilities, we do not integrate their products.

## 6. Output of every audit
- Notes in a markdown file per flow under `docs/audits/`.
- A self-contained GitHub issue for every feature, improvement, fix, or enhancement found.

## 7. Test for real
Use real environments to exercise flows: VMware, Docker, and whatever else is needed. No assumptions in place of a run.

## 8. A customer-facing README for every module
Every module and directory has its own standalone README that a customer can read to understand what it is for and what it does: plain language, no internal jargon, no references to anchors in the plan or design docs.

## 9. Production only
No demo, mock, hardcoded, or temporary code in the product. This is a product meant for production.

## 10. Issue-driven development
- One issue, one pull request. No work starts without an issue, and an issue never gets a second pull request.
- Every issue opens with a plain, user-facing summary that a customer can understand on its own: what is wrong or missing and what changes for them. No references to other documents, decision ids, anchors, or internal jargon in that summary. Technical scope and references go below it.
- Every pull request that changes the UI carries real screenshots of the rendered UI (web on desktop and mobile widths, or the desktop app).

## 11. Data-driven, modular, one source of truth
These rules hold at all times, for every issue, pull request, and feature.
- No rigid, hardcoded, static, or compile-time-only behaviour where data can carry it. Build the mechanism once, then express each case as a data declaration. Example: Guardrails never hardcodes Claude support; it has an agent-adapter system, and Claude is one declarative catalogue entry next to every other agent. The same goes for providers, sinks, detections, policies, limits, brands, and UI surfaces.
- Prefer dynamic, flexible, modular architecture: components behind clear interfaces, swappable without touching their callers.
- One source of truth for every fact, rule, value, and list. No duplication: a second copy is either derived from the first or deleted.

## 12. Axiomatic design for every change
Every issue, pull request, and feature is designed with MIT axiomatic design (Suh):
- **Independence axiom:** list the functional requirements (what it must do) and the design parameters (what satisfies each). Each requirement maps to its own parameter, so the design matrix is uncoupled (diagonal) or at worst decoupled (triangular, changed in order). A coupled design, where one parameter serves several requirements in conflict, is redesigned before it is built.
- **Information axiom:** among designs that satisfy independence, pick the one with the least information content: fewest assumptions, fewest special cases, least that must be known or configured to make it work.
- Issues state the requirements, the parameters, and the matrix. Pull requests show how the change keeps the matrix uncoupled. Reviewers fail a change that couples requirements, hardcodes what data should carry, or duplicates a source of truth.

## 13. Engineering rules that came out of this
- Rust only for native code: no C, C++, or Objective-C, ever.
- UI changes pass the UI judge (`grdr-visual-audit`) with real screenshots; non-UI changes pass the security judge (`grdr-security-audit`); changes touching both pass both.
