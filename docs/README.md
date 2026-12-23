# docs

All of the project's documentation. The published documentation site ([`website/`](../website/)) is built from this folder.

## Start here

| If you want to | Read |
| --- | --- |
| Try Guardrails | [Quickstart](product/tutorials/quickstart.md) |
| Hook an agent or an Model Context Protocol (MCP) server | [Configure hooks and MCP](product/how-to/configure-hooks-and-mcp.md) |
| Run a server | [Server profiles](product/operate/server-profiles.md) |
| Add an agent, a rule, an adapter or a destination | [Extending Guardrails](extending/README.md) |
| Work through a hands-on lab | [Training labs](training/README.md) |

## Sections

| Folder | What it holds |
| --- | --- |
| [`product/`](product/) | Guides for customers: tutorials, how-to guides, concepts, operating guides, release and upgrade rules, and generated reference pages (error codes, crate layers) |
| [`extending/`](extending/) | Step-by-step guides for adding an agent manifest, a rule or pack, a port adapter or an integration destination |
| [`training/`](training/) | Developer and operator labs |
| [`runbooks/`](runbooks/) | What an on-call operator does for twelve situations, such as restoring a cell, rolling back a release, rotating keys and using the kill switch |
| [`crates/`](crates/) | The workspace crate map. The README of each crate is in its own folder under [`crates/`](../crates/) |
| [`compliance/`](compliance/) | Compliance documents: CRA (the EU Cyber Resilience Act) technical file and Annex I, SOC (security operations team) 2 readiness and a VPAT (accessibility report) accessibility report |
| [`legal/`](legal/) | Sub-processors, model terms, export notes and other legal registers |
| [`governance/`](governance/) | Maintainers, adopters, the AI contribution policy, the code of conduct covenant and trademark rules |
| [`community/`](community/) | Project health |
| [`ops/`](ops/) | Operating limits and gates for the hosted service, the cost model, service-level rules and a vulnerability exchange template |
| [`lifecycle/`](lifecycle/) | The deprecation schedule and the register of known issues |
| [`audits/`](audits/) | Notes from end-to-end reviews of individual flows |
| [`i18n/`](i18n/) | Translated documentation (Arabic) |
| [`spec/`](spec/) | Specifications for integrators |
| [`design/`](design/) | The design documents behind the product, for contributors |
| [`decisions/`](decisions/) | Recorded decisions (ADRs) |
| [`plan/`](plan/) | The build order, risks and open preconditions |
| [`team/`](team/), [`agents/`](agents/) | How the project's contributors and automated helpers work; templates |
| [`references/`](references/) | Background research on the market and on agent platforms |

## Check the docs

```sh
node scripts/check-docs.mjs
node scripts/check-docs-gen.mjs --write
```

Pages under `product/` need front matter (`id`, `type`, `personas`, `shapes`, `covers`, `owner_squad`, `stability`); the check reports a page that lacks it. Generated pages are under `product/reference/_generated/`: they are not committed, `check-docs.mjs` writes them, and the second command writes them without the other checks.
