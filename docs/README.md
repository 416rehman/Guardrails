# docs

The project's internal documents: design, decisions, plans, audits and registers. The documentation site for people who use Guardrails lives in [`resources/docs`](../resources/docs/), and its pages are under [`resources/docs/content`](../resources/docs/content/).

## Start here

| If you want to | Read |
| --- | --- |
| Try Guardrails | [Quickstart](../resources/docs/content/tutorials/quickstart.md) |
| Hook an agent or an Model Context Protocol (MCP) server | [Configure hooks and MCP](../resources/docs/content/how-to/configure-hooks-and-mcp.md) |
| Run a server | [Server profiles](../resources/docs/content/guides/server-profiles.md) |
| Add an agent, a rule, an adapter or a destination | [Extending Guardrails](../resources/docs/content/extending/index.md) |
| Work through a hands-on lab | [Training labs](../resources/docs/content/training/index.md) |

## Sections

| Folder | What it holds |
| --- | --- |
| [`product/`](product/) | The product mandate. The customer guides moved to the documentation site |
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

Pages under `resources/docs/content/` need front matter (`id`, `type`, `personas`, `shapes`, `covers`, `owner_squad`, `stability`); the check reports a page that lacks it. Generated pages are under `resources/docs/content/reference/_generated/`: do not edit them, run the second command.
