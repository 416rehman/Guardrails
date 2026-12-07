# console

The Guardrails Console: the web app where a security team sees which agents run on their devices, what they did, what was blocked, and where they change rules and answer approvals.

## Who uses it

Security and IT teams (through the browser), and contributors who change it.

## Screens

The routes come from [`contracts/interface/routes.toml`](../../../contracts/interface/routes.toml): Home, First run, Users, Inventory (endpoints, agents, Model Context Protocol (MCP) servers, skills and rules, connect and device management), Sessions (graph, trace waterfall and timeline), Protect (policy rules and browser AI), Respond (including the kill switch and approvals), Coverage, Live Tester (try a rule against an action), Decision explanation (why a Verdict was given), Review queue, Compliance, Settings and privacy, Provider and Integrations. Pages are in `src/pages/`.

## Use it

```sh
pnpm --dir web install --frozen-lockfile
cargo run -p grdr-server --features demo-seed -- --bind 127.0.0.1:8787 --demo-seed --data-dir ./grdr-data
pnpm --dir web run dev
```

Open `http://localhost:5173`. The dev server forwards API calls to `127.0.0.1:8787`. `--demo-seed` exists only in a development build (`--features demo-seed`) and fills the server with sample data for trying the screens; leave it out for real data. Tests: `pnpm --dir web run test`; build: `pnpm --dir web run build` (writes `web/dist`).

## What works today

The screens above exist and talk to the server's API. Data comes from whatever the server holds; a freshly started server without `--demo-seed` shows empty states.

## Related

- [`web/packages`](../../packages/): the shared packages it uses.
- [`programs/grdr-server`](../../../programs/grdr-server/): serves it.
- [`apps/operator`](../operator/): the separate Operator app.
