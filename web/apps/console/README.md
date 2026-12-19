# console

The Guardrails Console: the web app where a security team sees which agents run on their devices, what they did, what was blocked, and where they change rules and answer approvals.

## Who uses it

Security and IT teams (through the browser), and contributors who change it.

## Screens

The routes, the rail, each area's page row, the settings navigation, breadcrumbs and browser tab titles all come from [`contracts/interface/routes.toml`](../../../contracts/interface/routes.toml) through the generated `@grdr/i18n` route tree. The rail groups areas into Monitor (Home, Activity, Respond), Control (Protect, Inventory, Coverage), Administer (Settings) and Provider (Workbench). Today the console shows Activity's Sessions; Respond's Approvals, Review queue, Findings, Incidents and Kill switch; Protect's Rules, Browser and Test a rule; Inventory's Devices (with Add devices), Agents, MCP servers, Skills and Users; Coverage; and Settings' Privacy and Frameworks, plus Setup and the decision explanation (`/why/<receipt>`). Pages are in `src/pages/`; `src/router.tsx` maps each route id to its screen, so a route the registry renders on the web without a screen fails the type check.

## Use it

```sh
pnpm --dir web install --frozen-lockfile
cargo run -p grdr-server --features demo-seed -- --bind 127.0.0.1:8787 --demo-seed --data-dir ./grdr-data
pnpm --dir web run dev
```

Open `http://localhost:5173`. The dev server forwards API calls to `127.0.0.1:8787`. `--demo-seed` exists only in a development build (`--features demo-seed`) and fills the server with sample data for trying the screens; leave it out for real data. Tests: `pnpm --dir web run test`; build: `pnpm --dir web run build` (writes `web/dist`).

## What works today

The screens above exist and talk to the server's API. Data comes from whatever the server holds; a freshly started server without `--demo-seed` shows empty states.

## Live updates

The console refreshes itself while you watch. The navigation rail (and the top bar on a narrow screen) shows Live, or Reconnecting with the time of the last change received. A dropped connection reopens on its own with a growing delay, asks the server for what it missed and refreshes only the screens those changes affect; when the server cannot replay it, everything is refetched. The delays come from `server.live_stream` in `contracts/limits.toml`.

## Related

- [`web/packages`](../../packages/): the shared packages it uses.
- [`programs/grdr-server`](../../../programs/grdr-server/): serves it.
- [`apps/operator`](../operator/): the separate Operator app.
