# console

The Guardrails Console: the web app where a security team sees which agents run on their devices, what they did, what was blocked, and where they change rules and answer approvals.

## Who uses it

Security and IT teams (through the browser), and contributors who change it.

## Screens

The routes, the rail, each area's page row, the settings navigation, breadcrumbs and browser tab titles all come from [`contracts/interface/routes.toml`](../../../contracts/interface/routes.toml) through the generated `@grdr/i18n` route tree. The rail groups areas into Monitor (Home, Activity, Respond), Control (Protect, Inventory, Coverage), Administer (Settings) and Provider (Workbench). Today the console shows Activity's Sessions; Respond's Approvals, Review queue, Findings, Incidents and Kill switch; Protect's Rules, Browser and Test a rule; Inventory's Devices (with Add devices), Agents, MCP servers, Skills and Users; Coverage; and Settings' Privacy and Frameworks, plus Setup and the decision explanation (`/why/<receipt>`). A sensor coverage gap Finding from a device shows its condition, the reason and what to check in the active language, in Home and in Respond's Findings. Respond's Findings page can suppress a rule for one finding and lists, renews and removes suppressions; Protect's Rules page shows each rule threshold against its pack default and changes it for the organisation, a group or a device. Pages are in `src/pages/`; `src/router.tsx` maps each route id to its screen, so a route the registry renders on the web without a screen fails the type check.

The inventory pages take every total and filter from the server: the summary tiles read `GetInventorySummary` (counted over the whole organisation, not the machines loaded in the browser), and the risk signal, kind and scope choices are sent as AIP-160 filters so each page holds full rows and a correct total.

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

## Approving protected changes

Changes that widen access, weaken a rule or switch the privacy mode ask you to prove you are present. In a browser session the console signs the server's single-use step-up challenge with your passkey and sends the proof with that one request; no shared secret is involved. Register your first passkey under **Approval passkeys** on the privacy settings screen. Adding another passkey or removing one asks an existing passkey to sign first. A session that signs in with an API token uses `grdrctl --step-up` with its approval key instead.

## Related

- [`web/packages`](../../packages/): the shared packages it uses.
- [`programs/grdr-server`](../../../programs/grdr-server/): serves it.
- [`apps/operator`](../operator/): the separate Operator app.
