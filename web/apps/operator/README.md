# operator

The Operator app: the web interface for the people who run a Guardrails deployment, kept apart from the Console that the security team uses. It is served on its own address and port, and uses its own token.

## Who uses it

Operators and platform administrators.

## Screens

Overview (isolation status, trust keys and a summary of the control audit), Health (daemon liveness, storage mode and delivery targets), Settings (identity federation, SCIM provisioning (automatic user setup from your identity provider), outbound mail and verification keys), Upgrades (staged configuration revisions, diffs, rollback and a compatibility preflight), Organisations, Keys, Backups (delivery circuit breakers and backup or restore drills) and Audit (a tamper-evident log with OCSF (an open security event schema) and JSONL export). The routes are in [`contracts/interface/routes.toml`](../../../contracts/interface/routes.toml) and the views in `src/`.

## Use it

```sh
pnpm --dir web install --frozen-lockfile
cargo run -p grdr-server -- --operator-bind 127.0.0.1:8788 --data-dir ./grdr-data
pnpm --dir web run dev:operator
```

Open `http://localhost:5174`. The dev server forwards API calls to `127.0.0.1:8788`. In production `grdr-server` serves the built app (`web/dist-operator`) on `--operator-bind`.

## Live updates

The top bar shows Live or Reconnecting. The Operator console follows the Operator plane's own update stream, reconnects on its own and refreshes the screens when configuration, preflight, breaker or drill state changes.

## Related

- [`apps/console`](../console/): the customer-facing app.
- [`programs/grdr-server`](../../../programs/grdr-server/): the Operator plane it talks to.
