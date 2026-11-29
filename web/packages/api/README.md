# api

`@grdr/api`: the typed client the web apps use to talk to `grdr-server`.

## What it does

- Sends Connect requests (HTTP with JSON) to the server's services, with one function per call that the apps need (`client.ts`, `client-surfaces.ts`, `connect.ts`).
- Turns each JSON reply into a typed object with safe defaults, so a screen never reads a missing field (`normalize*.ts`).
- Exports the types for devices, agents, Model Context Protocol (MCP) servers, sessions, findings, rules, packs, approvals, receipts, users and the other things the apps show (`types*.ts`).

The message definitions it follows are in [`contracts/proto`](../../../contracts/proto/).

## Use it

An app imports from `@grdr/api`. The package has no build step of its own.

```sh
pnpm --dir web run typecheck
```

## Related

- [`programs/grdr-server`](../../../programs/grdr-server/): the other end.
