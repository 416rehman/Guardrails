# api

`@grdr/api`: the typed client the web apps use to talk to `grdr-server`.

## What it does

- Sends Connect requests (HTTP with JSON) to the server's services, with one function per call that the apps need (`client.ts`, `client-surfaces.ts`, `connect.ts`).
- Turns each JSON reply into a typed object with safe defaults, so a screen never reads a missing field (`normalize*.ts`).
- Exports the types for devices, agents, Model Context Protocol (MCP) servers, sessions, findings, rules, packs, approvals, receipts, users and the other things the apps show (`types*.ts`).
- Reads traces for a host product: `createTraceSource` takes the server's address and a token provider and returns the source the kit's `TraceViewer` reads (`trace-source.ts`; [guide](../../../docs/product/embed/host-trace-api.md)). It never touches the console's token or session.
- Runs the Activity Lens in the browser: the worker client over `grdr-ui-model`'s WebAssembly build (`lens/`), the history rules for Activity changes (typing, `j` and `k` and inspector tabs replace; committed changes push) and the cache key that carries the canonical Lens string.

The message definitions it follows are in [`contracts/proto`](../../../contracts/proto/).

## Use it

An app imports from `@grdr/api`. The package has no build step of its own.

```sh
pnpm --dir web run typecheck
```

## Related

- [`programs/grdr-server`](../../../programs/grdr-server/): the other end.
