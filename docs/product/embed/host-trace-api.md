---
id: host-trace-api
type: how-to
personas:
  - extender
shapes:
  - embed
covers:
  - activity-api
  - trace-viewer
  - service-accounts
owner_squad: interfaces
stability: experimental
title: Read agent traces from a host product
---

# Read agent traces from a host product

A product that embeds Guardrails can read an organisation's agent traces with its own credential, and can show the Guardrails trace viewer inside its own pages with its own branding. This page covers the credential, the paged API and the viewer. It follows [embedding, OEM and white-label](../../design/26-embedding-oem-and-white-label.md): the on-device telemetry kit is output only, and server-side session and trace inspection goes through the API described here.

The API is `grdr.api.activity.v1alpha1`. Its stability class is `experimental` in [`contracts/surfaces.toml`](../../../contracts/surfaces.toml), so a field can change in any release until the package is promoted. Pin the server version you build against.

## 1. Create a host credential

A host credential is a service account that holds the built-in `trace-reader` role. The role holds one permission, `session.metadata.read`. It cannot write anything, and it reads no content.

An owner of the organisation creates it once:

```sh
curl -sS https://grdr.example.com/grdr.api.tenancy.v1alpha1.ServiceAccountService/CreateServiceAccount \
  -H "Authorization: Bearer $OWNER_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Connect-Protocol-Version: 1" \
  -d '{"name": "partner product traces", "roles": ["trace-reader"]}'
```

The answer holds the token once (`grdr_sk_` followed by random characters); only a digest is kept. Store it in the host's secret store. To replace it call `RotateServiceAccountToken`; the old token stops working at once. `DeleteServiceAccount` ends the credential.

What the credential can and cannot do:

| Request | Result |
| --- | --- |
| `ListSessions`, `GetSession`, `GetSessionSummary`, `ListSessionEvents`, `SearchEvents`, `AggregateEvents` | Allowed, for the credential's own organisation only. Another organisation's session answers as not found. |
| Any change (saved views, rules, accounts, roles) | Refused with 403 |
| `GetEvent` with `include_content: true` | Refused with `GRDR-ACTIVITY-0010`; content needs a content grant, which a host credential does not hold |

Every sensitive read (`GetSession`, `GetSessionSummary`, `ListSessionEvents`, `GetEvent`) writes an `audit.access` entry whose actor is the credential's account id. The organisation reads them in the audit log, so each host credential has its own trail.

## 2. Read traces in pages

All calls are Connect POST requests with a JSON body and the bearer token. The messages and cursors are the ones the console uses; there is one definition.

| Need | Call | Paging |
| --- | --- | --- |
| Sessions | `SessionService/ListSessions` | `page_size`, `page_token` from `pageInfo.nextPageToken`; `filter` and `order_by` follow the AIP rules the console uses |
| A session's events | `ActivityService/ListSessionEvents` | `before` and `after` cursors; start at an event, a turn or a time with `direction` |
| A session's header, turns and markers | `ActivityService/GetSessionSummary` | one response, bounded by the server |
| A histogram | `ActivityService/AggregateEvents` | `auto_buckets` or `interval_seconds`, `group_by` |
| Search | `ActivityService/SearchEvents` | `lens` filter, paged |

Page through sessions:

```sh
curl -sS https://grdr.example.com/grdr.api.activity.v1alpha1.SessionService/ListSessions \
  -H "Authorization: Bearer $HOST_TOKEN" -H "Content-Type: application/json" \
  -H "Connect-Protocol-Version: 1" \
  -d '{"page_size": 25, "order_by": "last_activity desc"}'
```

Send `pageInfo.nextPageToken` back as `page_token` for the next page. A token belongs to the filter and order it came from.

## 3. Show the viewer in a page

`@grdr/kit` exports `TraceViewer`. It has no router and no console code: it takes a `TraceSource` (the interface is in `@grdr/kit`, two calls) and renders the session list and the selected session's trace. `@grdr/api` builds the source from the server's address and a token provider.

```tsx
import { createTraceSource } from "@grdr/api";
import { TraceViewer } from "@grdr/kit";
import { GrdrThemeProvider } from "@grdr/ui";

const source = createTraceSource({
  baseUrl: "https://grdr.example.com",
  getToken: () => fetchTraceToken(),
});

export function Traces() {
  return (
    <GrdrThemeProvider brand={brand.tokens}>
      <TraceViewer source={source} />
    </GrdrThemeProvider>
  );
}
```

- `getToken` runs on every request, so the host can rotate the credential without remounting. Keep the token on the host's own server where you can: a token in a browser page is readable by anyone who can open that page. Give a browser a short-lived token your server mints (create an account with a short `ttl_days`) or proxy the calls through your server with `baseUrl` pointing at the proxy.
- `onOpenEntity` receives the agent, device, user, rule or skill a person selects, so the host decides where it leads. Without it the entities are shown as plain labels.
- The viewer pages sessions with `pageSize` (default 25) and loads the selected session whole through `GetSession`.

### Brand

`brand` is the `[tokens]` table of the brand manifest (`grdr.brand.v1alpha1`): `accent`, `accent_dark`, `surface_light`, `surface_dark` and `font_sans`. Parse the manifest your build already ships and pass that table. Everything inside the provider takes the accent, surfaces and font; spacing and the Verdict and Mode colours stay fixed so a Block never looks like an Allow.

## 4. Check it

- A credential lists and pages only its own organisation, cannot write and cannot read content: tests `a_host_credential_*` in `programs/grdr-server/src/rpc/host_trace_tests.rs`.
- The viewer renders in a bare Vite page with a custom brand and pulls in no console code: `web/tests/trace-viewer.test.tsx`.
