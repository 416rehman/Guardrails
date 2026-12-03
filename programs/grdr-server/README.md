# grdr-server

## Policy rule history

Open **Rule history** on a rule in Protect to see its changes and the signed-in
principal who made them. Changes show the previous and resulting rule, including
the matcher and Mode. Entries include the signed pack revision digest and, when
applicable, the approver and source reference. The digest identifies the
canonical policy content covered by the pack signature.

Use `ListAuditEvents` with `target = "RULE_ID"` to look up a rule by ID, including
after deletion. Add a `kind` filter to narrow the result. The audit JSONL and OCSF
exports include the same change details.

The Guardrails server. It serves the web Console for your organisation and a separate Operator interface for whoever runs the deployment, and stores the events, findings, policies and users behind them.

## Who uses it

Security teams (through the Console) and the operators who run it (through the Operator plane).

## Use it

Build the web apps once, then start a local server with sample data:

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web run build
cargo run -p grdr-server -- \
  --bind 127.0.0.1:8787 --operator-bind 127.0.0.1:8788 \
  --web-dir web/dist --operator-web-dir web/dist-operator \
  --data-dir ./grdr-data --demo-seed
```

Open `http://127.0.0.1:8787/` for the Console and `http://127.0.0.1:8788/` for the Operator plane. `--demo-seed` fills the store with sample devices and sessions; leave it out for a real install.

Main options (each also reads an environment variable): `--bind` (`GRDR_SERVER_BIND`, default `127.0.0.1:8787`), `--operator-bind` (`GRDR_OPERATOR_BIND`, default `127.0.0.1:8788`), `--data-dir`, `--profile` (`embedded`, `ha` or `distributed`), `--postgres-dsn`, `--nats-url`, `--object-store-dir`, `--memory`, `--api-token`, `--operator-token`, `--step-up-token`, `--enroll-token`, `--cors-origins`, `--max-body-bytes`.

For containers and Kubernetes see [`deploy/`](../../deploy/).

## What it does

- Serves the typed API that the Console calls (overview, inventory, verdicts, policy, sessions, response, tenancy and surfaces) and a separate Operator API on its own port.
- Storage profiles: `embedded` (SQLite and local files), `ha` (PostgreSQL 18 and an object store) and `distributed` (PostgreSQL, NATS JetStream (a message-queue system) and an object store). See [Server profiles](../../docs/product/operate/server-profiles.md).
- Sends exports and notifications through a durable outbox.
- Identity federation endpoints: OpenID Connect (OIDC) signing keys, OAuth 2.0 token exchange, SCIM v2 (the standard for provisioning users and agents from an identity provider) and Shared Signals events.
- Enrolls devices with an enrolment token.
- Console and Operator tokens must be different. On a loopback address a missing token is generated at start-up; on any other address the server refuses to start without one.

## Limits

- `--demo-seed` is for trying the product; do not use it on a real deployment.
- Run `grdr server preflight` before a production start (see [`grdr`](../grdr/)).

## Related

- [`web/`](../../web/): the Console and Operator apps it serves.
- [`grdr-uplink`](../grdr-uplink/): how endpoints reach it.
