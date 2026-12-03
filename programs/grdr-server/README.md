# grdr-server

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
- Registers endpoint keys using expiring, usage-limited deployment keys. Check-ins and uploads prove possession of the registered device key.
- Publishes reviewed policy packs to endpoints and signs decision receipts when it creates them. On startup, the server checks stored signatures, sets aside records it cannot verify, and reports a Finding. Policy edits that weaken protections go through a PolicyChange approval.
- Console and Operator tokens must be different. On a loopback address a missing token is generated at start-up; on any other address the server refuses to start without one.

## Device enrollment and reporting

Create a deployment key in the organisation's Console or through `CreateDeploymentKey`. Give the device the enrollment secret through its private uplink configuration. The server stores a digest and shows the secret only when it creates the key. The optional server startup enrollment secret registers a single-use key with the configured enrollment lifetime.

Use the tenant API's HTTPS origin for `EnrolDevice`, `DeviceCheckin`, and `IngestBatch`. If TLS terminates at a reverse proxy, preserve the public Host header and request path. Enrollment spends one use and registers the device public key. Device requests use [HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html) with the device's short-lived transport certificate and a fresh nonce. The server checks every uploaded receipt against that device's registered key. A device receives only active grants that name its ID.

Use `RotateDeviceKey` with signatures from the current and replacement device keys. To recover a device that lost its key, revoke it with `RevokeDevice`, then authorize a specific replacement key with `AllowDeviceReenrolment` before enrolling it again. Revoke a deployment key to stop further enrollments. Revoke an enrolled device to stop its reports. A Console administrator manages these operations on the tenant API origin.

Review device enrollment, credential changes, and refused reports in the organisation's Console audit log. Use the Console API origin to list or export those records.

## Limits

- `--demo-seed` is for trying the product; do not use it on a real deployment.
- Run `grdr server preflight` before a production start (see [`grdr`](../grdr/)).

## Related

- [`web/`](../../web/): the Console and Operator apps it serves.
- [`grdr-uplink`](../grdr-uplink/): how endpoints reach it.
