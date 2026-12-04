# grdr-server

The Guardrails server. It serves the web Console for your organisation and a separate Operator interface for whoever runs the deployment, and stores the events, findings, policies and users behind them.

## Who uses it

Security teams (through the Console) and the operators who run it (through the Operator plane).

## Use it

Build the web apps once, then start a local server with sample data.

```sh
pnpm --dir web install --frozen-lockfile
pnpm --dir web run build
cargo run -p grdr-server -- \
  --bind 127.0.0.1:8787 --operator-bind 127.0.0.1:8788 \
  --web-dir web/dist --operator-web-dir web/dist-operator \
  --data-dir ./grdr-data --demo-seed
```

Open the single-use Console link printed at startup. By default, it expires after two minutes and signs that browser tab into the local organisation, where you can view activity and propose policy changes. Restart the server if the link expires before you use it. Set `--web-dir` to the built Console directory to load the web app. Without those assets, the sign-in page displays the authenticated overview. Omit `--demo-seed` for a real install.

To sign into the Operator plane at `http://127.0.0.1:8788/`, configure its own credential with `GRDR_OPERATOR_TOKEN` or an Operator principal in `GRDR_PRINCIPALS_FILE`. Configure Console credentials for multi-tenant or network deployments.

For approvals that require step-up, register an Ed25519 `step_up_public_key` for the approver in the file named by `--principals-file` (`GRDR_PRINCIPALS_FILE`). Sign in as that principal, get a challenge from `POST /v1/step-up:challenge`, then send the signed proof with the operation. The challenge and proof bind to the exact request.

Main options include `--bind`, `--operator-bind`, `--data-dir`, `--profile` (`embedded`, `ha` or `distributed`), `--postgres-dsn`, `--nats-url`, `--object-store-dir`, `--memory`, `--api-token`, `--operator-token`, `--principals-file`, `--enroll-token`, `--cors-origins`, `--operator-cors-origins` and `--max-body-bytes`. Run `grdr-server --help` for their environment variables.

The launch link signs in on the server's own origin. See the [development launch command](../../README.md#2-start-grdr-server-connect-rpc--split-consoleoperator-hosts) for configuring other browser origins.

For containers and Kubernetes see [`deploy/`](../../deploy/).

## Token issuer and workload trust

Set `--public-url` or `GRDR_PUBLIC_URL` to the externally visible HTTPS origin of the Console, such as `https://grdr.example.internal`. Discovery, the signing-key URL, and the default token audience use this address. An embedded server on loopback uses its bound HTTP address when the setting is absent. The `ha` and `distributed` profiles always require an explicit address.

In Console **Settings**, organisation administrators can register and remove workload identity issuers. Each organisation starts with an empty list. For an online issuer, enter its exact HTTPS issuer URL to use OIDC discovery. The server refreshes signing keys after the configured cache lifetime and checks outbound destinations. For an offline or private-network issuer, import its public JWKS JSON file and replace it when keys rotate.

Deployments upgrading from an earlier beta must register external issuers again. Previously stored signing keys were not associated with individual issuers.

The defaults for device authorisation, signing-key cache lifetime, workload issuers per organisation, and snapshot size live in `contracts/limits.toml`. To override them at startup, pass a copy of that contract with the desired values via `--federation-limits-file` or `GRDR_FEDERATION_LIMITS_FILE`.

## What it does

- Serves the typed API that the Console calls (overview, inventory, verdicts, policy, sessions, response, tenancy and surfaces) and a separate Operator API on its own port.
- Storage profiles: `embedded` (SQLite and local files), `ha` (PostgreSQL 18 and an object store) and `distributed` (PostgreSQL, NATS JetStream (a message-queue system) and an object store). See [Server profiles](../../docs/product/operate/server-profiles.md).
- On Embedded servers, sends subscribed Findings, Ask escalations, decisions, and audit records through the local outbox. See [Configure an integration destination](../../docs/extending/adding-an-integration-destination.md).
- Identity federation endpoints: OpenID Connect (OIDC) signing keys, OAuth 2.0 token exchange, SCIM v2 (the standard for provisioning users and agents from an identity provider) and Shared Signals events.
- Registers endpoint keys using expiring, usage-limited deployment keys. Check-ins and uploads prove possession of the registered device key.
- Publishes reviewed policy packs to endpoints and signs decision receipts when it creates them. On startup, the server checks stored signatures, sets aside records it cannot verify, and reports a Finding. Policy edits that weaken protections go through a PolicyChange approval.
- Console and Operator credentials must be distinct. A network listener requires a configured credential for its own realm.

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

## Delivery queue

HA and Distributed servers share a PostgreSQL delivery queue. A healthy replica takes over pending
deliveries after a failed replica's lease expires. Provide each replica with the credentials
referenced by the shared destination settings. Webhook receivers can use the `webhook-id` header to
deduplicate retries if a server stops before it records the acknowledgement.

Set `GRDR_OUTBOX_KEY_FILE` to a private file containing a randomly generated 32-byte key. Provision
the same key on every replica and retain it across restarts and restores. The server encrypts
delivery endpoint URLs, queued payloads, and dead letters before saving them to PostgreSQL.
Replicas share the same webhook signing identity. Use the `Outbox webhook verification key` from
the startup log to configure receivers.

Before starting an HA or Distributed server, run `grdr-server --migrate-postgres --bind 127.0.0.1:8787 --operator-bind 127.0.0.1:8788`
in a separate process with `GRDR_POSTGRES_DSN` set for the PostgreSQL schema owner and
`sslmode=verify-full`. This command
exits after applying migrations. Give the serving role schema and sequence usage,
`SELECT`, `INSERT`, `UPDATE` and `DELETE` on application tables, and read access to
`schema_migrations`. Give it only `SELECT` and `INSERT` on `grdr_delivery_key`.
Start the server with that role's DSN. The role must have no ownership,
`TRUNCATE` privilege or access to roles that can bypass row-level security.

Apply HA and Distributed destination declarations in a separate server invocation with
`--apply-outbox-config` and `GRDR_OUTBOX_DESTINATIONS_FILE` set. Use the shared server profile,
serving DSN, and outbox key for that invocation. It exits after applying the settings.
Serving replicas read the stored configuration. To stop sending to a destination, declare
it with `paused: true` and apply the file.

An embedded server with disk storage keeps its organisation's queue in SQLite. With memory storage, outbound
delivery starts only with `--ephemeral-outbox`. This flag acknowledges that a restart drops pending
deliveries. The health response includes the `grdr-outbox-mode` header.

For a Splunk Enterprise HEC token with indexer acknowledgement enabled, set `use_ack` to
`true` in the destination's `splunk_hec` settings. Delivery stays pending until the indexer
acknowledges the batch. An expired acknowledgement can cause the batch to be sent again with the
same deduplication keys.
