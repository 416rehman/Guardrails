# grdr-server

The Guardrails server. It serves the web Console for your organisation and a separate Operator interface for whoever runs the deployment, and stores the events, findings, policies and users behind them.

## Who uses it

Security teams (through the Console) and the operators who run it (through the Operator plane).

## Use it

Set up a server with a private certificate authority. Use the Console origin that endpoints will reach.

```sh
grdr server init --tls private-ca --data-dir ./grdr-data \
  --server-origin https://guardrails.example.com:8443
grdr-server --config ./grdr-data/server.toml
```

Setup writes three separate credentials and a private CA into the data directory. Send each machine a copy of the printed `enrol.toml` over a trusted channel. Run `grdr join https://guardrails.example.com:8443 --enrol-file ./enrol.toml` on the machine. The CLI verifies the connection and the enrolment credential before recording the Console origin and its trust anchors. Keep the CA signing key, HTTPS private keys, Console token and Operator token under the server account.

The DEB and RPM server packages include the setup CLI. Run it as the service account before starting `grdr-server.service`.

```sh
sudo -u grdr-server /usr/libexec/grdr-server/grdr server init --tls private-ca \
  --config /etc/grdr-server/server.toml --data-dir /var/lib/grdr-server \
  --server-origin https://guardrails.example.com:8443
sudo systemctl start grdr-server.service
```

To use your own certificates, select `--tls mounted` and pass `--cert-file`, `--key-file`, `--operator-cert-file` and `--operator-key-file` at setup. Use the leaf followed by any intermediate certificates in each certificate file. Give `--ca-file` when endpoints need a private trust anchor. Setup checks the Console certificate against that anchor and the Console origin. The Operator Plane defaults to `https://localhost:44444`. Use `--operator-host` if its certificate covers a different name, and `--operator-client-ca-file` to require Operator client certificates.

Both secure listeners use TLS 1.3. The server reads PEM files from `[server.tls]` and `[operator.tls]` in `server.toml`. Supply `cert_file` and `key_file` together for each listener. The Console certificate must cover the hostname in `server.public_url`. The Operator certificate must cover `operator.host` when configured. Replace both files to renew a certificate. Existing connections stay open, and new connections switch after the replacement passes validation. Restart to apply changes to the Operator client CA. Without TLS files, HTTP is available for local development on loopback addresses only.

When starting an embedded development server with loopback HTTP and no configured Console credential, open the single-use Console link printed at startup. The link expires after two minutes by default. Set `--web-dir` to the built Console directory to load the web app. Configured Console and Operator credentials work only on their respective listeners. For approvals that require step-up, register the approver's Ed25519 `step_up_public_key` in `--principals-file`.

For containers and Kubernetes see [`deploy/`](../../deploy/).

## Token issuer and workload trust

Set `server.public_url` in `server.toml`, `--public-url`, or `GRDR_PUBLIC_URL` to the externally visible HTTPS origin of the Console, such as `https://grdr.example.internal`. Setup writes this setting from `--server-origin`. Discovery, the signing-key URL, and the default token audience use this address. An embedded server with loopback HTTP uses its bound HTTP address when the setting is absent. HTTPS listeners and the `ha` and `distributed` profiles require an explicit address.

In Console **Settings**, organisation administrators can register and remove workload identity issuers. Each organisation starts with an empty list. For an online issuer, enter its exact HTTPS issuer URL to use OIDC discovery. The server refreshes signing keys after the configured cache lifetime and checks outbound destinations. For an offline or private-network issuer, import its public JWKS JSON file and replace it when keys rotate.

Deployments upgrading from an earlier beta must register external issuers again. Previously stored signing keys were not associated with individual issuers.

The defaults for device authorisation, signing-key cache lifetime, workload issuers per organisation, and snapshot size live in `contracts/limits.toml`. To override them at startup, pass a copy of that contract with the desired values via `--federation-limits-file` or `GRDR_FEDERATION_LIMITS_FILE`.

## What it does

- Serves the typed API that the Console calls (overview, inventory, verdicts, policy, sessions, response, tenancy and surfaces) and a separate Operator API on its own port.
- Storage profiles: `embedded` (SQLite and local files), `ha` (PostgreSQL 18 and an object store) and `distributed` (PostgreSQL, NATS JetStream (a message-queue system) and an object store). See [Server profiles](../../docs/product/operate/server-profiles.md).
- On Embedded servers, sends subscribed Findings, Ask escalations, decisions, and audit records through the local outbox. See [Configure an integration destination](../../docs/extending/adding-an-integration-destination.md).
- Identity federation endpoints: OpenID Connect (OIDC) signing keys, OAuth 2.0 token exchange, SCIM v2 (the standard for provisioning users and agents from an identity provider) and Shared Signals events.
- Enrolls devices with an enrolment token.
- Publishes reviewed policy packs to endpoints and signs decision receipts when it creates them. On startup, the server checks stored signatures, sets aside records it cannot verify, and reports a Finding. Policy edits that weaken protections go through a PolicyChange approval.
- Console and Operator credentials must be distinct. A network listener requires a configured credential for its own realm.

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
