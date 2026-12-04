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

Open the single-use Console link printed at startup. By default, it expires after two minutes and signs that browser into the local organisation, where you can view activity and propose policy changes. Restart the server if the link expires before you use it. Set `--web-dir` to the built Console directory to load the web app. Without those assets, the sign-in page displays the authenticated overview. Omit `--demo-seed` for a real install.

For a network deployment, point `--browser-auth-file` at your sign-in configuration and use different HTTPS hostnames for the Console and Operator Plane. Keep the Operator listener on your management network. The two hostnames have independent sessions.

See [Browser sign-in](src/bff/README.md) for identity provider setup, the first Operator passkey and session management. Automation can use `--api-token`, `--operator-token` or separate principals configured in `--principals-file`.

For approvals that require step-up, register an Ed25519 `step_up_public_key` for the approver in the file named by `--principals-file` (`GRDR_PRINCIPALS_FILE`). Sign in as that principal, get a challenge from `POST /v1/step-up:challenge`, then send the signed proof with the operation. The challenge and proof bind to the exact request.

The launch link signs in on the server's own origin. See the [development launch command](../../README.md#2-start-grdr-server-connect-rpc--split-consoleoperator-hosts) for configuring other browser origins.

### Boot configuration

The server reads its boot settings from the file selected by `--config` or `GRDR_CONFIG`. Linux packages install `/etc/grdr-server/server.toml`. The container image ships `/etc/grdr/server.toml`, and Helm mounts the chart's file at that path. Compose uses the image's file and overrides the settings specific to its deployment profile. The file overrides the built-in defaults, environment variables override the file, and flags have the highest priority. An unknown key fails startup and `grdr server preflight` with `GRDR-CFG-0031`. Restart the service after editing its boot file.

```toml
[server]
profile = "embedded"                  # GRDR_SERVER_PROFILE, --profile: embedded, ha or distributed
data_dir = "/var/lib/grdr-server"     # GRDR_DATA_DIR, --data-dir; unset keeps state in memory

[server.api]
listen = "127.0.0.1:8787"             # GRDR_SERVER_BIND, --bind
web_dir = "/usr/share/grdr/web"       # GRDR_WEB_DIR, --web-dir

[server.operator]
listen = "127.0.0.1:44444"            # GRDR_OPERATOR_BIND, --operator-bind
web_dir = "/usr/share/grdr/operator-web"  # GRDR_OPERATOR_WEB_DIR, --operator-web-dir

[server.management]
listen = "0.0.0.0:9091"               # GRDR_MANAGEMENT_BIND, --management-bind; serves /livez and /readyz

[keys]
backend = "local"                     # GRDR_KEYS_BACKEND: local, kms or pkcs11

[tls]
ca_file = "/etc/grdr/certs/ca.crt"    # GRDR_TLS_CA_FILE; private CA bundle for server storage and preflight
```

Use a distinct value for each of `GRDR_API_TOKEN`, `GRDR_OPERATOR_TOKEN` and `GRDR_ENROLL_TOKEN`. Keep these values and `GRDR_POSTGRES_DSN` in the environment, or reference secret files with `server.api.token_file`, `server.operator.token_file`, `server.enroll_token_file`, `storage.database.dsn_file` and `storage.outbox.key_file`. See the full list of keys, defaults and environment overrides in [the boot settings contract](../../contracts/server-boot.toml).

On Unix, make secret files readable only by the owner or the server's service group, for example with mode `0600` or `0440`. Keep boot settings and CA files writable only by their owners. On Windows, restrict access to the same accounts using file ACLs.

Use absolute paths for files and directories read by a service. Run `grdr server preflight --config /etc/grdr-server/server.toml` with the service's boot environment before restarting a Linux package installation. For a private CA, set `tls.ca_file` for preflight and the server's PostgreSQL and NATS connections. PostgreSQL uses its own `sslrootcert` when the connection URI specifies one. For an authenticated NATS cluster, set `storage.bus.credentials_file` to the path of its `.creds` file.

Terminate inbound TLS at your ingress or reverse proxy. The server accepts the local Keys backend and rejects settings that require a native TLS listener, client-certificate verification or an external Keys backend.

The S3 endpoint, bucket, region and path-style settings drive preflight checks. The running server uses the configured local object store directory.

The server also accepts `--memory`, `--demo-seed`, `--cors-origins`, `--operator-cors-origins` and `--max-body-bytes`.

For containers and Kubernetes see [`deploy/`](../../deploy/).

## Token issuer and workload trust

Set `server.public_url` in the boot file to the externally visible HTTPS origin of the Console, such as `https://grdr.example.internal`. Override it with `GRDR_PUBLIC_URL` or `--public-url`. Discovery, the signing-key URL, and the default token audience use this address. An embedded server on loopback uses its bound HTTP address when the setting is absent. The `ha` and `distributed` profiles always require an explicit address.

In Console **Settings**, organisation administrators can register and remove workload identity issuers. Each organisation starts with an empty list. For an online issuer, enter its exact HTTPS issuer URL to use OIDC discovery. The server refreshes signing keys after the configured cache lifetime and checks outbound destinations. For an offline or private-network issuer, import its public JWKS JSON file and replace it when keys rotate.

Deployments upgrading from an earlier beta must register external issuers again. Previously stored signing keys were not associated with individual issuers.

The defaults for device authorisation, signing-key cache lifetime, workload issuers per organisation, and snapshot size live in `contracts/limits.toml`. To override them at startup, pass a copy of that contract with the desired values via `--federation-limits-file` or `GRDR_FEDERATION_LIMITS_FILE`.

## Organisations

At first start, the server saves a generated organisation ID. Set `--organisation-name` or `GRDR_ORGANISATION_NAME` to name the organisation. If you omit the name on a standalone machine, the server uses its host name. Embedded storage holds one organisation.

With PostgreSQL, run the database migrations with the schema owner and configure `--operator-postgres-dsn` or `GRDR_OPERATOR_POSTGRES_DSN` for the organisation directory. Grant that role `SELECT`, `INSERT` and `UPDATE` on `organisation`. Give the Console database role access to its application tables. Use separate low-privilege roles for the two connections. In Helm, set the directory connection string using `storage.database.operatorUrlKey` in the database Secret.

Use `grdr.operator.v1alpha1.OrganisationService` on the Operator listener to create, list, inspect or suspend organisations. The bootstrap Console and enrolment credentials are bound to the first organisation. To give another organisation access, list its generated ID as `tenant` on a Console principal in `--principals-file`. When an organisation is suspended, its Console changes and new enrolments are refused. Sensors continue to enforce cached policy.

For endpoints in an additional organisation, configure a dedicated principal with that organisation's `tenant`, `device:checkin` and `ingest:write` scopes, and the SHA-256 digest of its enrolment token. Open the Console as that organisation to initialise its storage. Use the `deployment_id` and `pinned_key` from the server's fleet trust log entry for that organisation, and supply the enrolment token to the endpoint. The same server URL serves all organisations. If the endpoint also sends a bearer credential, both credentials must belong to the same organisation.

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

Set `storage.outbox.key_file` (or `GRDR_OUTBOX_KEY_FILE`) to a private file containing a randomly generated 32-byte key. Provision
the same key on every replica and retain it across restarts and restores. The server encrypts
delivery endpoint URLs, queued payloads, and dead letters before saving them to PostgreSQL.
Replicas share the same webhook signing identity. Use the `Outbox webhook verification key` from
the startup log to configure receivers. Alert links default to `server.public_url` when it uses `https://`, and `--console-url` or `GRDR_CONSOLE_URL` can override that address.

Before starting an HA or Distributed server, run `grdr server migrate --schema` with
`GRDR_SCHEMA_POSTGRES_DSN` set for the migration owner, or pipe the migration DSN into
`grdr-server --postgres-migration-dsn-stdin` (`--config /etc/grdr/server.toml` or
`GRDR_POSTGRES_DSN` for the serving role) from a secret manager. Use `sslmode=verify-full` for
both roles on the same database and default schema. Give the serving role schema usage,
`USAGE` and `SELECT` on sequences (`grdr_job_fence`),
`SELECT`, `INSERT`, `UPDATE` and `DELETE` on application tables, and read access to
`schema_migrations`. Give it only `SELECT` and `INSERT` on `grdr_delivery_key`.
Start the server with that role's DSN (`GRDR_POSTGRES_DSN`). The role must have no ownership,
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
