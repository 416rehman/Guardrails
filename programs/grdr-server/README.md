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

## Organisations

At first start, the server saves a generated organisation ID. Set `--organisation-name` or `GRDR_ORGANISATION_NAME` to name the organisation. If you omit the name on a standalone machine, the server uses its host name. Embedded storage holds one organisation.

With PostgreSQL, run the database migrations with the schema owner and configure `--operator-postgres-dsn` or `GRDR_OPERATOR_POSTGRES_DSN` for the organisation directory. Grant that role `SELECT`, `INSERT` and `UPDATE` on `organisation`. Give the Console database role access to its application tables. Use separate low-privilege roles for the two connections. In Helm, set the directory connection string using `storage.database.operatorUrlKey` in the database Secret.

Use `grdr.operator.v1alpha1.OrganisationService` on the Operator listener to create, list, inspect or suspend organisations. The bootstrap Console and enrolment credentials are bound to the first organisation. To give another organisation access, list its generated ID as `tenant` on a Console principal in `--principals-file`. When an organisation is suspended, its Console changes and new enrolments are refused. Sensors continue to enforce cached policy.

For endpoints in an additional organisation, configure a dedicated principal with that organisation's `tenant`, `device:checkin` and `ingest:write` scopes, and the SHA-256 digest of its enrolment token. Open the Console as that organisation to initialise its storage. Use the `deployment_id` and `pinned_key` from the server's fleet trust log entry for that organisation, and supply the enrolment token to the endpoint. The same server URL serves all organisations. If the endpoint also sends a bearer credential, both credentials must belong to the same organisation.

## What it does

- Serves the typed API that the Console calls (overview, inventory, verdicts, policy, sessions, response, tenancy and surfaces) and a separate Operator API on its own port.
- Storage profiles: `embedded` (SQLite and local files), `ha` (PostgreSQL 18 and an object store) and `distributed` (PostgreSQL, NATS JetStream (a message-queue system) and an object store). See [Server profiles](../../docs/product/operate/server-profiles.md).
- Sends exports and notifications through a durable outbox.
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
