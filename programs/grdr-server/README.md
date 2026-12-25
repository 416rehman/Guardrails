# grdr-server

## Suppressions and rule thresholds

A suppression silences one rule for one case: a file, host, agent, group or device. It needs a
written reason and an expiry of at most 90 days, and a rule cannot be suppressed everywhere
(change its Mode instead). While it is active, a match records and counts but raises no Finding
and opens no Incident. Use `CreateSuppression`, `ListSuppressions`, `RenewSuppression` and
`DeleteSuppression`; each change is in the audit log. The Review queue's suppress decision creates
the same record, with a 30 day expiry.

A rule can declare thresholds, such as how many deletes in a minute. `ListRuleTunables` shows each
one against its pack default and `SetRuleTunable` changes it for the organisation, a group or a
device. A locked value cannot be loosened by a layer below it. Bounds come from
`[detect.tuning]` in `contracts/limits.toml`.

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

Set up a server with a private certificate authority. Use the Console origin that endpoints will reach.

```sh
grdr server init --tls private-ca --data-dir ./grdr-data \
  --server-origin https://guardrails.example.com:8443
grdr-server --config ./grdr-data/server.toml
```

The Console shows one setup checklist, declared in `contracts/interface/setup.toml`. A step is done only when a stored record shows it: a machine reported its inventory, the rules reached it, the install mode was confirmed and machines report running it, a hook fired, and a passkey is enrolled. Confirming the install mode sets the organisation's target and leaves every machine's record alone.

Setup writes three separate credentials and a private CA into the data directory, and an `enrol.toml` signed with the server's fleet key that names the server, its deployment ID, its CA and the enrolment key. Send each machine a copy over a trusted channel: the file is the machine's root of trust for the server, and its signature shows only that the copy is whole. Run `grdr join https://guardrails.example.com:8443 --enrol-file ./enrol.toml` on the machine. The CLI verifies the file's signature, the connection and the server's signed terms before the machine joins. Setup also prints the console certificate's fingerprint: without the file, `grdr join <server> --server-fingerprint sha256:<hex> --key-file <key>` pins that certificate key instead, and the service trusts the server by that key alone. Keep the CA signing key, HTTPS private keys, Console token and Operator token under the server account.

The DEB and RPM server packages include the setup CLI. Run it as the service account before starting `grdr-server.service`.

For a network deployment, point `--browser-auth-file` at your sign-in configuration and use different HTTPS hostnames for the Console and Operator Plane. Keep the Operator listener on your management network. The two hostnames have independent sessions. See [Browser sign-in](src/bff/README.md) for identity provider setup, the first Operator passkey and session management. Automation can use `--api-token`, `--operator-token` or separate principals configured in `--principals-file`. Each principal there names its `roles` from the [permission catalogue](../../contracts/access/README.md) and an optional `kind` (`service_account`, the default, or `agent_session`). To give automation a credential without editing a file or restarting, an owner creates a service account through `ServiceAccountService` instead; its token and roles are managed at run time and described in the [access catalogue](../../contracts/access/README.md). The `--api-token` holds every built-in Console role and the `--operator-token` every Operator role.

```sh
sudo -u grdr-server /usr/libexec/grdr-server/grdr server init --tls private-ca \
  --config /etc/grdr-server/server.toml --data-dir /var/lib/grdr-server \
  --server-origin https://guardrails.example.com:8443
sudo systemctl start grdr-server.service
```

To use your own certificates, select `--tls mounted` and pass `--cert-file`, `--key-file`, `--operator-cert-file` and `--operator-key-file` at setup. Use the leaf followed by any intermediate certificates in each certificate file. Give `--ca-file` when endpoints need a private trust anchor. Setup checks the Console certificate against that anchor and the Console origin. The Operator Plane defaults to `https://localhost:44444`. Use `--operator-host` if its certificate covers a different name, and `--operator-client-ca-file` to require Operator client certificates.

Both secure listeners use TLS 1.3. The server reads PEM files from `[tls]` in `server.toml` (`cert_file` / `key_file` for Console, and `operator_cert_file` / `operator_key_file` for Operator). Supply `cert_file` and `key_file` together for each listener. The Console certificate must cover the hostname in `server.public_url`. The Operator certificate must cover `server.operator.host` when configured. Replace both files to renew a certificate. Existing connections stay open, and new connections switch after the replacement passes validation; replacing `operator_client_ca_file` reloads the Operator client CA automatically after validation as well. Without TLS files, HTTP is available for local development on loopback addresses only.

When starting an embedded development server with loopback HTTP and no configured Console credential, open the single-use Console link printed at startup. The link expires after two minutes by default. Set `--web-dir` to the built Console directory to load the web app. Configured Console and Operator credentials work only on their respective listeners. For approvals that require step-up, register the approver's Ed25519 `step_up_public_key` in `--principals-file`. The launch link signs in on the server's own origin. See the [development launch command](../../README.md#2-start-grdr-server-connect-rpc--split-consoleoperator-hosts) for configuring other browser origins.

### Boot configuration

The server reads its boot settings from the file selected by `--config` or `GRDR_CONFIG`. Linux packages install `/etc/grdr-server/server.toml`. The container image ships `/etc/grdr/server.toml`, and Helm mounts the chart's file at that path. Compose uses the image's file and overrides the settings specific to its deployment profile. The file overrides the built-in defaults, environment variables override the file, and flags have the highest priority. An unknown key fails startup and `grdr server preflight` with `GRDR-CFG-0031`. Restart the service after editing its boot file.

```toml
[server]
profile = "embedded"                  # GRDR_SERVER_PROFILE, --profile: embedded, ha or distributed
data_dir = "/var/lib/grdr-server"     # GRDR_DATA_DIR, --data-dir; unset keeps state in memory

[server.api]
listen = "127.0.0.1:8787"             # GRDR_SERVER_BIND, --bind
web_dir = "/usr/share/grdr/web"       # GRDR_WEB_DIR, --web-dir
allowed_origins = ["https://docs.example.com"]  # GRDR_API_ALLOWED_ORIGINS (comma-separated), --allowed-origin (repeatable); empty by default

[server.operator]
listen = "127.0.0.1:44444"            # GRDR_OPERATOR_BIND, --operator-bind
web_dir = "/usr/share/grdr/operator-web"  # GRDR_OPERATOR_WEB_DIR, --operator-web-dir

[server.management]
listen = "0.0.0.0:9091"               # GRDR_MANAGEMENT_BIND, --management-bind; serves /livez and /readyz

[keys]
config_file = "/etc/grdr/keys.json"  # GRDR_KEYS_CONFIG_FILE; Keys back end settings, unset: a local root key in the state directory

[tls]
ca_file = "/etc/grdr/certs/ca.crt"    # GRDR_TLS_CA_FILE; private CA bundle for server storage and preflight
```

Use a distinct value for each of `GRDR_API_TOKEN`, `GRDR_OPERATOR_TOKEN` and `GRDR_ENROLL_TOKEN`. Keep these values, `GRDR_POSTGRES_DSN` and `GRDR_OPERATOR_POSTGRES_DSN` in the environment, or reference secret files with `server.api.token_file`, `server.operator.token_file`, `server.enroll_token_file`, `storage.database.dsn_file`, `storage.database.operator_dsn_file` and `storage.outbox.key_file`. See the full list of keys, defaults and environment overrides in [the boot settings contract](../../contracts/server-boot.toml).

On Unix, make secret files readable only by the owner or the server's service group, for example with mode `0600` or `0440`. Keep boot settings and CA files writable only by their owners. On Windows, restrict access to the same accounts using file ACLs.

Use absolute paths for files and directories read by a service. Run `grdr server preflight --config /etc/grdr-server/server.toml` with the service's boot environment before restarting a Linux package installation. For a private CA, set `tls.ca_file` for preflight and the server's PostgreSQL and NATS connections. PostgreSQL uses its own `sslrootcert` when the connection URI specifies one. For an authenticated NATS cluster, set `storage.bus.credentials_file` to the path of its `.creds` file.

Terminate external edge TLS at a reverse proxy or load balancer only on private/loopback hops; native TLS 1.3 listeners reject external Keys backends (`kms` / `pkcs11`) in this build, which accepts the `local` Keys backend.

A cluster keeps its lake in `storage.object_store.dir` or in the S3-compatible bucket named by `storage.object_store.endpoint`, `bucket`, `region`, `prefix`, `path_style` and `credentials_file` (see [Keep the lake in a bucket](../../docs/product/operate/server-profiles.md#keep-the-lake-in-a-bucket)); the two are alternatives. The server refuses to start on a bucket that fails the data-plane probe, and preflight runs the same probe with `--check-object-store-data`.

The server also accepts `--memory`, `--operator-cors-origins` and `--max-body-bytes` (`GRDR_MAX_BODY_BYTES`, the largest request body either API listener reads; `server.rest.max_body_bytes` in [`contracts/limits.toml`](../../contracts/limits.toml) when unset; a value below `server.rest.min_body_bytes` stops the server at startup).

### Browser clients of the API

List the web pages that may call the API from a browser in `server.api.allowed_origins`, for example an API playground or an internal tool. Those pages authenticate with an API token or a service-account token. The list is empty by default, and a page that is not on it gets no cross-origin access.

Write each entry as an exact origin, such as `https://docs.example.com` or `https://tools.example.com:8443`: no path, trailing slash, wildcard or credentials, and `https` unless the host is `localhost` or a loopback address. The server refuses to start on any other entry, including `*`, and `GRDR-BOOT-0002` names the entry and the form it expects.

A listed page can call with `Authorization: Bearer`. It can never use a console session cookie, because the API does not allow credentials. A request from any other origin gets `403` (`GRDR-API-0024`) before authentication, and requests without an `Origin` header, such as the CLI and SDKs, are unaffected. `/mcp` accepts the same browser origins. The Operator Plane has its own `--operator-cors-origins` list and never reads this one. Browsers cache a preflight answer for `server.rest.cors_preflight_max_age_secs` in [`contracts/limits.toml`](../../contracts/limits.toml).

A boot file holds only what the server needs before its database answers. A setting the operator plane changes, such as `[retention]`, `[privacy]` or `[capture]`, is a runtime setting: putting one in the boot file stops the start with `GRDR-CFG-0031`, names the key and says it is a runtime setting. Change it in the Operator app instead.

The operator console's upgrade check lists no target until you choose a release the server knows. The server reads releases from `grdr.release-manifest.v1` files in `releases/` under its state directory (an imported offline bundle or a mirror sync puts them there), and refuses a version that is not listed. The check judges the path from the running version, any schema or wire change, and the daemon version every enrolled machine reported; each blocker names its fix. A server run with `--memory` has no state directory and knows no releases. Operator health probes write and remove a scratch file in the object store folder, so a missing folder shows as degraded. A folder holds at most `server.operator.max_release_manifests` manifests of `max_release_manifest_bytes` each ([limits](../../contracts/limits.toml)).

For containers and Kubernetes see [`deploy/`](../../deploy/).

### Runtime settings

The Operator app stages a revision, shows its diff and applies it. An apply takes effect as `applying`, then each target that decides the outcome (the relational store, the operator audit ledger, the object store and the event lake) reports its health within `server.operator.settings_apply_timeout_s`. If all are healthy the revision becomes `applied`. If one reports a problem or stays silent, the server puts the previous revision back, marks the new one `rolled_back`, answers the apply with `GRDR-OPERATOR-0004` naming the target and its reason, and writes `operator.config.auto_rolled_back` to the operator audit log. A rolled-back revision is final: fix the target, then stage and apply again. The OTLP exporter only reports; switching it off is a choice, not a failure.

The `ha` and `distributed` profiles keep the applied revision in `runtime-settings.json` in the state directory, replaced atomically and wrapped with authenticated encryption through the configured Keys back end (`keys.config_file`, or the `local` root key in the state directory). It stores non-secret operator configuration fields only. If the relational store cannot be reached when the server starts, the server loads that revision, answers `/livez` and refuses `/readyz` on the management listener, retries the store every `server.relational.schema_health_interval_ms`, and starts normally in the same process once the store answers. While it waits it cannot change settings (`GRDR-OPERATOR-0005`). A server that never saved a revision does not start and exits with the store's error; a missing root key stops the start without creating a replacement key; a snapshot file that is edited, inconsistent, cross-purpose, or wrapped by another root key exits with `GRDR-STORE-0002`. Do not copy the file between servers.

## Move an organisation's policy to another server

An organisation's policy can cross a network gap as one signed folder, with no connection between the two servers.

1. On the server that holds the policy, call `GET /v1/policy-bundle`. The response lists every file of the policy repository (`grdr.toml`, `layers/organisation.settings.toml`, `packs/<pack>/pack.toml` and `packs/<pack>/rules/<rule>.cedar`), a signed manifest of their hashes, the policy's `effectiveHash` and a `revision`. The revision rises only when the policy changed since the last export, and the reserved `grdr.base` pack is left out. Check that the importing server will pin the exporter's key: `signerPin` is the value to give it.
2. Carry the files across the gap. `grdr airgap build --policy-bundle <export.json> --org-trust-key <signerPin>` puts them in a signed air-gap bundle, and `grdr airgap verify --extract <dir> --org-trust-key <signerPin>` writes the folder back out, with `org-policy.import.json`, the body for step 3. The folder is ordinary files, so any Git server on your site can hold it.
3. Start the importing server with `--trusted-org-signer <signerPin>` (`GRDR_TRUSTED_ORG_SIGNERS`, `;` between keys). Call `POST /v1/policy-bundle:import` with the `files`. The server checks the signature against the pinned keys, then every file against the manifest, then the effective hash, and refuses a revision that is not newer than the last one imported from that organisation.
4. A verified bundle becomes a policy change, so the same rules as any other change apply. A change that only narrows what agents may do is applied. A change that widens it, promotes a rule to Ask or Block, or removes an active rule or pack waits in `AWAITING_APPROVAL` until a different person approves it. Once applied, the importing server holds the same `effectiveHash`.

The import is refused with `NO_TRUSTED_ORG_SIGNER` when no key is pinned, `UNTRUSTED_BUNDLE_SIGNATURE` when the signer is not pinned or the signature fails, `BUNDLE_INTEGRITY_FAILED` when a file differs from the manifest, and `BUNDLE_REVISION_STALE` for an old or repeated revision. Agent sessions can neither export nor import.

## Token issuer and workload trust

Set `server.public_url` in `server.toml`, `--public-url`, or `GRDR_PUBLIC_URL` to the externally visible HTTPS origin of the Console, such as `https://grdr.example.internal`. Setup writes this setting from `--server-origin`. Discovery, the signing-key URL, and the default token audience use this address. An embedded server with loopback HTTP uses its bound HTTP address when the setting is absent. HTTPS listeners and the `ha` and `distributed` profiles require an explicit address.

### Users a host product signs in

A partner that builds Guardrails into its own product and already signs its users in does not give them a Guardrails password. An owner registers the partner once with `RegisterHostTrust` (`IdentityService`, `idp.manage`): the host id, its signing keys (a `jwks` document imported from a file, or a `jwks_uri` it publishes), the roles it may assert and, optionally, a shorter maximum lifetime for its assertions. The partner then signs a short statement per user (user, organisation, role) and exchanges it at `/oauth2/token` (RFC 8693, `subject_token_type` `urn:grdr:params:oauth:token-type:host-assertion`) for a bearer token that lives `server.federation.host_session_ttl_secs`. The user acts as `host:<host id>:<user>` with exactly the asserted role, and the audit log names the host and the user. A role the organisation did not allow, a repeated `jti` or an expired assertion is refused with a reason. `WithdrawHostTrust` refuses the next exchange and ends every issued session at once. The limits are in `server.federation` in `contracts/limits.toml`; the full contract is [`docs/spec/host-identity/`](../../docs/spec/host-identity/README.md).

### Connect page installers

The Console's Connect page builds every install and join command from `server.public_url`. Without it the page says the server address is not configured and shows no commands. Set `server.release_manifest`, `--release-manifest` or `GRDR_RELEASE_MANIFEST` to the `release-manifest.json` published with your release and restart the server to list its endpoint installers: each macOS package, Windows MSI, and Linux deb or rpm package it names, with its version, download address and SHA-256. The command downloads the package, checks the digest and joins the server. Server packages and archive downloads are not listed. The server refuses to start when the manifest is unreadable or names a package whose file name, HTTPS address or digest cannot be put safely in a command. A release the manifest marks to avoid lists no installers.

In Console **Settings**, organisation administrators can register and remove workload identity issuers. Each organisation starts with an empty list. For an online issuer, enter its exact HTTPS issuer URL to use OIDC discovery. The server refreshes signing keys after the configured cache lifetime and checks outbound destinations. For an offline or private-network issuer, import its public JWKS JSON file and replace it when keys rotate.

Deployments upgrading from an earlier beta must register external issuers again. Previously stored signing keys were not associated with individual issuers.

Tokens meant for a single use (ID-JAG assertions, DPoP proofs, Shared Signals events, workload enrolment tokens and hardware attestation nonces) are recorded in the relational store when the server accepts them, and revocations are recorded there too: the revoked token ids and the session, instance, device or sponsor revoked. Every replica reads the same record, so a token is accepted once across the deployment, a revocation applies on every replica, including one that issued the token when another replica received the revocation, and both survive a restart. Each record is kept until the token expires plus the allowed clock skew (`server.preflight.clock_skew_http_fail_s`), so a replica whose clock runs behind still refuses a replay; one replica at a time removes expired records every `server.federation.token_use_prune_secs` seconds. Each organisation may record `server.federation.token_uses_per_org_per_min` single-use tokens per replica per minute, and each client within it (an agent instance, user, device, workload or event transmitter) `server.federation.token_uses_per_principal_per_min`; requests over either limit get HTTP 429 (`GRDR-API-0429`) and can be retried after the minute resets. On PostgreSQL these checks run with the `server.federation.token_use_timeout_ms` statement timeout.

The defaults for device authorisation, signing-key cache lifetime, workload issuers per organisation, and snapshot size live in `contracts/limits.toml`. To override them at startup, pass a copy of that contract with the desired values via `--federation-limits-file` or `GRDR_FEDERATION_LIMITS_FILE`.

## What it does

- Serves the typed API that the Console calls (overview, inventory, verdicts, policy, sessions, response, tenancy and surfaces) and a separate Operator API on its own port.
- Serves Activity reads (`ActivityService`: search, histograms, facets, comparisons, patterns, session summaries, tail) with Coverage on every answer, and saved views (`SavedViewService`). Reads per organisation are bounded by `[activity] concurrent_reads_per_org` and tail polls per person by `tail_min_interval_ms`; captured content (`target`, `reason`) is never returned without a content grant. Reads of events and sessions are audited as `audit.access`. Coverage reports the stretch the in-process store no longer holds as a retention gap. Saved views need `session.saved_view.write`.
- Storage profiles: `embedded` (SQLite and local files), `ha` (PostgreSQL 18 and an object store) and `distributed` (PostgreSQL, NATS JetStream (a message-queue system) and an object store). See [Server profiles](../../docs/product/operate/server-profiles.md).
- On Embedded servers, sends subscribed Findings, Ask escalations, decisions, and audit records through the local outbox. See [Configure an integration destination](../../docs/extending/adding-an-integration-destination.md).
- Identity federation endpoints: OpenID Connect (OIDC) signing keys, OAuth 2.0 token exchange, SCIM v2 (the standard for provisioning users and agents from an identity provider) and Shared Signals events. SCIM serves users, groups and agents with `filter` lookups (`eq`, `co`, `sw`, `pr`, joined by `and`), `PUT`, `PATCH` and `DELETE`, and `/ServiceProviderConfig`, `/ResourceTypes` and `/Schemas` discovery that Okta and Microsoft Entra ID read, and reports every failure in the SCIM error schema. The one definition behind discovery, filters and routes is [`contracts/scim/schema.json`](../../contracts/scim/schema.json).
- Registers endpoint keys using expiring, usage-limited deployment keys. Check-ins and uploads prove possession of the registered device key.
- Publishes reviewed policy packs to endpoints and signs decision receipts when it creates them. On startup, the server checks stored signatures, sets aside records it cannot verify, and reports a Finding. Policy edits that weaken protections go through a PolicyChange approval.
- Runs the signed detection pack over every action it ingests, whatever the policy decided, and raises a Finding for each rule that matches, so Watch Mode rules show what they would have caught. See [Detections on the server](src/detect/README.md).
- Console and Operator credentials must be distinct. A network listener requires a configured credential for its own realm. The server checks listen addresses, credentials, TLS settings, browser sign-in, the console URL, the stored federation state, the stored Operator bootstrap record, the stored device credentials when `--enroll-token` is set, and the outbox destinations, vendor hook, chat callback and poller source files, draws the Console launch link, loads the vendor hooks and chat callbacks, and opens the outbox delivery store and loads its queue, before it opens any port, so a start refused for configuration never listens. An embedded delivery store serves one organisation, so destinations and poller sources that together name more than one, or one other than the organisation the store already serves, are refused there too. Opening the delivery store also checks that a shared replica's outbox key opens the cluster's signing seed; the first replica to start stores that seed. A browser sign-in origin set in the browser auth file must name a real port: an explicit port 0, such as `http://127.0.0.1:0`, is refused. A listen hostname must resolve to only loopback or only network addresses; the checks cover every one, and the server binds the first that accepts. The server binds the Operator and management listeners before the Console, so a start refused at bind never opens the Console port.
- Opening the outbox delivery store before bind creates the embedded outbox database, and on a shared store saves the cluster signing seed when none is saved yet. Opening the store is the last step before bind except the organisation check that needs it, so a start refused by that check, at bind or later, leaves that database, or that seed, in place; the next start reuses it.
- After the ports open, the server registers the `--enroll-token` enrolment key, saves the declared outbox destinations, writes audited egress settings and issues the Operator bootstrap token, in that order, and starts its delivery, certificate-pin, ceiling-sync, GitOps-sweep and poller workers only once all of these have succeeded. A start refused after bind has sent no webhook and run no poll. It can be refused there only for these reasons:
  - The operating system cannot report a bound listener's address, or, when the Console bound an address other than the one planned, the Console sign-in realm or the Console origin cannot be rebuilt for it. Nothing has been written.
  - The Console launch link does not reach the bound address. The checks before bind rule this out for every address the listen resolves to. Nothing has been written.
  - The enrolment key cannot be stored, or the device credentials record, readable before bind, can no longer be read. Nothing else has been written.
  - The delivery worker cannot be built: an in-memory lock is poisoned, the embedded limits are unusable, or the outbox store cannot bind its existing organisation, remove finished jobs or expired dead letters past their retention, or save a declared destination. When a declared destination changes the stored one, the worker can also fail after saving it, while locking its queue or requeuing that destination's dead letters. The enrolment key, any local organisation binding, that cleanup and the destinations saved before the failure have been written, including a changed destination and any of its dead letters requeued before the failure.
  - An egress setting or its audit entry cannot be saved. The writes above, any settings saved before the failure and, when saving the setting fails after auditing, the failing change's audit entry have been written; no event-feed entry or delivery job is queued.
  - The pollers cannot be built because the embedded limits are unusable. The writes above have been written.
  - The event feed cannot record its starting point because an in-memory lock is poisoned. The writes above have been written.
  - The Operator bootstrap token cannot be drawn or stored, or its record, readable before bind, can no longer be read. The writes above have been written, and the next start issues the token.
- Every replica enforces the privacy limits an operator applies: each one re-reads the applied Operator configuration every `server.operator.ceiling_refresh_interval_ms` (2 seconds by default, in [`contracts/limits.toml`](../../contracts/limits.toml)), so a narrower ceiling applied on one server reaches the others without a restart. A replica that cannot read the Operator configuration for `server.operator.ceiling_stale_after_ms` (10 seconds by default) applies the most private limits until it can read it again.
- Every Operator change is recorded in the Operator audit trail before it takes effect, including the changes the server makes on its own, such as switching to a confirmed certificate. No entry is dropped: older entries move to a chained archive and leave it only after the applied configuration's audit retention (`audit_days`), one segment at a time, each removal recorded in the trail itself. `ListOperatorAudit` returns the whole retained history, and a missing or altered entry fails verification.
- Operator changes return the new ETag, so a client can chain `If-Match` without reading the state again. `If-Match` is optional: every Operator change is written under compare-and-swap against the stored version, so two concurrent changes never overwrite each other, and a client that sends `If-Match` is also refused when the state moved since it read it.
- GitOps: the Console's policy bundle export carries the enforced policy packs and their hash, but leaves `repoUrl`, `commit` and `sourceRef` empty, because the repository belongs to the Operator's binding. The pipeline that signs the bundle for reconcile sets `repoUrl` to the bound repository and `commit` to the commit it built from, then signs it with a key listed on the binding. A bundle without them is refused with `BUNDLE_SOURCE_MISSING`.

## Running one target, tiers and cells

`grdr-server` is one program that runs as the whole server or as one part of it. The parts, their tier and the requests each one owns are declared in [`contracts/architecture.toml`](../../contracts/architecture.toml) (`server_target`).

| Target | Tier | Owns |
| --- | --- | --- |
| `decide` | 0 | `VerdictService/Evaluate` and `EvaluateBrowser` |
| `approve` | 0 | Approvals and the kill switch |
| `ingest` | 1 | `VerdictService/IngestBatch`, and the pollers |
| `control` | 1 | Device enrolment and check-in, policy, connect and the other response methods |
| `store`, `notify` | 1 | The storage schema monitor; outbox delivery |
| `operator` | 1 | The Operator listener and its workers |
| `query` | 2 | Activity and surface reads |
| `api` | 2 | Everything else on the Console listener, and the Console workers |
| `router` | 1 | Organisation route lookups (below) |

`--target=all` (the default, or `GRDR_TARGET`) runs every target in one process. Each tier then runs its requests and background tasks on its own Tokio runtime, so a slow console search cannot take a worker thread from a decision. Worker counts, the number of requests in flight, the request bytes held at once and the wait before a busy tier answers 503 with `Retry-After` are the `[server.tier0]`, `[server.tier1]` and `[server.tier2]` bounds in [`contracts/limits.toml`](../../contracts/limits.toml).

`--target=<name>` runs only that target: it binds only the listener the target serves and starts only its tasks. A request for a method another target owns is answered `404` with `GRDR-TARGET-0001`, so put a load balancer in front that routes by path. A deployment that runs targets in separate processes shares one PostgreSQL, bus and object store, as the `distributed` profile describes.

Until the Tier 0 handlers answer from memory and write through the tier outbox (#1225), `decide` and `approve` still read the shared store. `node scripts/check-architecture.mjs` (ARCH-014) lists them and fails when one is cleaned but still listed.

### Several cells and the router

A site with more than one cell runs a `router` that says which cell hosts an organisation. It never carries traffic.

```sh
# Declare the cells and organisations once, then import them (replaces the directory).
grdr-server --target=router --router-directory ./eu.db --router-directory-import ./directory.toml
# Serve routes, signed with the key in ./router.key (created on first start).
grdr-server --target=router --router-bind 127.0.0.1:9443 --router-directory ./eu.db --router-key-file ./router.key
```

A `directory.toml` lists `[[cell]]` entries (`id`, `origin`, `region`) and `[[organisation]]` entries with their `providers` and one or more `[[organisation.shard]]` (`cell`, `buckets`, `state`). Give `--router-directory` once per region's directory file; a provider lookup reads every file at once and merges the answers on `organisation_id`, and names any file that did not answer in time instead of leaving its organisations out silently.

Clients call `RouterService/LookupOrganisationRoute` (POST, or GET for a cache) and get a signed route with `Cache-Control: public, max-age=300, stale-if-error=604800`. The router logs the public key at start. Set the cell up behind it with `--cell-id`, `--cell-router-url` and `--cell-router-key`: a request carrying `grdr-organisation: <id>` for an organisation another cell hosts is answered `421` (`GRDR-ROUTER-0004`) with the authoritative route, which the client caches for its `ttl_s`. A cell that cannot reach the router lets the request through, and its own tenancy checks decide access.

### Measuring capacity

`cargo run --locked -p grdr-bench -- all --profile smoke --check` runs the lake (S-02), bus (S-03) and one-cell (S-24) benchmarks and prints a JSON report. See [`grdr-bench`](../../crates/grdr-bench/).

## Calling the API

Every API method declares its rate class, idempotency, etag and audit class, and the server applies them the same way to every call:

- **Rate limits.** Each signed-in principal of an organisation has its own budget per rate class (`interactive`, `standard`, `critical`, `bulk`), and the organisation has one budget for all its principals, for each `server.rest.rate_limit_window_secs` window, set in `[server.rpc]` of [`contracts/limits.toml`](../../contracts/limits.toml). Responses carry `RateLimit-Policy` and `RateLimit` headers naming the budget that applies; a call over budget gets `resource_exhausted` (HTTP 429, `GRDR-API-0020`) with `Retry-After`. One organisation never uses up another's budget. Health checks and device ingest are never throttled. Each server replica counts the calls it serves.
- **Safe retries.** Send an `Idempotency-Key` header (a UUID) on a change. A retry with the same key and the same request within 24 hours returns the first response, marked `Idempotent-Replay: true`, and does nothing twice, even when the first attempt's connection dropped. The same key with a different request is refused with `IDEMPOTENCY_KEY_REUSED` (`GRDR-API-0021`). Reads of sensitive data are never kept for replay.
- **Concurrent edits.** Reads return an `etag`. Send it back as `If-Match` on a change: if the resource changed since you read it, the change is refused with `ETAG_MISMATCH` and nothing is written. When two people send a change with the same etag, exactly one succeeds. Etags stay valid across server restarts and replicas. The Operator Plane keeps its retry records and its etag counters in the Operator store, apart from every organisation's, so an Operator change never reads or writes an organisation's data.
- **Dry runs.** No method has a dry run yet: a change sent with `Grdr-Validate-Only: true` is refused with `VALIDATE_ONLY_UNSUPPORTED` and nothing is checked or written.
- **Access history.** Reading sensitive data (users, sessions, audit exports and the like), through the API or an agent's MCP tool call, writes an `audit.access` record naming who read what, through which channel and in which request, before the data is returned; if the record cannot be written, the read is refused. These records never push administrative audit records out.
- **Long-running work.** `OperationsService` lists the organisation's background operations newest first, returns one, waits for one to finish (`WaitOperation`, up to `server.rpc.operation_wait_max_ms`, with a few waits open at once per person and organisation), and cancels one that has not finished. Only the kinds in `server.rpc.cancellable_job_kinds` can be cancelled; audit and SIEM deliveries always run to the end. Each cancellation is recorded in the administrative audit trail.
- **Live updates.** The console and the Operator console follow one ordered stream each: `OverviewService/LiveEvents` carries an organisation's events and `OperatorService/LiveEvents` the Operator plane's, never each other's. A person signed in with a bearer token opens the stream with a single-use ticket from `IssueLiveTicket` (a request without a valid ticket is refused before it subscribes); a browser session uses `/bff/live`. Each event's SSE id is its place in the stream, and a client that reconnects sends the last id as `Last-Event-ID` or `last_event_id` to receive what it missed. A client whose id is older than the last `server.live_stream.retention_window` events, from before a server restart, or that falls more than `server.live_stream.channel_capacity` events behind receives a `resync` event and refetches everything. The channel size, replay window, keepalive and ticket bounds, and the reconnect backoff the console follows, are in `server.live_stream`.

## Device enrollment and reporting

Create a deployment key in the organisation's Console or through `CreateDeploymentKey`. The key belongs to that organisation, and every machine that joins with it lands there. Each key gets its own generated id, so two keys with one label are separate keys that revoke independently, and the key and its audit records name the administrator who acted. `install_profile` is `user` or `protected` and applies to every machine that joins with it; leave it out to take `deployment_key.default_profile` from the defaults file. Set `requires_approval` to hold new machines in the admission queue until an administrator approves them (`ListDeviceAdmissions`, `ApproveDeviceAdmission`); a held machine keeps its local protection but receives no organisation packs or grants. `ReleaseDevice` lets a joined machine leave, and `RetireDevice` ends one for good. The server keeps only a digest of each key, keyed by its `enrolment-digest.key` secret, and shows the key once when it creates it. Rotating the fleet signing key (`signing.key` in the `embedded` profile; the Keys back end holds it in `ha` and `distributed`) keeps outstanding deployment keys valid, whereas `enrol.toml` files signed with the old fleet key end and must be re-issued; replacing `enrolment-digest.key` invalidates outstanding deployment keys. Each use is counted atomically, so a key's `max_uses` holds under concurrent joins. The optional server startup enrollment secret registers a single-use key with the configured enrollment lifetime.

The fleet key is the `fleet` key of the online key set that `grdr server init` or `grdr server keys init --ceremony --phase place` puts in the data directory (`deployment-keys.json`). At start the server opens that set once through the Keys back end (`root.key` in the data directory, the only back end this build supports) and unseals the `fleet` key alone. That key certifies the short-lived response keys that sign check-in replies, signs `enrol.toml` and the enrolment offer, and is the first key a machine pins, with `checkin-reply` among its purposes. The server's own `signing.key` still signs packs, grants and receipts, and the offer lists it for those purposes only, so a machine opens replies under the fleet key alone. A set that is present but does not open (another root key, a different deployment id, no `fleet` key, a damaged file) stops the server with a `GRDR-KEYS` code and never falls back to `signing.key`. With no set placed, the server refuses device enrolment and check-in replies with `GRDR-KEYS-0004` (`signing.key` never stands in as the fleet key) until you place the set and restart. Placing a set changes the fleet key: reissue `enrol.toml` files and re-enrol machines that pinned an older key.

`RenderMdmConfig` builds the script or profile for an MDM from the same `grdr install apply` line the CLI parses, with the installed program's absolute path. The script writes the signed `enrol.toml` and an `install.toml` (schema `grdr.install.v1alpha1`, the one install settings file the packages read) to a private folder: Protected, protect on first run, the update authority you asked for and the server to join. Each MDM receives the enrolment key through its own secret channel, never inside a shared script:

| MDM | Where the key goes |
| --- | --- |
| Jamf Pro | Script parameter 4 |
| Hexnode | Script parameter 1 |
| Tanium, Linux repositories | `GRDR_ENROL_KEY` in the deployment environment |
| Intune | Win32 apps have no secret parameter, so render with `enrolment_key` and the key travels inside the `.intunewin` package |

Use the tenant API's HTTPS origin for `EnrolDevice`, `DeviceCheckin`, and `IngestBatch`. If TLS terminates at a reverse proxy, preserve the public Host header and request path. A joining device checks in without the enrolment key; once the signed reply says the server does not know it, the device presents the key to `EnrolDevice` (ADR-0059), which spends one use, registers the device public key and returns the organisation and admission in the signed reply. Device requests use [HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html) with the device's short-lived transport certificate and a fresh nonce. The server checks every uploaded receipt against that device's registered key. A device receives only active grants that name its ID.

### Join without an administrator token

Build machines, cloud workloads and machines with a hardware security chip join with an identity they already have, so no console credential is stored in a pipeline. The organisation decides in advance who qualifies: in Console **Endpoints**, **Enrolment rules** lists each rule with the machines it admitted last, and `CreateEnrolmentRule`, `ListEnrolmentRules` and `DeleteEnrolmentRule` (permissions `device.enrol` and `inventory.read`) manage them.

- A workload rule names a registered issuer and one or more claim matchers, such as `repository`, `ref`, `namespace` or `service_account`. A rule must have at least one matcher, because an issuer alone would admit every workload that issuer signs for. Kubernetes-shaped subjects (`system:serviceaccount:<namespace>:<name>`), SPIFFE ids and Google service account emails are also matchable by those names.
- A hardware rule names a vendor (`tpm2` or `apple_mda`), optionally the pinned roots and hardware models it accepts. Pin a root by registering a `hardware_ca` trust anchor with its `certificate_pem`.
- The workload calls `EnrolWorkloadOidc` with its identity token. A machine first calls `IssueEnrolmentChallenge`, builds attestation evidence over the challenge and its new device key, and calls `EnrolAttestedHardware`. Neither call takes a bearer token, and any console credential sent with them is ignored. The organisation is the one whose trust domain the caller names. A caller that matches no rule gets `GRDR-ENROL-0011`, evidence that does not verify gets `GRDR-ENROL-0012`, and a challenge the server did not issue, or that has expired, gets `GRDR-ENROL-0013`. Each refusal after the proof verified is audited.
- Both `EnrolWorkloadOidc` and `EnrolAttestedHardware` require `device_pop_signature_b64`: the base64 Ed25519 signature of `public_key_b64` under domain `grdr.enrol.device_pop.v1` over the enrolment binding (SHA-256 of `grdr.enrol.attestation.v1` followed by length-prefixed challenge nonce or JWT SHA-256 digest, trust domain, vendor or `workload_oidc`, and base64 device public key), checked before trust-anchor lookup or single-use consumption. A TPM 2.0 machine sends its attestation key certificate chain, a quote (`TPMS_ATTEST`), its quote signature, `TPM2_Certify` evidence (`certify_info_b64`, `certify_signature_b64`, `certified_public_b64`) proving the same attestation key (distinct from the certified key) certified a non-migratable unrestricted ECDSA P-256 signing key (`fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `userWithAuth` or `adminWithPolicy`, `sign_encrypt`, no `restricted`, `encryptedDuplication`, `decrypt`, or reserved bits) with a parent-chained `qualifiedName` over that binding, and `certified_pop_signature_b64`, a canonical DER ECDSA P-256 signature by that certified key over `grdr.enrol.tpm_key_pop.v1\0` followed by the binding. An Apple machine sends the certificate chain Apple issued (with `digitalSignature` KeyUsage, an ECDSA P-256 leaf key, the freshness code set to the SHA-256 of that binding, and valid single serial number `1.2.840.113635.100.8.9.1` and UDID `1.2.840.113635.100.8.9.2` extensions, which intentionally excludes Apple User Enrollment BYOD attestations) plus `leaf_pop_signature_b64`, a canonical DER ECDSA P-256 signature by the leaf key over `grdr.enrol.apple_leaf_pop.v1\0` followed by the binding. Chains must end at a pinned root. Verified hardware joins record `hardware_key_b64` (and keyed per-organisation HMAC digests of the Apple serial number and UDID, never raw values), while keeping `key_protection: "file"` until live RFC 9421 device authentication verifies directly against the attested P-256 hardware key. Measured boot PCR policy evaluation is not yet enforced.
- A joined machine receives the same device credential as any machine, appears in the device list and authenticates its check-ins with its own key. Deleting a rule stops new joins; machines already enrolled stay until you revoke them. Calls are limited per client address by `server.enrolment.verify_rate_per_min_per_ip`; challenge lifetime, rule counts and evidence sizes are `server.federation` limits in `contracts/limits.toml`.

Use `RotateDeviceKey` with signatures from the current and replacement device keys. To recover a device that lost its key, revoke it with `RevokeDevice`, then authorize a specific replacement key with `AllowDeviceReenrolment` before enrolling it again. Revoke a deployment key to stop further enrollments. Revoke an enrolled device to stop its reports. A Console administrator manages these operations on the tenant API origin.

### Retire a machine

A laptop that is replaced, wiped or stolen should stop counting and stop reporting. Retire it in the Console's device list (one machine, or several selected at once) or call `RetireDevice` with the device IDs. The call asks you to type the device ID, or the number of devices for a bulk retirement. It retires all of them or none, and writes a `device.retired` audit entry with the acting member for each.

A retired machine's credentials stop working. Its next check-in is refused with `GRDR-ENROL-0014` and the message that it must enrol again, which it does with `grdr join` and a deployment key. Its history stays for the retention period. `grdr leave` on a machine that can reach the server retires it the same way, and the signed reply still returns the machine to standalone.

Every device shows one of four states: waiting for approval (`pending`), `active`, `stale` or `retired`. A machine that has not checked in for `fleet.stale_after_days` (default 14, in `contracts/defaults.toml`, overridable in the organisation defaults file) turns stale. Stale and retired machines are left out of the active totals, the agent, MCP server and artifact lists and the overview, and the device list can filter on them with `lifecycle = stale` or `lifecycle = retired`. Set `fleet.retire_after_stale_days` above 0 and the server retires a machine that stays stale that many more days; 0 never retires one. `contracts/limits.toml` bounds both settings and the number of devices one call retires (`server.enrolment`).

### Change the key behind the Console certificate

Devices that pin the server certificate accept only the keys they know. A renewal that keeps the same key needs nothing special: replace `cert_file` and `key_file` and the server reloads them. To move to a new key, stage the new certificate in the files `tls.next_cert_file` and `tls.next_key_file` name (`GRDR_TLS_NEXT_CERT_FILE`, `GRDR_TLS_NEXT_KEY_FILE`); the setting may stay in place, and with neither file present nothing is staged. Every replica keeps serving the current certificate and tells every device about the staged key in its check-in reply. Devices report the keys they accept in each check-in, and the replicas switch to the staged certificate once enough of the active devices that pin have confirmed it (`server.tls.rotation_min_ack_percent`, 100 by default, in [`contracts/limits.toml`](../../contracts/limits.toml)). The confirmations and the switch are kept in the shared store, so a restart or a new replica serves the same key. A device that has not reported yet is waited for; a revoked device is not. When the current certificate has expired, the staged one is served at once, because the expired one reaches no device. Once the staged certificate is served, copy it over `cert_file` and `key_file` and remove the staged files; removing them before the switch cancels it.

Follow the progress on the Operator listener with `GetServerCertificateRotation`: it shows the serving and staged key hashes, the pinning, confirmed, unreported and required device counts, and a paged list of the devices still waited for with when each last reported. To switch without waiting for devices that are offline, call `ApproveServerCertificateSwitch` with the staged key hash from an Operator credential with step-up verification; the approval is audited before it takes effect. After the switch, each device that receives a signed reply stops accepting the old key. A device that missed the switch reconnects after it is enrolled again with a record that pins the new key, or, in the user profile, after you add the new hash with `grdr-daemon --spki-pin`.

Review device enrollment, credential changes, and refused reports in the organisation's Console audit log. Use the Console API origin to list or export those records.

## Support access

The Operator Plane never reaches an organisation's data on its own. When operator staff need to look into an organisation, they ask for support access in the Operator app (**Support access**) or with `RequestSupportAccess`, giving the organisation id, a ticket reference and a reason. An owner of that organisation sees the request on the Console's **Settings & privacy** page and approves it there after confirming with their passkey; an API token cannot approve. Access then lasts 24 hours by default, or the duration the request named (at most 72), shows a banner to everyone who uses the Console while it is on, and can be ended early from the same page. A request nobody answers lapses after 72 hours, each operator can have at most 5 requests waiting at once, and each can ask at most 10 times in any 24 hours.

Under an active grant, the operator who asked can read the organisation's overview (`GetOrganisationOverview`) and audit log (`ListOrganisationAuditEvents`) and nothing else: no session content, no exports, and no Console API methods on the Operator listener. In the Operator app, **View organisation** on the grant opens both. Every request and decision, and the first read of each kind, is written to the organisation's audit log and to the operator audit log, naming the staff member and the grant id; later reads raise the read count shown on the grant. The organisation's copy names who did what to which grant, never the ticket or reason. The operator audit log is the Operator Plane's signed hash chain, kept apart from every organisation's records; if it fails verification, the server refuses every operator change until it is restored. The organisation keeps support records, and the grant list keeps ended grants, for 396 days; newer records never push older ones out. The operator audit log keeps its usual 500 most recent entries.

When no owner can answer, an operator can ask for emergency access (`break_glass`). A second operator, signed in to the Operator app with their own account (not the first-start bootstrap account) and confirming with their passkey, opens it with `ApproveBreakGlass`; a token never opens it. It lasts 4 hours, and the organisation is told at once through a critical Finding, which reaches its notification sinks, its audit log and the banner. The approver or anyone on security on-call ends it early with `RevokeBreakGlass`. An owner can turn emergency access off on the same Console page, which also ends any emergency access that is open.

Support access is always tied to a person signed in to the Operator app: no API token, the shared `--operator-token` included, can ask for it or read under it, and none can approve break-glass. Once the first Operator passkey is enrolled or anyone signs in to the Operator app, the shared token stops working altogether. Give each staff member their own Operator sign-in through your identity provider with the `operator:support` scope, and `operator:break_glass` for those on your security on-call rota; an on-call token in `--principals-file` can still end break-glass. Durations, request caps and record retention are set in `contracts/limits.toml` under `[server.operator]`.

## Limits

- `--demo-seed` is not part of a release build. A development build with `--features demo-seed` accepts it to fill a local server with sample data; the feature cannot be enabled in a release build.
- Run `grdr server preflight` before a production start (see [`grdr`](../grdr/)).

## Related

- [`web/`](../../web/): the Console and Operator apps it serves.
- [`grdr-uplink`](../grdr-uplink/): how endpoints reach it.
- [`grdr-bench`](../../crates/grdr-bench/): the capacity benchmarks that run against it.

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

The Operator Plane's records (runtime configuration, the operator audit ledger, the GitOps lock
and operator sign-in sessions) live in the `operator_kv` table, which only a third role,
`grdr_operator`, may read or write. Give the server its login in `GRDR_OPERATOR_POSTGRES_DSN`
(`--operator-postgres-dsn`, or `storage.database.operator_dsn_file`); it must name the same
database as the serving DSN with a different user. `grdr server migrate --schema` creates the
role without a login when it is missing (the migration owner then needs `CREATEROLE`), grants it
`operator_kv` and removes every other role's grant on that table. The server refuses to start
when the serving role still holds any privilege on `operator_kv`, or when the operator role holds
anything else, so a flaw in a customer-facing path cannot reach operator records.

Apply HA and Distributed destination declarations in a separate server invocation with
`--apply-outbox-config` and `GRDR_OUTBOX_DESTINATIONS_FILE` set. Use the shared server profile,
serving DSN, and outbox key for that invocation. It exits after applying the settings.
Serving replicas read the stored configuration. To stop sending to a destination, declare
it with `paused: true` and apply the file.

A destination's `env` secret references read variables scoped to its own organisation. To let
named organisations share one variable, list it in a JSON file named by `GRDR_OUTBOX_ENV_GRANTS_FILE`
(`{"grants":[{"variable":"SIEM_TOKEN","organisations":["org_a"]}]}`, same file rules as the
destinations file). Any non-`GRDR_` process environment variable may be granted, so avoid listing
host or runtime variables organisations should not read. Registering a destination whose reference names a variable granted only to
other organisations fails with `GRDR-OUTBOX-0001`.

Each organisation has its own list of email addresses its alerts no longer reach after a bounce or
complaint. It is kept with the delivery queue, so it survives a restart. The Connect API reads it
(`InventoryService/ListSuppressedAddresses`) and takes an address off it so mail is tried again
(`InventoryService/DeleteSuppressedAddress`); the clear is audited.

An embedded server with disk storage keeps its organisation's queue in SQLite. With memory storage, outbound
delivery starts only with `--ephemeral-outbox`. This flag acknowledges that a restart drops pending
deliveries. The health response includes the `grdr-outbox-mode` header.

Delivery sink kinds are manifests, not code: `webhook_ed25519`, `webhook_hmac`, `splunk_hec`, the OTLP, Elastic, Chronicle and Sentinel kinds, syslog, object storage, chat and mail ship with the server, and
`GRDR_OUTBOX_SINK_MANIFESTS_FILE` adds more without a release. Each HTTP destination chooses how it authenticates (`bearer`, `api_key`, `basic`, `header` or
`oauth2_client_credentials`) with a secret reference in its `sink_kind.auth` block. See
[Configure an integration destination](../../docs/extending/adding-an-integration-destination.md).

For a Splunk Enterprise HEC token with indexer acknowledgement enabled, set `use_ack` to
`true` in the destination's `splunk_hec` settings. Delivery stays pending until the indexer
acknowledges the batch. An expired acknowledgement can cause the batch to be sent again with the
same deduplication keys.
