# Adding a delivery destination

A destination is where the server delivers evidence, alerts and exports. Declare it; do not edit code.

## What is fed today

Two things enqueue deliveries: the GRC evidence push (targets `ciso-assistant` and `probo`), and the event feed. The feed sends every finding, Ask escalation, non-default decision and audit entry the server records to each destination that subscribes to that stream. A destination subscribes with a `feed` block next to its sink:

```json
"feed": { "streams": ["finding", "decision", "audit"], "min_severity": "high" }
```

A destination with no `feed` receives only explicit pushes. Each sink carries only the streams it can: webhook, Splunk HEC, OTLP, syslog and object storage take every stream the server produces (`finding`, `approval`, `decision`, `audit`); Elastic bulk and Chronicle take `decision`; chat and paging sinks take `finding` and `approval` and need a `notify` block (console paths, buttons, quiet hours); mail takes `finding` and `approval` and needs an `email` block (sender, recipients, locale and console paths). The server's own console address, which alert links start with, is set once with `--console-url` or `GRDR_CONSOLE_URL`. Destinations are checked when they are registered, so a stream a sink cannot carry is refused at once. Email and object-storage destinations are fed like the rest. Only records written after a destination was first seen are sent; sending older records is an explicit replay (#291). Design 25 section 7 has the delivery rules.

## Declare it

Create a JSON file and point `GRDR_OUTBOX_DESTINATIONS_FILE` at it. The server refuses the file unless it is a regular file (not a symlink) owned by the server user or root, writable by no one else, and no larger than `server.outbox.max_destinations_file_bytes` in `contracts/limits.toml`. On Windows the owner must be Administrators, SYSTEM or the service account, and ordinary users must have no write entry. Each destination names the organisation, the destination id, the endpoint, the sink kind and its options:

```json
{
  "organisations": [
    {
      "organisation_id": "org_acme",
      "egress": {"allowed_internal_ranges": ["10.20.0.0/16"], "request_timeout_ms": 15000}
    }
  ],
  "destinations": [
    {
      "organisation_id": "org_acme",
      "destination_id": "ciso-assistant",
      "endpoint_url": "https://grc.acme.example/api/evidence",
      "host_constraints": ["acme.example"],
      "sink_kind": {"kind": "webhook_ed25519"},
      "paused": false
    }
  ]
}
```

## Reach an on-site destination

Every destination, whether a SIEM sink, a chat or paging channel, a webhook or the mail relay, follows the same outbound rules. By default only public addresses are reached; loopback, private, link-local and other internal ranges are refused, and cloud metadata addresses are refused always. An administrator allows the internal ranges that on-site destinations live in (an air-gapped site delivers only to internal hosts) under the organisation's `egress.allowed_internal_ranges`. Plain `http`, syslog without TLS and SMTP without TLS are accepted only when every address of the destination is inside an allowed range. `request_timeout_ms` (HTTP and syslog) and `smtp_timeout_ms` override the `[egress.delivery]` defaults of `contracts/limits.toml` within its `min_timeout_ms..=max_timeout_ms` bounds. The server checks the settings when it reads the file and records every change in the audit log before applying it. The file is the only source of these settings: an organisation left out of it goes back to the defaults at the next start, so deleting a range from the file revokes it.

The webhook is signed with the server's Ed25519 key (Standard Webhooks `v1a`); the receiver verifies it with the published public key.

## Relay OTLP telemetry to your collectors

The server accepts OTLP/HTTP from your agents and AI gateways at `/v1/traces`, `/v1/logs` and `/v1/metrics` on its API address, and hands each accepted batch to every collector you declare with the `otlp_relay` sink. No machine needs its own collector setup: point the exporter's endpoint at the server and give it a service-account token whose role holds `verdict.evaluate` (the built-in `gateway` role does).

```json
{
  "organisation_id": "org_acme",
  "destination_id": "team-otel",
  "endpoint_url": "https://otel.acme.example:4318",
  "host_constraints": ["acme.example"],
  "sink_kind": {"kind": "otlp_relay", "signals": ["traces", "logs", "metrics"]},
  "paused": false
}
```

`endpoint_url` is the collector's base address: the server appends `/v1/traces`, `/v1/logs` or `/v1/metrics`. A destination takes only the signals it lists, and a signal no destination lists is refused with a 403 so the sender knows nothing will carry it. Batches are forwarded as the sender encoded them (`application/x-protobuf` or `application/json`); the server checks that each is a well-formed export request, removes any `Content-Encoding` compression, and does not read or redact their contents. Batches wait in the same durable outbox as every other destination: a collector that answers 5xx or cannot be reached is retried with backoff, a batch queued before a restart is delivered after it, and the same batch sent twice is delivered once. The destination follows the organisation's `egress` settings like every other. The Console's Connect page shows the collectors, whether fan-out is active, and the trace spans accepted in the last 24 hours (counted since the server started). Telemetry export is off when the operator turns it off or no destination takes any signal.

## Sign notifications

For a Signed webhook notification channel, set the destination's `sink_kind` to:

```json
{
  "kind": "notification",
  "channel": "signed_webhook",
  "signing": {
    "primary": {
      "scheme": "v1a_ed25519",
      "secret_ref": {"store": "keystore", "key": "paging_current"}
    }
  }
}
```

Provision a base64-encoded 32-byte Ed25519 seed for `v1a_ed25519` and give the receiver the corresponding public key. For `v1_hmac_sha256`, provision a Standard Webhooks `whsec_` secret and configure the receiver with the same value. Keep signing material in the secret store.

To rotate a key, provision the new secret first, make it `signing.primary`, and put the old reference under `signing.previous.key` with an RFC 3339 `signing.previous.expires_at`. During that overlap, `webhook-signature` includes both signatures. Receivers verify the exact request body with `webhook-id`, `webhook-timestamp` and `webhook-signature`. Remove the previous reference after the overlap.

## Choose a sink kind

A destination's `sink_kind.kind` names a sink kind. Each kind is a manifest, not code: it declares the transport, the codec that shapes the records, the streams it carries, the authentication it allows, the settings it takes, and how the receiver's answer is read. The server ships these:

| Kind | Delivers | Authentication | Settings |
|---|---|---|---|
| `webhook_ed25519` | Signed JSON (Standard Webhooks `v1a`, the server's key) | any HTTP scheme | none |
| `webhook_hmac` | Signed JSON (Standard Webhooks `v1`, your secret) | any HTTP scheme | `signing` (required) |
| `splunk_hec` | Splunk HTTP Event Collector | `bearer` (sent as `Splunk <token>`) | `index` (required), `use_ack` |
| `otlp_http_json`, `otlp_http_protobuf` | OTLP logs over HTTP | any HTTP scheme | none |
| `otlp_relay` | OTLP/HTTP batches relayed unchanged to collectors | any HTTP scheme | `signals` (required) |
| `elastic_bulk` | Elasticsearch bulk API, decisions only | any HTTP scheme | `index` (required) |
| `chronicle_udm` | Google Chronicle UDM, decisions only | `bearer`, `oauth2_client_credentials` | none |
| `sentinel_logs` | Microsoft Sentinel Logs Ingestion (ASIM rows), decisions only | `oauth2_client_credentials`, `bearer` | none |
| `syslog_rfc5425`, `syslog_leef` | Syslog with CEF or LEEF bodies | none | `port`, `use_tls` (both required) |
| `object_storage` | One compressed NDJSON object per batch to an S3-compatible bucket | `aws_sigv4` | none |
| `notification` | Chat and paging channels | none | `channel` (required), `routing_key_secret`, `signing` |
| `smtp_smart_host` | Mail through a smart host | none | `config` (required) |

A destination that names a setting its kind does not declare, omits one it requires, or chooses an authentication its kind does not allow is refused when it is registered.

## Authenticate

Every HTTP kind takes an `auth` block next to `kind`. The value is always a reference to a secret in the keystore, never the secret itself, and the reference is left out of the route digest, so rotating a credential does not hold queued items.

```json
"sink_kind": {"kind": "elastic_bulk", "index": "grdr", "auth": {"scheme": "api_key", "secret_ref": {"store": "keystore", "key": "es_key"}}}
```

| `scheme` | Sends | Fields |
|---|---|---|
| `none` | nothing | none |
| `bearer` | `Authorization: Bearer <secret>` (the word is the kind's own, `Splunk` for `splunk_hec`) | `secret_ref` |
| `api_key` | `Authorization: ApiKey <secret>` (Elasticsearch) | `secret_ref` |
| `basic` | `Authorization: Basic <user:secret>` | `username`, `secret_ref` |
| `header` | `<name>: <secret>` (Datadog, Honeycomb, Grafana Cloud, New Relic and most webhooks) | `name`, `secret_ref` |
| `oauth2_client_credentials` | `Authorization: Bearer <token>` from the token endpoint (Microsoft Entra) | `token_url`, `client_id`, `secret_ref`, optional `scope` |
| `aws_sigv4` | An AWS Signature Version 4 signed request | `access_key_id`, `secret_access_key`, `region` |

The server reuses an OAuth 2 token until half of its lifetime has passed, and reaches the token endpoint under the organisation's egress rules. A `header` name is checked when the destination is registered: `Host`, `Content-Length`, `Content-Type`, `Transfer-Encoding`, `Connection`, the `Webhook-*` signature headers and `Proxy-*` headers belong to the transport and are refused.

## Declare your own sink kind

Point `GRDR_OUTBOX_SINK_MANIFESTS_FILE` at a TOML file. It follows the same trust and size rules as the destinations file, and every replica needs it. Each `[[sink]]` table declares one kind, built from the transports and codecs the server provides. This example adds a receiver that takes OTLP logs and authenticates with a header:

```toml
[[sink]]
kind = "acme_logs"
transport = "http_post"            # http_post | s3_put | syslog | notification | smtp_smart_host
codec = "otlp_json"                # standard_webhook | splunk_hec | otlp_json | otlp_protobuf | elastic_bulk | chronicle_udm | sentinel_logs | syslog_cef | syslog_leef | object_ndjson_zstd
response = "otlp_partial_success"  # http_status | otlp_partial_success | elastic_bulk_items
streams = ["finding", "decision", "approval", "audit"]

[sink.headers]
x-acme-region = "eu1"

[sink.auth]
schemes = ["header", "bearer"]
```

A destination then names `"kind": "acme_logs"`. A kind name already in use is refused unless the declaration is identical, so no file can replace a built-in kind. A vendor that needs a transport or codec the server does not have still needs code.

## Provide a secret (only for kinds that need one)

An `auth` block, a `signing` setting or a `routing_key_secret` names a `secret_ref`. Store its value in the OS keystore:

```sh
printf '%s' "$HEC_TOKEN" | grdr-server --provision-outbox-secret org_acme:hec-token
```

`store: "env"` reads `GRDR_OUTBOX_SECRET_<ORG_DIGEST>_<KEY>` for bootstrap. `ORG_DIGEST` is the first 32 uppercase hexadecimal characters of the SHA-256 of the UTF-8 organisation ID. `KEY` is the reference key and uses ASCII letters, digits and underscores. To let several organisations read one shared variable, the operator names it in a JSON file at `GRDR_OUTBOX_ENV_GRANTS_FILE` (same file rules as the destinations file): `{"grants":[{"variable":"SIEM_TOKEN","organisations":["org_a"]}]}`. An `env` reference whose key is that variable reads it for the listed organisations only; for any other organisation the destination is refused when it is registered (`GRDR-OUTBOX-0001`) and a stored one never resolves. Variable names starting with `GRDR_` cannot be granted. Until the secret exists, the item waits (no attempt is burned) and the destination shows the missing secret as its last error. On Linux the keystore is the kernel keyring: it is lost at reboot, and a container's default seccomp profile (or the Helm `RuntimeDefault` profile) can block it, which the server reports at error level at startup. Use `env` refs in that case.

## Test it

Run the container tests against real services with Docker, or point them at running ones (see `crates/grdr-integrations/tests/support/containers.rs`). They prove wire format only, not compatibility with any vendor product. Set `GRDR_IT_REQUIRE_CONTAINERS=1` to make a missing engine a failure.

## Behaviour to rely on

Failed deliveries retry with backoff, then land in the dead-letter list. Changing only a non-route setting requeues the destination's dead letters; changing the endpoint, sink kind or host constraints keeps them for an explicit replay (#291), even if you later change a setting on the new endpoint. Items still queued when the route changes are held the same way and are never sent to the new endpoint. See `docs/design/25-integrations-imports-exports.md`.
