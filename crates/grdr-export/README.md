# grdr-export

Sends Guardrails records to the log and security tools you already use, in each tool's own format.

## Who uses it

The server's outbox, and the conformance suite.

## What it offers

- **Formats**: Splunk HEC (HTTP Event Collector), Elastic bulk, Google Chronicle UDM (unified data model), Microsoft Sentinel Logs Ingestion, OTLP (OpenTelemetry) logs (JSON and Protobuf, with a form for Agent 365), OCSF (an open security event schema) 1.x including Parquet for Amazon Security Lake, syslog (RFC 5424, with TLS delivery per RFC 5425), CEF (a common log line format) and LEEF (another log line format) lines, and generic webhooks and object-storage keys.
- **Signed bundles**: signs an export so the receiver can prove it came from Guardrails (`sign_export_bundle`).
- **Redaction** of fields before they leave. A field is hidden when it holds a secret that the product's content recognisers find ([`packs/lists/content-recognisers.yaml`](../../packs/lists/content-recognisers.yaml), the same list that scans content when it is captured), a credential after an auth scheme such as `Bearer`, a value after a key such as `api_key=`, or a user name and password in a URL. The header names, auth schemes and keys are in [`packs/lists/secret-markers.yaml`](../../packs/lists/secret-markers.yaml). Both lists are built in, so a new key format added to them takes effect in the next release. If the lists cannot be loaded, no field content leaves, only its length (`GRDR-EXP-0006`).
- **Safe sending** through the shared outbound transport in [`grdr-egress`](../grdr-egress/): the same address rules, pinned DNS, timeouts and delivery outcome as every other destination.
- **Replay**: builds a replay plan that re-reads stored lake records and formats them again for a sink (`replay_lake_records`).
- A Splunk app package and CIM knowledge objects (`SplunkAppPackage`).

## Use it

```sh
cargo test -p grdr-export --locked
```

## Limits

The formatters are tested against fixtures and stand-ins. Sending to each vendor's live service needs your own account and is not exercised in this crate's tests.

## Related

- [`grdr-integrations`](../grdr-integrations/): notifications and governance tools.
- [`grdr-server`](../../programs/grdr-server/): runs the outbox that calls this crate.
