# grdr-export

Sends Guardrails records to the log and security tools you already use, in each tool's own format.

## Who uses it

The server's outbox, and the conformance suite.

## What it offers

- **Formats**: Splunk HEC (HTTP Event Collector), Elastic bulk, Google Chronicle UDM (unified data model), Microsoft Sentinel Logs Ingestion, OTLP (OpenTelemetry) logs (JSON and Protobuf, with a form for Agent 365), OCSF (an open security event schema) 1.x including Parquet for Amazon Security Lake, syslog (RFC 5424, with TLS delivery per RFC 5425), CEF (a common log line format) and LEEF (another log line format) lines, and generic webhooks and object-storage keys.
- **One OCSF mapping**: every OCSF event Guardrails writes, in a console download or on a stream, comes from `map_ocsf` and the data in [`mappings/ocsf/1.9.0.yaml`](../grdr-schema/mappings/ocsf/1.9.0.yaml) in `grdr-schema`. The mapping file names the OCSF classes and which record goes to which one: an exec is Process Activity (1007), a file action File System Activity (1001), a network connect Network Activity (4001), a web request HTTP Activity (4002), a Finding Detection Finding (2004) and the other agent actions and audit entries API Activity (6003). Every event carries the actor (the agent process and the person, shown as the organisation's identity mode allows), the device and the verdict as OCSF `action_id` and `disposition_id`. Product and vendor come from the brand file. Text an agent wrote is redacted inside the mapper, under the organisation's capture level, so no caller can skip it. Adding a class or moving an action to another class is an edit to the mapping file; [`contracts/ocsf/`](../../contracts/ocsf/) holds the OCSF 1.9.0 schema subset the tests check every event against.
- **Generic delivery**: `deliver_classified` posts a body and reads the reply by a `ResponseClass` (HTTP status, OTLP partial success, or Elasticsearch bulk items), and `deliver_webhook_signed` signs with every key of a rotation overlap. The server declares each sink kind as a manifest over these, so a new destination is data (see [adding a destination](../../docs/extending/adding-an-integration-destination.md)).
- **Signed bundles**: signs an export so the receiver can prove it came from Guardrails (`sign_export_bundle`).
- **Redaction** of fields before they leave. A field is hidden when it holds a secret that the product's content recognisers find ([`packs/lists/content-recognisers.yaml`](../../packs/lists/content-recognisers.yaml), the same list that scans content when it is captured), a credential after an auth scheme such as `Bearer`, a value after a key such as `api_key=`, or a user name and password in a URL. The secret key names (headers, fields and `name=` assignments) and auth schemes are in [`packs/lists/secret-markers.yaml`](../../packs/lists/secret-markers.yaml), the same list the proxy's telemetry receiver uses. Both lists are built in, so a new key format added to them takes effect in the next release. If the lists cannot be loaded, no field content leaves, only its length (`GRDR-EXP-0006`).
- **Safe sending** through the shared outbound transport in [`grdr-egress`](../grdr-egress/): the same address rules, pinned DNS, timeouts and delivery outcome as every other destination.
- **Replay**: builds a replay plan that re-reads stored lake records and formats them again for a sink (`replay_lake_records`).
- A Splunk app package and CIM knowledge objects (`SplunkAppPackage`).

## Use it

```sh
cargo test -p grdr-export --locked
```

## Limits

`deliver_http_post`, `deliver_splunk_hec`, `deliver_webhook_signed`, `deliver_classified`, `deliver_s3_sigv4_put`, `deliver_otlp_http`, `deliver_syslog_rfc5425`, and `deliver_elastic_bulk` are verified in unit tests and against pinned containers (`wiremock`, SeaweedFS, OpenTelemetry Collector, syslog-ng, OpenSearch) when Docker with Linux containers is available. Set `GRDR_IT_REQUIRE_CONTAINERS=1` to fail instead of skipping when Docker is unavailable. Vendor SaaS destinations that require external accounts remain covered via local fixtures and HTTP stand-ins.

## Related

- [`grdr-integrations`](../grdr-integrations/): notifications and governance tools.
- [`grdr-server`](../../programs/grdr-server/): runs the outbox that calls this crate.
