# grdr-egress

The one way Guardrails sends data out to other systems: SIEM exports, chat and paging alerts, webhooks and mail all go through it, so every destination follows the same address rules and timeouts.

## Who uses it

`grdr-export` (SIEM and log sinks, syslog) and `grdr-integrations` (notifications, pollers, mail), and through them the server's outbox.

## What it offers

- **Address rules**: public destinations only by default. Loopback, private, link-local and other special-use space is the same set the `grdr-wire` dialer refuses; cloud metadata addresses and names are refused always.
- **Allowed internal ranges**: an organisation administrator may allow internal ranges (CIDR) for on-site destinations, for example an air-gapped SIEM (`OrgEgressSettings`). Plain `http` and syslog without TLS are accepted only inside those ranges.
- **Pinned DNS**: a destination is resolved once, every address is checked, and the connection goes to the checked address (`pin_url`, `pin_host_port`). Redirects are refused.
- **Timeouts and caps** from `[egress.delivery]` in `contracts/limits.toml`, with organisation overrides inside its bounds (`EgressPolicy`).
- **TLS** with the operating system's roots (`default_tls_client_config`, `connect_tls`), or explicit PEM CA roots attached via `EgressPolicy::with_custom_ca_pem` for private on-site endpoints.
- **Enrolment checks** for `grdr join`: the server's TLS is checked against the root an enrolment file handed over, the public roots, or a pinned certificate key fingerprint (`EnrolmentTlsTrust`), and the server's signed enrolment offer is returned for the caller to verify. Enrolment requests use the machine's configured proxy when there is one; the proxy then resolves the server name, so the caller's check of resolved addresses (no loopback, link-local or cloud metadata addresses) covers only names and literal addresses, and TLS alone decides which server receives the key.
- **One delivery outcome** for every destination (`DeliveryOutcome`). An HTTP answer of 2xx is delivered; 408, 425, 429 and 5xx are retried; any other answer is final. A single `Retry-After` header, in whole seconds or as an RFC 9110 HTTP date (IMF-fixdate, RFC 850 or asctime in GMT, measured against the response `Date` header when present), tells the outbox how long to wait before the next try.

## Use it

```sh
cargo test -p grdr-egress --locked
```

## Related

- [`grdr-wire`](../grdr-wire/): the dialer whose internal address definition this crate shares.
- [`grdr-export`](../grdr-export/), [`grdr-integrations`](../grdr-integrations/).
