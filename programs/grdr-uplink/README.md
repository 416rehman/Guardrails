# grdr-uplink

The program that sends an endpoint's data to the Guardrails server and fetches updates and instructions back.

## Who uses it

The daemon starts it. Operators can run its checks by hand.

## Use it

```sh
cargo run -p grdr-uplink -- self-test
cargo run -p grdr-uplink -- check-egress --uri <url> --isolated --allow <host>
cargo run -p grdr-uplink -- herd-sim --devices 1000000 --cells 100 --duration-secs 1200
```

- `self-test` checks the clock, the schedule defaults and the HTTP client set-up.
- `check-egress` tests whether a destination, with its resolved addresses, passes the outbound policy. In isolated mode only allow-listed hosts pass.
- `herd-sim` runs a simulator of a very large fleet to test how reconnects and schedules spread out (`--devices`, `--cells`, `--duration-secs`).
- `daemon-worker` is how the daemon runs it; it is not meant for hand use.

## What it does

- Runs without elevated privileges and talks only to the server address it is given.
- Signs requests with HTTP message signatures (RFC 9421), spreads reconnect times with jitter and back-off, and keeps separate lanes for different kinds of traffic.
- Uses an allow-list and pinned server keys.
- Sends spooled records to the server's `IngestService/PushBatch`, one lane and one unbroken run of sequence numbers at a time, with the device epoch the daemon names in `flush_spool`. A record is a decision receipt, an action attempt or a gap record that explains a range the spool lost. The uplink moves a lane's watermark only to the contiguous `acked_through` of a signed reply for its own device, so a reply that reports `gap_detected` leaves the spool holding what the server has not confirmed.

## Managed endpoint setup

Run `grdr join <server>` with the `enrol.toml` from the console (`--enrol-file`), or the enrolment key in `GRDR_ENROL_KEY` or a `--key-file`. The command proves the key to the server, and the service writes the enrolment record and a private `uplink-config.json` with the server origin, deployment ID and key, then starts the uplink. The service deletes `uplink-config.json` when the join settles, is rolled back or is cancelled, and at start when no join is running. The daemon gives the uplink a short-lived transport key over the inherited channel. The uplink presents the key only after the server says the device is not enrolled yet. When the first check-in verifies, the join is complete; if the server refuses the key or the join times out, the service restores the previous record and deletes the key. Later reports use the device credential.

When the server's TLS root or certificate key is pinned, the uplink also admits that server's own private or loopback address, and nothing wider. Key pins with no CA certificate (`grdr join --server-fingerprint`) make the pinned key the trust anchor: the server certificate needs no chain to a root, and its key must match a pin. Through an HTTPS proxy, the uplink still checks the server's certificate against the pinned root and SPKI pins. The check-in reply tells the service whether the machine is admitted or waits for approval. HTTP 403 and 410 answers are final policy refusals (`GRDR-UPLINK-0016`) and are not retried; HTTP 401 (`GRDR-UPLINK-0017`) is unauthenticated; other non-success HTTP statuses (including 404, 408, and 429) are retryable transport failures (`GRDR-UPLINK-0013`).

## Related

- [`grdr-daemon`](../grdr-daemon/): hands it data and starts it.
- [`grdr-server`](../grdr-server/): the other end.
