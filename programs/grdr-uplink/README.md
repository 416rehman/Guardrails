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

## Managed endpoint setup

Provision the daemon's enrolment record with the fleet's HTTPS origin, deployment ID and public verification key. For first enrolment, place `uplink-config.json` in the daemon's private data directory with `server_url`, `deployment_id` and `enroll_token`. The origin and deployment ID must match the enrolment record. The daemon gives the uplink a short-lived transport key over the inherited channel. The uplink presents the secret only after verifying that the fleet requires enrolment. Once the device checks in, remove the file. Later reports use the device credential.

## Related

- [`grdr-daemon`](../grdr-daemon/): hands it data and starts it.
- [`grdr-server`](../grdr-server/): the other end.
