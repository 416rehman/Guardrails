# grdr-bus-nats

A message bus on NATS JetStream (a message-queue system), for large installations where many servers share one stream of events.

## Who uses it

The server in the `distributed` profile.

## What it offers

`NatsJetStreamBus` implements the `BusPort` trait from [`grdr-ports`](../grdr-ports/). It talks the NATS wire protocol itself (no NATS client library), and covers:

- connection settings (`NatsConfig`) with plain or TLS transport and a listener policy;
- authentication with NKey credential files;
- stream creation with a size cap and a discard policy (`JetStreamStreamSpec`);
- batched publishing, with subjects named per organisation, stream and partition;
- a readiness check (`NatsJetStreamBus::check_connectivity`) that completes a verified TLS handshake and asks JetStream for the account's limits (`JetStreamAccountReport`, which also carries the server's release from its INFO greeting), so `grdr server preflight` fails when JetStream is off or the release is untested;
- `open_listener_ports`, which reports which of the given ports the NATS host answers on, so preflight can refuse a server with its leafnode or MQTT listener open.

## Use it

```sh
cargo test -p grdr-bus-nats --locked
```

The tests start a local stand-in server on a loopback port, so they do not need NATS installed.

## Limits

The supported NATS version is listed in [`contracts/support.toml`](../../contracts/support.toml). The tests use a stand-in, not that real server.

## Related

- [`grdr-bus-log`](../grdr-bus-log/): the simpler bus for single-node installs.
- [Server profiles](../../resources/docs/content/guides/server-profiles.md).
