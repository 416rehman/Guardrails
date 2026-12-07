# Connector component interface

Choose the world that matches your connector’s entry point and export that function. The interface lists the available host functions. Import only the ones the connector uses, and declare the required grants in the signed manifest.

Entry points exchange UTF-8 JSON as byte lists. Deliver takes a batch array, poll takes the cursor, transform takes one record and returns an array of records, plan takes the desired configuration, and apply takes a plan. Byte lists keep the same representation for delivery data, cursors, and plans.

- `send` needs the egress grant. Pass a JSON request with `method`, `url`, `content_type`, `headers` (an object), and `body` (an array of bytes). The result contains the HTTP status and body.
- `sign` needs the sign grant. The named secret is used for `hmac-sha256` or is the base64 Ed25519 seed for `ed25519`.
- `kv-get` and `kv-put` need the state grant. Values belong to one connector instance and are committed on successful invocation.
- `emit` needs the emit grant. Each call accepts one JSON record and returns it to the caller with connector provenance when the invocation succeeds.
- `now` returns Unix time in milliseconds, and `random` returns a host-generated 64-bit value. `log` counts a message for the invocation report and discards its text.
