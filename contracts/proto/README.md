# proto

The Protobuf definitions of every message and service in Guardrails: the API the web Console and Operator call, and the messages the endpoint programs exchange.

## Who uses it

Integrators who call the server's API, and contributors who change a message.

## What is here

40 `.proto` files under `grdr/`, one folder per package (all at version `v1alpha1` except `bootstrap`, which is `v1`):

- `api/`: the services the server offers, one package each: `overview`, `inventory`, `verdict`, `policy`, `activity` (sessions, Activity reads under a `Lens`, and saved views), `tenancy` (users, roles, service accounts and support access), `response`, `surfaces`, `operations` (long-running work) and `operator`.
- `common/`: shared enums, identifiers, resources and options (including how a field is classified and redacted, and whether it can be grouped, faceted, compared or rolled up), and `Coverage`, which says how complete an answer is.
- Messages for the pieces of the product: `decide`, `decision`, `event`, `entity`, `finding`, `fleet`, `identity`, `ingest`, `inventory`, `assurance`, `export`, `feed`, `provider`, `local`, `embed` and `bootstrap`.
- `buf.yaml` and `buf.gen.yaml`: the settings for the `buf` tool. Generation produces an OpenAPI description through `protoc-gen-connect-openapi`.

The server speaks these over Connect (HTTP with Protobuf or JSON); the Rust types are in [`grdr-proto`](../../crates/grdr-proto/).

## Use it

Run the protobuf gate (lint, breaking comparison against `main`, OpenAPI regeneration, and generated-file drift check):

```sh
node scripts/dev/proto-gate.mjs
```

The gate installs the pinned `buf` and generator plugins into `target/tools/bin` when absent, checks `STANDARD` and `COMMENTS` lint rules (`disallow_comment_ignores` is enabled so inline ignores do not silence findings), checks `WIRE_JSON` compatibility across all packages (`FILE` for `grdr/kit`), regenerates OpenAPI specifications under `gen/openapi/`, and fails if the OpenAPI files drift from committed output. The descriptor set that Rust code embeds is not committed: `grdr-proto` compiles it from these files whenever it builds, so a `.proto` file that does not compile fails the build. Deliberate pre-release breaking changes fail locally and require the `contract:breaking` pull request label in CI.

Check the files against their compiled descriptor and schema rules:

```sh
cargo run -p grdr-schema-lint -- check
cargo test -p grdr-proto --locked
```

Call a running server (the example uses the JSON encoding the health check uses):

```sh
curl "http://127.0.0.1:8787/grdr.api.overview.v1alpha1.OverviewService/GetHealth?encoding=json"
```

## Status

Everything is `v1alpha1`. Messages can change before a stable release, and a breaking change needs an accepted RFC (see [`rfcs/`](../../rfcs/)).

## Related

- [`grdr-server`](../../programs/grdr-server/): serves the `api` packages.
- [`web/packages/api`](../../web/packages/api/): the browser client.
