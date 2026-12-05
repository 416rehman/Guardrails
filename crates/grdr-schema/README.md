# grdr-schema

The fixed definitions that the rest of Guardrails reads at start-up: the Cedar schema, the operating limits, the brand identity and the error-code names.

## Who uses it

Contributors and anyone embedding the decision engine. Operators change values by editing the files under `contracts/`, not this crate.

## What it holds

- The Cedar schemas for the endpoint, console and operator planes, embedded from [`contracts/cedar/`](../../contracts/cedar/), with functions to parse a schema and to check a policy against it.
- The permission catalogue and built-in roles from [`contracts/access/`](../../contracts/access/) (`access::catalogue`), and the Console and Operator Cedar built from them (`access_cedar`): one action and one permit per permission, plus the base forbids.
- The operating limits (timeouts, size caps, retry budgets) embedded from [`contracts/limits.toml`](../../contracts/limits.toml), with a typed loader (`load_embedded_limits`) that rejects invalid files.
- The brand identity (product name, namespaces) and display strings.
- Data classes and capture levels that decide what a record may contain.
- A registry of every field a rule can read.
- `GRDR-SCHEMA-NNNN` error codes.

## Use it

```toml
grdr-schema = { workspace = true }
```

```sh
cargo test -p grdr-schema --locked
```

## Status

The schema version is `v1alpha1` and may change before a stable release. The files are embedded at build time, so a change to `contracts/` needs a rebuild.

## Related

- [`contracts/`](../../contracts/): the files this crate embeds.
- [`grdr-schema-lint`](../grdr-schema-lint/): the tool that checks those files and regenerates the registry.
- [`grdr-core`](../grdr-core/): evaluates policies against this schema.
