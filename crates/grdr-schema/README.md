# grdr-schema

The fixed definitions that the rest of Guardrails reads at start-up: the Cedar schema, the operating limits, the brand identity and the error-code names.

## Who uses it

Contributors and anyone embedding the decision engine. Operators change values by editing the files under `contracts/`, not this crate.

## What it holds

- The Cedar schemas for the endpoint, console and operator planes, embedded from [`contracts/cedar/`](../../contracts/cedar/), with functions to parse a schema and to check a policy against it. They sit behind the default `cedar` feature, so a build script or WebAssembly build that needs only the brand turns default features off.
- The permission catalogue and built-in roles from [`contracts/access/`](../../contracts/access/) (`access::catalogue`), and the Console and Operator Cedar built from them (`access_cedar`, under the `cedar` feature): one action and one permit per permission, plus the base forbids.
- The operating limits (timeouts, size caps, retry budgets) embedded from [`contracts/limits.toml`](../../contracts/limits.toml), with a typed loader (`load_embedded_limits`) that rejects invalid files. They include the lifetimes and size budgets of the release's TUF metadata (`[release_tuf]`).
- The only reader of the brand file [`contracts/interface/brand/brand.toml`](../../contracts/interface/brand/brand.toml): `brand::embedded()` returns the typed `BrandManifest` built into the binary, `BrandManifest::parse` reads a replacement brand and refuses one that changes the wire namespace, and every refusal carries a `GRDR-BRAND-NNNN` code naming the key at fault. `BrandManifest::literals` lists the names and domain the ARCH-009 scan looks for in source code, and `windows_scm_services` the Windows services the installer creates, the only names a client trusts to host the product's pipe.
- The health registry [`schema/health.toml`](../../schema/health.toml) as `health`: the conditions the daemon reports (`sensor-reduced`, `sensor-unavailable`) with their severity and scope, and every `SensorReasonCode`. Both are generated into `src/health/generated.rs`, and a test fails when that file drifts from the registry. A code is the one key shared by the registry, its language tokens and the daemon output.
- The setup checklist of each persona from [`contracts/interface/setup.toml`](../../contracts/interface/setup.toml) (`setup::SetupLists`): step ids, language tokens and the stored fact that completes each step. A step resolves to done only when its fact reads `Met`, so a surface that cannot read a fact never shows it as done.
- The cold tier port (`cold_store::ColdStore`) that the session hot caches in `grdr-session-join` spill to and `grdr-store-local` implements, so neither crate links the other.
- The SCIM 2.0 contract from [`contracts/scim/`](../../contracts/scim/) (`scim::scim_contract`): protocol bounds, `ServiceProviderConfig`, resource types, schemas, filterable attributes and endpoints, which the server serves as discovery documents and uses to parse filters.
- The mapping manifests under [`mappings/<dialect>/<version>.yaml`](mappings/) (`grdr.export-mapping.v2`), their loader and the kit mapper, behind the `mapping` feature (on by default; `grdr-export` turns it on). `mapping::embedded_manifests` parses every shipped file and fails if one is bad. `mapping::map_kit_event(event, manifest)` writes one OCSF event from the ProtoJSON form of a telemetry-kit event, from the `kit:` section of the OCSF manifests. The loader checks every binding against the field registry and refuses a manifest that binds a verdict (`security_control`, `disposition`, `adr.decision`), reads another event's fields or holds content fields; the mapper writes only what the capture level and the envelope's redaction record let through.
- Data classes and capture levels that decide what a record may contain.
- A registry of every field a rule can read.
- `GRDR-SCHEMA-NNNN` error codes.

## Use it

```toml
grdr-schema = { workspace = true }                       # brand, limits, privacy
grdr-schema = { workspace = true, features = ["cedar"] } # also the Cedar schemas
grdr-schema = { workspace = true, features = ["mapping"] } # also the mapping manifests and the kit mapper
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
