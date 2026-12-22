# contracts

The agreements the rest of the code is built against: message formats, policy schemas, limits, error codes, wording and the support promise. They are data files, so they can be read and checked without running Guardrails.

## Who uses it

Contributors changing behaviour, integrators reading the API, and operators who want to see the limits and the support matrix.

## What is here

| Path | What it holds |
| --- | --- |
| [`abi/`](abi/) | Checked-in C headers and JSON descriptions of the C interfaces |
| [`proto/`](proto/) | Protobuf definitions of every message and service |
| [`cedar/`](cedar/) | The Cedar schemas that policies are written against |
| [`interface/`](interface/) | Words, icons, colours, routes, shortcuts and brand for every screen |
| [`scim/`](scim/) | SCIM 2.0 discovery, schemas, resource types, filter rules and endpoints |
| [`codes/`](codes/) | The register of every `GRDR-<AREA>-<NNNN>` error code |
| `audit_kinds.json` | Every audit entry kind the server records: how long it is kept, what it links to in the console and which repeats are merged |
| `detect-facts.toml` | How the server turns an ingested action into the fields detection rules read: log source, target fields, actor lineage and analyser tag classes |
| `http-routes.toml` | Standards-fixed, browser BFF, vendor callback, and probe HTTP routes outside Connect RPC |
| [`openapi/`](openapi/) | Hand-kept OpenAPI 3.1 specifications for SCIM 2.0 and OAuth 2.0 / OIDC standards routes |
| [`ocsf/`](ocsf/) | The OCSF 1.9.0 classes and objects Guardrails writes, used to check exported events |
| [`ops/`](ops/) | Hosted status feed JSON schema |
| [`lifecycle/`](lifecycle/) | Deprecation schedules and known-issues registers |
| [`plan/`](plan/) | Build-order, precondition, risk, and spike manifests |
| [`legal/`](legal/) | Subprocessor, model-terms, counsel-register, and trademark-clearance records |
| `limits.toml` | Time-outs, size limits, memory budgets and retry policies, with sections for the endpoint, the server, the uplink, the broker and packs |
| `ops-bounds.toml` | Safety bounds for hosted maintenance rollouts, regional concurrency, cell headroom, and usage-ledger retention |
| `cost-model.json` | Unit economics reference scenarios and margin targets for hosted tiers |
| `install.schema.json` | The install settings file (`install.toml`, schema `grdr.install.v1alpha1`) that a silent install carries: profile, update authority, the server to join and where its one-time credential is, update policy and network policy. A test holds it to the keys `grdr_wire::install_file::InstallFile` reads and writes |
| `defaults.toml` | Starting defaults for install profile, capture level, retention periods, privacy profile, network mode, baseline rules and deployment keys, plus option catalogues and override layer precedence |
| `server-boot.toml` | Default server boot configuration keys and their environment variable overrides, shared by `grdr-server`, `grdr server preflight`, and every install shape |
| `architecture.toml` | Which crate sits in which layer, and which layer may depend on which |
| `surfaces.toml` | The stability of each public crate and interface (all `experimental` today except one `internal`) |
| `support.toml` | The support promise: supported operating systems, Kubernetes, databases, buses and object stores, and the compatibility matrix |
| `upgrade-path.json` | Generated from `lifecycle.toml`: which version upgrades are allowed directly and which need intermediate hops |
| `plans.toml` | Quotas, retention, regions and support terms of the Free, Team, Enterprise, Provider wholesale and Self-hosted support plans. No plan switches a feature on or off |

## Use it

Check the contracts:

```sh
cargo run -p grdr-schema-lint -- check
node scripts/check-architecture.mjs
```

Regenerate what is derived from the interface files:

```sh
cargo run -p grdr-interface-gen
```

## Status

All message packages and schemas are at `v1alpha1`: they can still change before a stable release. Changes to a public contract go through an RFC; see [`rfcs/`](../rfcs/).

## Related

- [`grdr-schema`](../crates/grdr-schema/), [`grdr-proto`](../crates/grdr-proto/), [`grdr-compat`](../crates/grdr-compat/): the crates that read these files.
