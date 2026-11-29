# grdr-compat

Answers "can version A talk to version B?" and "may this install upgrade straight to that release?".

## Who uses it

The updater, the server's preflight checks and release tooling.

## What it does

- Negotiates protocol compatibility between two components from a compatibility matrix (`negotiate_compatibility`), returning a compatible or incompatible outcome with a `GRDR-COMPAT-NNNN` code.
- Parses the support contract in [`contracts/support.toml`](../../contracts/support.toml): the release policy and supported platform baselines.
- Builds and validates the upgrade-path document: which direct jumps are allowed, which are forbidden and the hop sequence for the rest (`validate_direct_transition`, `validate_hop_sequence`).
- Checks that the components in a release manifest agree with each other and reports which component digests changed.

## Use it

```sh
cargo test -p grdr-compat --locked
```

## Related

- [`contracts/support.toml`](../../contracts/support.toml) and [`contracts/upgrade-path.json`](../../contracts/upgrade-path.json): the data it reads.
- [`grdr-updater`](../../programs/grdr-updater/): applies updates after this crate approves the path.
- [`grdr-saas`](../grdr-saas/): uses its version types for cell compatibility.
