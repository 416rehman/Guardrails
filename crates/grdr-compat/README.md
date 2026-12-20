# grdr-compat

Answers "can version A talk to version B?" and "may this install upgrade straight to that release?".

## Who uses it

The updater, the server's preflight checks and release tooling.

## What it does

- Negotiates protocol compatibility between two components from a compatibility matrix (`negotiate_compatibility`), returning a compatible or incompatible outcome with a `GRDR-COMPAT-NNNN` code.
- Parses [`lifecycle.toml`](../../lifecycle.toml) (release lines, canonical channels, hop/rollback/skew bounds) and [`contracts/support.toml`](../../contracts/support.toml) (supported OS, database, Kubernetes and component baselines).
- Generates and validates [`contracts/upgrade-path.json`](../../contracts/upgrade-path.json) (`upgrade-path-gen`): which direct jumps are allowed, which are forbidden, the stepped hop sequence and operator remediation steps (`validate_direct_transition`, `validate_hop_sequence`).
- Judges an upgrade for the operator console (`evaluate_release_upgrade`): the target must be in the release catalogue (`ReleaseCatalogue`, read from `grdr.release-manifest.v1` files), the path from the running version must fit the hop limit, a changed schema or wire major is reported, and every daemon version the fleet reported is checked against the supported window. Each blocker names its fix.
- Checks that the components in a release manifest agree with each other and reports which component digests changed.

## Use it

```sh
cargo test -p grdr-compat --locked
cargo run -p grdr-compat --bin upgrade-path-gen --locked -- --check
```

## Related

- [`lifecycle.toml`](../../lifecycle.toml), [`contracts/support.toml`](../../contracts/support.toml) and [`contracts/upgrade-path.json`](../../contracts/upgrade-path.json): the contracts it reads and validates.
- [`grdr-updater`](../../programs/grdr-updater/): applies updates after this crate approves the path.
- [`grdr-saas`](../grdr-saas/): uses its version types for cell compatibility.
