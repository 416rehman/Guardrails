# grdr-conformance

A test library that checks the finished pieces behave the way Guardrails promises, across crate boundaries.

## Who uses it

Contributors and CI. It is not part of any shipped program.

## What it checks

- Requirements R1 to R9 of the Cloud Security Alliance AARM (a Cloud Security Alliance specification for agent runtime control) specification (`run_aarm_r1_to_r9`), using the main engine and the reference model in [`grdr-policy-ref`](../grdr-policy-ref/).
- Broker limits and the fail-safe path (`run_broker_and_bounds_checks`): deadlines, merge order and the hook's exit time.
- Containment and rule compile-down checks.
- Air-gap bundle checks (`run_airgap_s31_checks`).
- Shared-host attribution checks (`run_s08_shared_host_attribution_checks` and example `s08_scorecard`).
- Content packs: the manifest, signatures and trust roots, the policy test vectors, the detection fixtures, the credential locator and the compliance pack.
- `run_full_conformance_suite` runs the scenarios and returns a `ConformanceReport`.

## Use it

```sh
cargo test -p grdr-conformance --locked
```

## Related

- [`packs/`](../../packs/): the content it validates.
- [`grdr-policy-ref`](../grdr-policy-ref/): the independent reference implementation.
