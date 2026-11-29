# security

The project's own security records and supply-chain rules: what we build against, which dependencies and licences we allow, and which checks run in CI. To report a vulnerability, follow [`SECURITY.md`](../SECURITY.md) in the repository root; do not open a public issue.

## Who uses it

Contributors changing dependencies or build tooling, reviewers, and customers who want to see how the project governs its supply chain.

## What is here

| Path | What it holds |
| --- | --- |
| `threats.yaml` | The threat model as data: trust boundaries, stages of an attack and the classes of adversary considered |
| `requirements.yaml` | The security requirements, each naming the components it applies to |
| `deny.toml`, `deny.embedded.toml` | `cargo-deny` rules: banned crates, advisories and the licence allow-list. The `embedded` file is the stricter permissive-only profile for the lowest layers |
| `osv-scanner.toml` | Settings for the OSV (open vulnerability database) vulnerability scan, including any reviewed exceptions |
| `scorecard.toml` | The minimum OpenSSF Scorecard score the weekly check enforces |
| `breakers.toml` | Limits on automated security review: the maximum rounds and who may release |
| `fuzz-targets.toml` | The register of fuzz targets, what each covers and when it runs |
| `unsafe-register.toml` | A list of every non-test `unsafe` block in the workspace, with its location. An unlisted `unsafe` item fails the architecture check |
| `trust-core.paths` | The paths whose changes get the strictest review |
| `supply-chain/` | Supply-chain policy: licence classes and file headers, build tools pinned by version and digest, admitted dependencies, `cargo-vet` settings, secret-scanning rules, and sources that must not be copied from |

## Use it

```sh
cargo deny --config security/deny.toml check
node scripts/check-architecture.mjs
node scripts/licence-lint.mjs
```

## Related

- [`fuzz/`](../fuzz/): the fuzz targets registered here.
- [`.github/workflows`](../.github/workflows/): CI jobs that run these checks.
- [`scripts/`](../scripts/): the checking scripts.
