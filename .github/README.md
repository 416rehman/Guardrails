# .github

GitHub settings for this repository: the CI workflows, the reusable CI actions, the issue and pull request templates and the install smoke tests.

## Who uses it

Contributors, to see what runs on their pull request, and maintainers.

## What is here

| Path | What it holds |
| --- | --- |
| `workflows/` | The CI workflows, listed below |
| `codeql/` | CodeQL analysis configs: PR-scoped fast config and full scheduled config |
| `actions/` | Reusable actions with Python tests: `install-tool` (downloads a pinned tool and checks its checksum and signature), `pins` (reads tool and image pins from `security/supply-chain/build-tools.toml`), `ci-plan` (runs `scripts/dev/ci-plan.mjs` from a pull request's base commit, so a pull request cannot pick its own lane) and `tree-paths` (reads the Rust toolchain pinned in `rust-toolchain.toml`, and checks which paths a change touches) |
| `install-smoke/` | The Python driver and fixtures for the install smoke test that `install-smoke.yml` runs on Linux, macOS and Windows |
| `ISSUE_TEMPLATE/` | Forms for bug reports, feature requests and security work items. Report a vulnerability as described in [`SECURITY.md`](../SECURITY.md), not here |
| `PULL_REQUEST_TEMPLATE.md` | The pull request description template |
| `CODEOWNERS` | Who reviews which paths |
| `dependabot.yml`, `zizmor.yml` | Dependency update and workflow-lint settings |
| `ci-jobs.json` | Which heavy CI jobs a scoped pull request runs, which files outside the crates each Rust package reads, and which workflows on `main` hold the merge queue when they fail; read by `scripts/dev/ci-plan.mjs`, `scripts/dev/main-health.mjs` and `actions/ci-scope/ci_scope.py` |

## Workflows

| Workflow | What it does |
| --- | --- |
| `verify` | Format, lint and tests on each operating system the plan job selects; `cargo-deny`; the light gates of the changed areas; the web console end-to-end tests. `scripts/dev/ci-plan.mjs`, from the base commit, picks the lane: pushes to `main`, the nightly run, trust-core or high-tier pull requests and pull requests that close a `tier:high` issue run the full matrix, other pull requests test only the touched crates and their dependents on Linux (ADR-0060) |
| `docs` | The repository rules for pull requests (`.claude/hooks/docs-check.mjs --ci`), the hook tests, and the architecture, licence-header and deployment checks |
| `docs-site` | Builds, link-checks and deploys the static documentation site under `resources/docs/` to GitHub Pages |
| `branch-check` | Branch name and pull request hygiene |
| `scan` | Secret scan (gitleaks), workflow lint (zizmor), dependency scan (osv-scanner) and source scan (Semgrep) |
| `codeql` | CodeQL code scanning on `main`, nightly and full-lane pull requests |
| `scorecard` | Weekly OpenSSF Scorecard check against the floor in `security/scorecard.toml` |
| `fuzz` | Fuzz targets with ClusterFuzzLite |
| `dast` | A ZAP scan of a running server |
| `install-smoke` | Build, install and uninstall on Linux, macOS and Windows runners |
| `lab` | Manually started end-to-end runs on real machines |
| `release-please` | Release pull requests, tags and signed releases |
| `root-ceremony` | The project update root ceremony, run in the `release-signer` and `rebuilder` environments (`deploy/release/README.md`) |

## Use it

To run the main checks locally before you push, see [`CONTRIBUTING.md`](../CONTRIBUTING.md) and the commands in [`AGENTS.md`](../AGENTS.md):

```sh
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo deny --config security/deny.toml check
node scripts/dev/build-pool.mjs verify --cwd <wt>
node scripts/check-docs.mjs
node scripts/check-architecture.mjs
```

Site checks for `resources/docs/` run in `.github/workflows/docs-site.yml` and locally via `node scripts/dev/build-pool.mjs verify --cwd <wt>` (the `docs` verify area, which runs `pnpm --dir resources/docs run check`). `node scripts/check-docs.mjs` validates the remaining repository lifecycle and data contracts.

## Related

- [`scripts/`](../scripts/) and [`security/`](../security/): what the workflows run and read.
