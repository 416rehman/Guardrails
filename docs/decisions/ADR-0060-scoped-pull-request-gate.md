# ADR-0060: Scoped pull request gate, full matrix after merge

- Status: accepted
- Decided by: owner (#1431)
- Spine: D-35, D-38, D-63, D-64
- Amends: ADR-0043
- RFC: not required: the CI lanes D-64 and `design/33` already specify, written down for the workflows and the merge queue
- Work items: #1431

## Context
Every pull request ran the whole CI matrix: about 35 checks and 300 runner-minutes, and about three and a half hours from the first check starting to the last one finishing, most of it queued behind other pull requests' jobs. CodeQL, the macOS and Windows builds, the image builds and fuzzing ran on changes that could not affect them. D-64 and `design/33` already say that a pull request builds only the crates whose inputs changed and that the macOS, Windows and kernel matrix runs on `main` and nightly; the workflows had not caught up.

## Decision
1. **Two lanes, one planner.** `scripts/dev/ci-plan.mjs` picks the lane of each CI run from the diff and the labels. Pushes to `main`, the nightly schedule, manual runs and pull requests that touch a `security/trust-core.paths` path or a `[high]` path of `.claude/risk-tiers.toml`, carry `tier:high`, or change the files that decide the lane take the **full lane**: every job on Linux, macOS and Windows, CodeQL included (D-35, D-38). Every other pull request takes the **scoped lane**.
2. **The scoped lane.** The Rust job runs `cargo fmt --all` and then clippy and tests for the touched crates plus every workspace crate that depends on them, found with the touched-crate logic of `scripts/dev/risk-lane.mjs` that `build-pool.mjs verify` uses and `cargo metadata`. A changed file outside any crate that a crate may read makes it test the whole workspace. The light gates of `verify-areas.json` that `.github/ci-jobs.json` lists run for the changed areas. The macOS and Windows runs, the FIPS self-tests and the image and Helm install jobs run only when the change touches their group in `.github/ci-jobs.json`. CodeQL waits for `main`. cargo-deny runs when a manifest or the lockfile changes, zizmor when `.github/` changes, gitleaks always. Fuzzing, the browser extension, the SDK and the kernel object stay scoped by their own paths.
3. **Main is the full gate.** Every push to `main` and the nightly run take the full lane. When the `verify` run of a push to `main` fails, `scripts/dev/merge-queue.mjs` holds every merge until a later run passes, files one fix issue per red streak naming the first failing run and the merged pull request that caused it, and still merges the pull request that closes that issue.

## Consequences
A pull request that touches one crate outside the trust core runs a handful of Linux jobs and finishes in minutes. A defect only the full matrix finds (a macOS-only compile error, an image that no longer builds) is found on `main` instead of on the pull request, and the merge queue stops further merges until it is fixed, so failures do not stack. The lane rules are data in `.github/ci-jobs.json`, a trust-core path, so changing them is reviewed like any gate change.

## Alternatives rejected
- Keeping the full matrix on every pull request: rejected because queue time, not test time, sets how fast changes land, and it contradicts D-64.
- A GitHub merge queue (`merge_group`) running the full matrix before each merge: rejected for now because it serialises merges behind the slowest job; the post-merge run with a hold on red gives the same protection without the wait.
- A second copy of the touched-crate logic in the workflow: rejected because the local gate and CI would drift.
