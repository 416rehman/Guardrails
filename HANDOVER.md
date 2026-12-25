# Guardrails: handover to cloud sessions (2026-12-25)

Read `AGENTS.md`, `CLAUDE.md` and `docs/product/MANDATE.md` first: every rule there applies unchanged. This file holds only what lived on the old development machine and is not in the repository. It lives on the branch `rescue/2026-12-25-handover`, beside `LOCAL-WORK.md` and `patches/`. Read it with `git fetch origin rescue/2026-12-25-handover` and `git show FETCH_HEAD:HANDOVER.md`. Never merge that branch.

## The job
Drive every open issue and PR in `416rehman/Guardrails` to completion, highest priority and tier first (the order in `AGENTS.md` "Priority and tier first"). The owner is away: decide yourself, never lose work. Spending money (paid cloud compute, Fleets) needs the owner's OK; it was declined before. Stop and save state when weekly usage reaches 98%.

## Rules that were set outside the repository
- **Commits:** one Conventional Commit line, at most 72 characters, no body, no trailers, no AI credit. Before committing source, do a cleanup pass on the staged diff: delete narration and change-log comments, plain names (no "sentinel", "guard", "robust", "ensure", no em dashes in comments), constants at the top, types before the code that uses them, no dead code or duplicated helpers. On the old machine a hook enforced this; here it is on you.
- **Skills first:** interface work starts with `.claude/skills/ui-architect`, then `grdr-interface` and `signs-of-ai-design`; product, API, CLI and architecture work starts with `.claude/skills/product-quality-engineering`. Both are in the repo.
- **Generated output** (builds, logs, test reports) stays out of the repo and is deleted when the task ends.
- **On GitHub never write** (D-62: weaknesses in our own code go to private intake): exploit, attack vector, security advisory, suspected vulnerability, GHSA or CVE ids. Never paste secrets. Advisories stay private drafts.
- **Owner holds:** do not change Windows Firewall settings (wait for #878 / PR #886). #771 (post-quantum) stays an issue only.
- **Elevated Windows checks** (WFP and filter tests, drivers, services, installers, daemon plus server end-to-end) ran in a local VM. The cloud has none: mark those checks "pending VM" in the PR and carry on.
- **Reviews:** foundational and trust-core PRs (`AGENTS.md` "Bottom-up foundations") need an independent review with the `high` model reporting 0 blocking and 0 hardening on the final commit before they leave draft. Write a PR body verdict line only for a review of that exact commit, otherwise `Review verdict: pending`. Round 2 and later review only the delta since the last reviewed commit.

## Environment differences
- **Build pool** works anywhere. Unset, it uses `~/.cache/guardrails-build` (`GRDR_BUILD_ROOT`), `<repo>/.worktrees` (`GRDR_WT_ROOT`) and `~/.cache/guardrails-state` (`GRDR_SHIP_STATE_DIR`). kache is optional: found on PATH or skipped (`GRDR_NO_KACHE=1` forces off).
- **macOS-only code** (for example `crates/grdr-peer-os/src/unix_proc/macos_group.rs`) does not build off a Mac: `aws-lc-sys` needs Apple's C compiler. The CI macOS job is the test, and CI skips the heavy jobs while a PR is a draft.
- **Repo hooks run in cloud sessions too** (`.claude/hooks/`). The security-audit hook refuses Bash with `$VAR` loops, `${...}` or `$(...)`: put dynamic logic in a script file and run that. Run commit, fetch or rebase, and push as separate calls. `review-check.mjs` enforces the 3-failed-rounds reconsider gate.
- **Review round counts** lived in each worktree's `.git/worktrees/<name>/grdr-review-rounds.json` and do not come with a clone. Current counts are in the PR table below; record new rounds with `node .claude/hooks/review-check.mjs --cwd <wt> --record --verdict pass|fail --sha <sha> --blocking n --hardening n --summary "..."`.
- **Wave audit is overdue.** The audit watermark lived on the old machine: last audited sha `02ffd29ccb1155a1518e29921af367a629ee105f` (wave of 2026-12-14). By 56869b40 there were 139 commits since, 104 of them trust core, and more have merged. Run it from that sha: `node scripts/dev/batch-audit.mjs plan --to origin/main --write`, then the planned audits, then `mark`. In a fresh clone, first write the watermark file (`batch-audit-watermark.json` in the state dir) with that sha, or the plan starts from the wrong place.
- **Merge queue and merge train** are long-running watchers (`node scripts/dev/merge-queue.mjs --watch --include-open`, `node scripts/dev/merge-train.mjs --watch`). Run them in one session that stays up, or merge by hand with `gh pr merge <n> --squash --match-head-commit <sha>` once a PR is green and ready.

## State of main
Head `1e8a83a2` (#1460). Merged in the last two days: #1162, #1264, #1323, #1460, #1500, #900.

`7ce03b1f chore(dev): merge train 2ea48be2f669 (#1522)` is a merge-train PR that was merged into main by mistake. It came from an old merge queue the Antigravity app started on 12/19 on the old machine (node `merge-queue.mjs --watch`). That code predates the check that skips train PRs. The train's tree was main plus #1460, which then merged on its own, so main's content is right. Leave the history alone (no force push to main). Stop that old queue (the owner's machine).

## Open PRs and the next step for each
Ready but conflicting with main: merge `origin/main`, resolve, regenerate generated files (never hand-merge them: `node scripts/dev/resolve-generated.mjs --pr <n>` handles PRs whose only conflicts are generated files), verify, push.
- 1054, 1073, 1144, 1149, 1184, 1203, 1205, 1215, 1216, 1237, 1245, 1304, 1347, 1354, 1386, 1392, 1393, 1450, 1462, 1474, 1477, 1496, 1499.
- 1075: also fails `package-smoke (windows msi)`; read that job and fix what the PR causes.
- 1367: also fails `fmt, clippy and tests (ubuntu-26.04)`.
- A worktree with a saved patch for any of these is listed under "Local work saved" below.

Dependencies:
- **1521** (Dependabot cargo group, 20 updates): `aws_config::BehaviorVersion::v2026_11_17` is deprecated (use `v2026_12_14`, which changes the default identity cache), so `grdr-keys` does not compile under `-D warnings`. cargo-deny fails "advisory-not-detected": remove the advisory exception that no longer matches. The closed #1433 had the same change; its open review item is posted on #1521. The replacement test must fail with the old identity cache and pass with the new one. #1433's unfinished diff is in the saved patches.
- **1409** (Dependabot cargo-major group): review round 1 failed (findings posted on the PR); conflicting; a partial fix is in the saved patches.

Drafts:
| PR | Where it stands | Next |
|---|---|---|
| 1508 | macOS fix pushed at f0417104: `proc_listpgrppids` returns a pid count, not bytes (cause in the PR comments). "Docs rules of design/34" fails: the unsafe ranges moved. | Run `node scripts/check-architecture.mjs --write-unsafe-ranges`, commit, push. Delta review of d2780e48..f0417104 (last review passed at d2780e48, 0 failed rounds), then ready, so the macOS job runs. |
| 1509 | Round 1 failed (3 blocking, 3 hardening, posted on the PR); 1 failed round | Finish the fixes (partial work in saved patches), round 2 |
| 1437 | Round 7 failed and was fixed at bc62e042 (findings posted on the PR). Approach epoch 3 after a reconsider, 1 failed round in this epoch | Delta review d85b17cf..bc62e042 |
| 869 | Clean review at 1a81ee4d; head moved by main merges; conflicting | Resolve, delta review, ready |
| 1336 | Clean review at 180933df; head cee38861 | Delta review, ready |
| 1395 | Round 3 sign-off at e4587e18; head f60543f8; conflicting | Resolve, delta review, ready |
| 1476, 1485 | Never reviewed; conflicting | Resolve, round 1 |
| 1513, 1516 | Never reviewed | Round 1 |

1143 is the release-please PR: leave it.

## Issues filed in the last run
#1486 (macOS process-group test, fixed by #1508), #1487, #1493, #1510, #1515 (hook timing test, p2), #1517 (run the dev-script and hook test suites in CI, p1), #1520 (trust-core scripts start scripts that are not trust core, p2).

## Local work saved
The old machine's worktrees were saved to GitHub before it stopped being used. `LOCAL-WORK.md` beside this file has the full tables; nothing was rebased or rewritten.
- **117 branches under `rescue/2026-12-25/`**: worktree HEADs holding commits that no other branch on GitHub had.
- **66 patches in `patches/`** on this branch: uncommitted work. Each file names its base commit. Apply with `git checkout <base>`, then `git apply --index <file>`. Secret-looking files were left out.

What matters for open PRs:
- **Local commits that never reached the PR branch:** #1073, 1075, 1144, 1149, 1203, 1205, 1215, 1216, 1237, 1245, 1304, 1354, 1392, 1393, 1450, 1462, 1474, 1476, 1477, 1485, 1496, 1499, 1509. `LOCAL-WORK.md` names each one's rescue branch. Before merging main into one of these PRs, fetch its rescue branch and check that it descends from the PR head: `git merge-base --is-ancestor origin/<pr-branch> FETCH_HEAD`. Read the extra commits, and push the ones that hold up to the PR branch.
- **Uncommitted work:** #869 `patches/guardrails-wt-issue-441.patch`, #1409 `patches/guardrails-wt-pr-1409.patch`, #1474 `patches/guardrails-wt-issue-357.patch`, #1509 `patches/guardrails-wt-issue-1432.patch`. #1521 takes `patches/guardrails-wt-pr-1433.patch`, the unfinished change from the closed #1433.
- **Merges of main that were in progress and are lost:** #1054, 1073, 1075, 1144, 1149, 1184, 1203, 1205, 1215, 1216, 1237, 1245, 1304, 1347, 1354, 1367, 1386, 1477 (and #869). Merge `origin/main` again from the PR branch, after taking any rescue commits above.
- **Not saved:** 52 old worktrees on D: (early waves, issues #143 to #600, none with a PR) have uncommitted diffs that were not read, and 11 more there have merges in progress or diffs too large to be a fix. They stay on the owner's machine until it is cleaned, and are listed in `LOCAL-WORK.md`.

## Suggested cloud sessions
Run these in parallel, one writer per PR branch:
1. **Merge pipeline:** the conflicting ready PRs, then 1521 and 1409; merge each when green.
2. **Reviews:** the draft table above, with the `high` model; post findings on the PR and record rounds.
3. **Wave audit:** from the watermark above.
4. **Backlog:** after the open PRs, the highest-priority unblocked issues, per `AGENTS.md`.
