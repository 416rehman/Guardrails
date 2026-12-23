// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for scripts/dev/merge-queue.mjs PR action decisions.

import assert from "node:assert/strict";
import { test } from "node:test";

import { loadCiJobs } from "./ci-plan.mjs";
import {
  buildDeleteBranchArgs,
  buildMergePrArgs,
  checkOutcome,
  classifyPrAction,
  DEFAULT_GH_TIMEOUT_MS,
  fullLaneHold,
  isReleasePr,
  isTrainPr,
  runGh,
  shouldIncludeOpenPr,
} from "./merge-queue.mjs";

test("classifyPrAction merges green PRs, updates behind PRs, queues failing/conflicting, and waits on pending", () => {
  assert.equal(
    classifyPrAction({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "CLEAN",
      statusCheckRollup: [
        { name: "verify", status: "COMPLETED", conclusion: "SUCCESS" },
        { name: "codeql", status: "COMPLETED", conclusion: "NEUTRAL" },
      ],
    }).action,
    "merge",
  );

  assert.equal(
    classifyPrAction({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "BEHIND",
      statusCheckRollup: [{ name: "verify", status: "COMPLETED", conclusion: "SUCCESS" }],
    }).action,
    "update-branch",
  );

  const failed = classifyPrAction({
    state: "OPEN",
    isDraft: false,
    mergeable: "MERGEABLE",
    mergeStateStatus: "UNSTABLE",
    statusCheckRollup: [{ name: "rust", status: "COMPLETED", conclusion: "FAILURE" }],
  });
  assert.equal(failed.action, "queue-fix");
  assert.deepEqual(failed.failing, ["rust"]);

  assert.equal(
    classifyPrAction({
      state: "OPEN",
      isDraft: false,
      mergeable: "CONFLICTING",
      mergeStateStatus: "DIRTY",
      statusCheckRollup: [],
    }).action,
    "queue-fix",
  );

  assert.equal(
    classifyPrAction({
      state: "OPEN",
      isDraft: true,
      mergeable: "MERGEABLE",
      mergeStateStatus: "CLEAN",
      statusCheckRollup: [{ name: "verify", status: "COMPLETED", conclusion: "SUCCESS" }],
    }).action,
    "skip",
  );

  assert.equal(
    classifyPrAction({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "BLOCKED",
      statusCheckRollup: [{ name: "verify", status: "IN_PROGRESS", conclusion: "" }],
    }).action,
    "wait",
  );

  assert.equal(
    classifyPrAction({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "BLOCKED",
      statusCheckRollup: [{ context: "ci/legacy", state: "PENDING" }],
    }).action,
    "wait",
  );
});

test("classifyPrAction uses the latest run regardless of rollup order", () => {
  assert.equal(
    classifyPrAction({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "CLEAN",
      statusCheckRollup: [
        {
          workflowName: "verify",
          name: "fmt, clippy and tests (ubuntu-26.04)",
          status: "COMPLETED",
          conclusion: "SUCCESS",
          startedAt: "2026-12-03T06:05:00Z",
          completedAt: "2026-12-03T06:15:00Z",
        },
        {
          workflowName: "verify",
          name: "fmt, clippy and tests (ubuntu-26.04)",
          status: "COMPLETED",
          conclusion: "CANCELLED",
          startedAt: "2026-12-03T06:00:00Z",
          completedAt: "2026-12-03T06:01:00Z",
        },
      ],
    }).action,
    "merge",
  );

  assert.equal(
    classifyPrAction({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "BLOCKED",
      statusCheckRollup: [
        {
          workflowName: "verify",
          name: "fmt, clippy and tests (windows-2025)",
          status: "COMPLETED",
          conclusion: "CANCELLED",
          startedAt: "2026-12-03T06:00:00Z",
          completedAt: "2026-12-03T06:01:00Z",
        },
        {
          workflowName: "verify",
          name: "fmt, clippy and tests (windows-2025)",
          status: "IN_PROGRESS",
          conclusion: "",
          startedAt: "2026-12-03T06:05:00Z",
          completedAt: "0001-01-01T00:00:00Z",
        },
      ],
    }).action,
    "wait",
  );
});

test("classifyPrAction retains failures from distinct workflow and check names", () => {
  const result = classifyPrAction({
    state: "OPEN",
    mergeable: "MERGEABLE",
    statusCheckRollup: [
      {
        workflowName: "build::windows",
        name: "tests",
        status: "COMPLETED",
        conclusion: "FAILURE",
        completedAt: "2026-12-03T06:01:00Z",
      },
      {
        workflowName: "build",
        name: "windows::tests",
        status: "COMPLETED",
        conclusion: "SUCCESS",
        completedAt: "2026-12-03T06:15:00Z",
      },
    ],
  });
  assert.deepEqual(result, { action: "queue-fix", reason: "checks-failed", failing: ["tests"] });
});

test("buildMergePrArgs and buildDeleteBranchArgs validate inputs and guard against fork/ref/repo abuse", async () => {
  const args = buildMergePrArgs(722, "abc1234");
  assert.deepEqual(args, ["pr", "merge", "722", "--squash", "--match-head-commit", "abc1234"]);
  assert.equal(args.includes("--delete-branch"), false);
  assert.equal(DEFAULT_GH_TIMEOUT_MS, 120_000);

  assert.throws(() => buildMergePrArgs(0, "abc1234"), /GRDR-DEV-0007/);
  assert.throws(() => buildMergePrArgs(-1, "abc1234"), /GRDR-DEV-0007/);
  assert.throws(() => buildMergePrArgs("--admin", "abc1234"), /GRDR-DEV-0007/);
  assert.throws(() => buildMergePrArgs(722, "--force"), /GRDR-DEV-0007/);
  assert.throws(() => buildMergePrArgs(722, "xyz"), /GRDR-DEV-0007/);

  assert.deepEqual(
    buildDeleteBranchArgs("416rehman/Guardrails", {
      isCrossRepository: false,
      baseRefName: "main",
      headRefName: "fix/724-pool-clean",
    }),
    ["api", "-X", "DELETE", "repos/416rehman/Guardrails/git/refs/heads/fix/724-pool-clean"],
  );
  assert.equal(
    buildDeleteBranchArgs("416rehman/Guardrails", {
      isCrossRepository: true,
      baseRefName: "main",
      headRefName: "feat/fork-branch",
    }),
    null,
  );
  assert.equal(
    buildDeleteBranchArgs("416rehman/Guardrails", {
      baseRefName: "main",
      headRefName: "feat/missing-flag",
    }),
    null,
  );
  for (const badRef of ["main", "master", "a/../b", "a/./b", "a//b", "/leading", "trailing/", "foo.lock", "bad~1", "bad@{0}", ".hidden"]) {
    assert.equal(
      buildDeleteBranchArgs("416rehman/Guardrails", {
        isCrossRepository: false,
        baseRefName: "release",
        headRefName: badRef,
      }),
      null,
      `expected ref ${badRef} to be rejected`,
    );
  }
  assert.equal(
    buildDeleteBranchArgs("416rehman/Guardrails", {
      isCrossRepository: false,
      baseRefName: "release/v1",
      headRefName: "release/v1",
    }),
    null,
  );
  assert.throws(
    () => buildDeleteBranchArgs("416rehman/../other", { isCrossRepository: false, headRefName: "fix/a" }),
    /GRDR-DEV-0006/,
  );
  await assert.rejects(() => runGh(["pr", "list"], "owner/repo?foo=bar"), /GRDR-DEV-0006/);
  await assert.rejects(() => runGh(["pr", "list"], "owner/repo", { timeoutMs: 0 }), /GRDR-DEV-0008/);
});

test("classifyPrAction orders check deduplication by run ID and attempt before timestamps", () => {
  const newerRunPassing = {
    workflowName: "verify",
    name: "fmt, clippy and tests (ubuntu-26.04)",
    status: "COMPLETED",
    conclusion: "SUCCESS",
    detailsUrl: "https://github.com/416rehman/Guardrails/actions/runs/47214898200/job/144641720000?check_suite_focus=true#step:3:1",
    startedAt: "2026-12-03T06:05:00Z",
    completedAt: "2026-12-03T06:10:00Z",
  };
  const olderRunLateFailure = {
    workflowName: "verify",
    name: "fmt, clippy and tests (ubuntu-26.04)",
    status: "COMPLETED",
    conclusion: "FAILURE",
    detailsUrl: "https://github.com/416rehman/Guardrails/actions/runs/47214898100/job/144641710000",
    startedAt: "2026-12-03T06:00:00Z",
    completedAt: "2026-12-03T06:20:00Z",
  };

  for (const rollup of [
    [newerRunPassing, olderRunLateFailure],
    [olderRunLateFailure, newerRunPassing],
  ]) {
    assert.equal(
      classifyPrAction({
        state: "OPEN",
        isDraft: false,
        mergeable: "MERGEABLE",
        mergeStateStatus: "CLEAN",
        statusCheckRollup: rollup,
      }).action,
      "merge",
    );
  }

  const attemptTwoPassing = {
    workflowName: "verify",
    name: "fmt, clippy and tests (windows-2025)",
    status: "COMPLETED",
    conclusion: "SUCCESS",
    detailsUrl: "https://github.com/416rehman/Guardrails/actions/runs/47214898300/attempts/2/job/144641730002",
    startedAt: "2026-12-03T07:05:00Z",
    completedAt: "2026-12-03T07:10:00Z",
  };
  const attemptOneLateFailure = {
    workflowName: "verify",
    name: "fmt, clippy and tests (windows-2025)",
    status: "COMPLETED",
    conclusion: "CANCELLED",
    detailsUrl: "https://github.com/416rehman/Guardrails/actions/runs/47214898300/job/144641730001",
    startedAt: "2026-12-03T07:00:00Z",
    completedAt: "2026-12-03T07:25:00Z",
  };

  for (const rollup of [
    [attemptTwoPassing, attemptOneLateFailure],
    [attemptOneLateFailure, attemptTwoPassing],
  ]) {
    assert.equal(
      classifyPrAction({
        state: "OPEN",
        isDraft: false,
        mergeable: "MERGEABLE",
        mergeStateStatus: "CLEAN",
        statusCheckRollup: rollup,
      }).action,
      "merge",
    );
  }

  assert.equal(
    classifyPrAction({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "BLOCKED",
      statusCheckRollup: [
        {
          workflowName: "verify",
          name: "fmt, clippy and tests (macos-26)",
          status: "COMPLETED",
          conclusion: "FAILURE",
          detailsUrl: "https://github.com/416rehman/Guardrails/actions/runs/47214898400/attempts/1",
          startedAt: "2026-12-03T08:00:00Z",
          completedAt: "2026-12-03T08:30:00Z",
        },
        {
          workflowName: "verify",
          name: "fmt, clippy and tests (macos-26)",
          status: "IN_PROGRESS",
          conclusion: "",
          detailsUrl: "https://github.com/416rehman/Guardrails/actions/runs/47214898400/attempts/2",
          startedAt: "2026-12-03T08:05:00Z",
          completedAt: "0001-01-01T00:00:00Z",
        },
      ],
    }).action,
    "wait",
  );
});

test("classifyPrAction falls back to timestamps when detailsUrl lacks workflow run metadata", () => {
  assert.equal(
    classifyPrAction({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "CLEAN",
      statusCheckRollup: [
        {
          workflowName: "",
          name: "CodeQL",
          status: "COMPLETED",
          conclusion: "FAILURE",
          detailsUrl: "https://github.com/416rehman/Guardrails/runs/144297201757",
          completedAt: "2026-12-03T06:01:00Z",
        },
        {
          workflowName: "",
          name: "CodeQL",
          status: "COMPLETED",
          conclusion: "NEUTRAL",
          detailsUrl: "not-a-valid-url",
          completedAt: "2026-12-03T06:05:00Z",
        },
      ],
    }).action,
    "merge",
  );

  assert.equal(
    classifyPrAction({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "CLEAN",
      statusCheckRollup: [
        {
          workflowName: "verify",
          name: "mixed-meta",
          status: "COMPLETED",
          conclusion: "FAILURE",
          detailsUrl: "https://github.com/416rehman/Guardrails/actions/runs/47214898500/job/1",
          completedAt: "2026-12-03T06:01:00Z",
        },
        {
          workflowName: "verify",
          name: "mixed-meta",
          status: "COMPLETED",
          conclusion: "SUCCESS",
          detailsUrl: "javascript:alert(1)",
          completedAt: "2026-12-03T06:05:00Z",
        },
      ],
    }).action,
    "merge",
  );
});

test("isReleasePr, classifyPrAction, and shouldIncludeOpenPr exclude release-please and dependabot discovery", () => {
  assert.equal(isReleasePr({ headRefName: "release-please--branches--main", labels: [] }), true);
  assert.equal(isReleasePr({ headRefName: "release-please--branches--v0.1", labels: [] }), true);
  assert.equal(isReleasePr({ headRefName: "chore/custom-release", labels: [{ name: "autorelease: pending" }] }), true);
  assert.equal(isReleasePr({ headRefName: "chore/custom-release", labels: ["autorelease: tagged"] }), true);
  assert.equal(isReleasePr({ headRefName: "feat/sample", labels: [{ name: "priority:p1" }] }), false);
  assert.equal(isReleasePr({}), false);

  for (const scenario of [
    { mergeStateStatus: "BEHIND", statusCheckRollup: [] },
    {
      mergeStateStatus: "CLEAN",
      statusCheckRollup: [{ name: "verify", status: "COMPLETED", conclusion: "SUCCESS" }],
    },
  ]) {
    assert.deepEqual(
      classifyPrAction({
        state: "OPEN",
        isDraft: false,
        mergeable: "MERGEABLE",
        headRefName: "release-please--branches--main",
        labels: [{ name: "autorelease: pending" }],
        ...scenario,
      }),
      { action: "skip", reason: "release-pr" },
    );
  }

  assert.equal(shouldIncludeOpenPr({ number: 1, isDraft: true, headRefName: "feat/ok", labels: [] }), false);
  assert.equal(
    shouldIncludeOpenPr({ number: 1143, isDraft: false, headRefName: "release-please--branches--main", labels: [] }),
    false,
  );
  assert.equal(
    shouldIncludeOpenPr({
      number: 1143,
      isDraft: false,
      headRefName: "chore/other",
      labels: [{ name: "autorelease: pending" }],
    }),
    false,
  );
  assert.equal(
    shouldIncludeOpenPr({
      number: 1119,
      isDraft: false,
      headRefName: "dependabot/cargo/cargo-major-ae642bb3ae",
      labels: [],
    }),
    false,
  );
  assert.equal(shouldIncludeOpenPr({ number: 1139, isDraft: false, headRefName: "fix/1130-tuf", labels: [] }), true);
});

test("classifyPrAction refuses to merge a green PR while a main gate is failing", () => {
  const green = (closing) => ({
    state: "OPEN",
    isDraft: false,
    body: "Closes #1600",
    closingIssuesReferences: closing.map((number) => ({ number, repository: { name: "r", owner: { login: "o" } } })),
    mergeable: "MERGEABLE",
    mergeStateStatus: "CLEAN",
    statusCheckRollup: [{ name: "verify", status: "COMPLETED", conclusion: "SUCCESS" }],
  });
  const redMain = {
    state: "red",
    workflow: "images.yml",
    latest: { runId: 11, sha: "b".repeat(40), url: "https://github.example/o/r/actions/runs/11" },
    firstFailing: { runId: 10, sha: "a".repeat(40), url: "https://github.example/o/r/actions/runs/10" },
    incident: { runId: 10, pr: 1501, issue: 1600, repo: "o/r" },
  };
  assert.deepEqual(classifyPrAction(green([12]), redMain), {
    action: "hold",
    reason: "main-red",
    workflow: "images.yml",
    run: "https://github.example/o/r/actions/runs/10",
    causedBy: 1501,
    fixIssue: 1600,
  });
  assert.deepEqual(classifyPrAction(green([1600]), redMain), { action: "merge", reason: "green" });
  assert.equal(classifyPrAction(green([]), redMain).reason, "main-red", "a body that names the fix issue is not a closing reference");
  const otherRepo = { ...green([]), closingIssuesReferences: [{ number: 1600, repository: { name: "r", owner: { login: "other" } } }] };
  assert.equal(classifyPrAction(otherRepo, redMain).reason, "main-red", "another repository's issue 1600 is not the fix issue");
  assert.equal(classifyPrAction(green([12]), { state: "unknown", reason: "GRDR-DEV-0016 x" }).reason, "main-unknown");
  assert.deepEqual(classifyPrAction(green([12]), { state: "green" }), { action: "merge", reason: "green" });
  const failing = { ...green([12]), statusCheckRollup: [{ name: "verify", status: "COMPLETED", conclusion: "FAILURE" }] };
  assert.equal(classifyPrAction(failing, redMain).action, "queue-fix", "a red main still queues fixes for failing PRs");
});

test("a full-lane label on the pull request or a closing issue holds the merge until a full-lane run passed", () => {
  const jobs = loadCiJobs();
  const runUrl = (id) => `https://github.example/o/r/actions/runs/${id}/job/1`;
  const fullLane = (id, conclusion, completedAt) => ({
    workflowName: "verify",
    name: jobs.fullCheck,
    status: "COMPLETED",
    conclusion,
    completedAt,
    detailsUrl: runUrl(id),
  });
  const pr = (labels, rollup) => ({ labels: labels.map((name) => ({ name })), statusCheckRollup: rollup });

  assert.equal(jobs.fullCheck, "Full lane");
  assert.deepEqual(fullLaneHold(pr([], [fullLane(70, "SKIPPED")]), ["tier:high"], jobs), {
    action: "hold",
    reason: "full-lane-required",
    label: "tier:high",
    rerun: "70",
  });
  assert.equal(fullLaneHold(pr([], [fullLane(71, "SUCCESS")]), ["tier:high"], jobs), null);
  assert.equal(fullLaneHold(pr([], [fullLane(70, "SKIPPED")]), ["kind:bug"], jobs), null, "a scoped run is enough without a full-lane label");
  assert.equal(fullLaneHold(pr(["tier:high"], [fullLane(70, "SKIPPED")]), [], jobs).rerun, "70");
  assert.equal(fullLaneHold(pr(["tier:high"], []), [], jobs).rerun, null, "no full-lane check at all still holds");
  const relabelled = pr([], [fullLane(71, "SUCCESS", "2026-01-01T00:00:00Z"), fullLane(72, "SKIPPED", "2026-01-02T00:00:00Z")]);
  assert.equal(fullLaneHold(relabelled, ["tier:high"], jobs).rerun, "72", "the latest run decides, not an older full one");
  assert.equal(fullLaneHold(pr([], [fullLane(70, "SKIPPED")]), ["tier:high"], { ...jobs, fullCheck: null }).rerun, null);
});

test("checkOutcome tells pending, passed, skipped, cancelled and failed checks apart", () => {
  assert.equal(checkOutcome({ status: "QUEUED", conclusion: "" }), "pending");
  assert.equal(checkOutcome({ status: "IN_PROGRESS" }), "pending");
  assert.equal(checkOutcome({ context: "ext", state: "EXPECTED" }), "pending");
  assert.equal(checkOutcome({ status: "COMPLETED", conclusion: "SUCCESS" }), "passed");
  assert.equal(checkOutcome({ status: "COMPLETED", conclusion: "SKIPPED" }), "skipped");
  assert.equal(checkOutcome({ status: "COMPLETED", conclusion: "NEUTRAL" }), "skipped");
  assert.equal(checkOutcome({ status: "COMPLETED", conclusion: "CANCELLED" }), "cancelled");
  assert.equal(checkOutcome({ status: "COMPLETED", conclusion: "FAILURE" }), "failed");
  assert.equal(checkOutcome({ status: "COMPLETED", conclusion: "STARTUP_FAILURE" }), "failed");
  assert.equal(checkOutcome({ context: "ext", state: "ERROR" }), "failed");
});

test("classifyPrAction waits on a cancelled latest run instead of queueing a fix", () => {
  const decision = classifyPrAction({
    state: "OPEN",
    isDraft: false,
    mergeable: "MERGEABLE",
    mergeStateStatus: "CLEAN",
    statusCheckRollup: [
      { workflowName: "verify", name: "tests", status: "COMPLETED", conclusion: "CANCELLED" },
      { workflowName: "verify", name: "lint", status: "COMPLETED", conclusion: "SUCCESS" },
    ],
  });
  assert.deepEqual(decision, { action: "wait", pending: ["tests"] });
});

test("merge train pull requests are never discovered or merged by the queue", () => {
  const train = { number: 2000, state: "OPEN", isDraft: false, headRefName: "chore/merge-train-0123456789ab", labels: [] };
  const labelled = { number: 2001, state: "OPEN", isDraft: false, headRefName: "chore/other", labels: [{ name: "merge-train" }] };
  for (const snap of [train, labelled]) {
    assert.equal(isTrainPr(snap), true);
    assert.equal(shouldIncludeOpenPr(snap), false);
    assert.deepEqual(classifyPrAction({ ...snap, mergeable: "MERGEABLE", statusCheckRollup: [] }), { action: "skip", reason: "merge-train" });
  }
  assert.equal(isTrainPr({ headRefName: "chore/merge-trainer", labels: [] }), false);
});
