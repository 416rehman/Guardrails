// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for scripts/dev/merge-queue.mjs PR action decisions.

import assert from "node:assert/strict";
import { test } from "node:test";

import {
  buildDeleteBranchArgs,
  buildMergePrArgs,
  classifyPrAction,
  DEFAULT_GH_TIMEOUT_MS,
  runGh,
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
