// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for scripts/dev/merge-queue.mjs PR action decisions.

import assert from "node:assert/strict";
import { test } from "node:test";

import { classifyPrAction } from "./merge-queue.mjs";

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
