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
