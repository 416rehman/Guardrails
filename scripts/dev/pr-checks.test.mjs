// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for scripts/dev/pr-checks.mjs: the latest run of each check and its outcome, read
// through the merge gate that acts on them.

import assert from "node:assert/strict";
import { test } from "node:test";

import { loadCiJobs } from "./ci-plan.mjs";
import { mergeGate } from "./merge-queue.mjs";
import { checkOutcome } from "./pr-checks.mjs";

const JOBS = loadCiJobs();

function decide(snap) {
  return mergeGate(snap, { mainHealth: { state: "green" }, jobs: JOBS });
}

test("mergeGate uses the latest run regardless of rollup order", () => {
  assert.equal(
    decide({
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
    decide({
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

test("mergeGate retains failures from distinct workflow and check names", () => {
  const result = decide({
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

test("mergeGate orders check deduplication by run ID and attempt before timestamps", () => {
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
      decide({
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
      decide({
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
    decide({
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

test("mergeGate falls back to timestamps when detailsUrl lacks workflow run metadata", () => {
  assert.equal(
    decide({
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
    decide({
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

test("mergeGate ignores cancelled jobs of a run a newer run of its workflow replaced", () => {
  const run = (id) => `https://github.com/o/r/actions/runs/${id}/job/1`;
  const rollup = (newer) => [
    { workflowName: "verify", name: "tools (${{ matrix.os }})", status: "COMPLETED", conclusion: "CANCELLED", detailsUrl: run(100) },
    { workflowName: "verify", name: "cargo-deny", status: "COMPLETED", conclusion: "CANCELLED", detailsUrl: run(100) },
    ...newer,
  ];
  const base = { state: "OPEN", isDraft: false, mergeable: "MERGEABLE", mergeStateStatus: "CLEAN" };
  const green = [
    { workflowName: "verify", name: "tools (ubuntu)", status: "COMPLETED", conclusion: "SUCCESS", detailsUrl: run(200) },
    { workflowName: "verify", name: "cargo-deny", status: "COMPLETED", conclusion: "SUCCESS", detailsUrl: run(200) },
  ];
  assert.deepEqual(decide({ ...base, statusCheckRollup: rollup(green) }), { action: "merge", reason: "green" });
  // Only a newer run of the same workflow replaces a cancel; another workflow's run does not.
  const otherWorkflow = [{ workflowName: "scan", name: "semgrep", status: "COMPLETED", conclusion: "SUCCESS", detailsUrl: run(300) }];
  assert.equal(decide({ ...base, statusCheckRollup: rollup(otherWorkflow) }).action, "wait");
  // A failure in the older run is never dropped.
  const failedOld = [
    { workflowName: "verify", name: "fmt", status: "COMPLETED", conclusion: "FAILURE", detailsUrl: run(100) },
    ...green,
  ];
  assert.equal(decide({ ...base, statusCheckRollup: rollup(failedOld) }).action, "queue-fix");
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
