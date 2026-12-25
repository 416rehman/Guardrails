// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for scripts/dev/merge-queue.mjs PR action decisions.

import assert from "node:assert/strict";
import { test } from "node:test";

import { loadCiJobs } from "./ci-plan.mjs";
import {
  buildDeleteBranchArgs,
  buildMergePrArgs,
  DEFAULT_GH_TIMEOUT_MS,
  fullLaneHold,
  isReleasePr,
  isTrainPr,
  mergeGate,
  runGh,
  shouldIncludeOpenPr,
} from "./merge-queue.mjs";

const JOBS = loadCiJobs();

function decide(snap, mainHealth = { state: "green" }) {
  return mergeGate(snap, { mainHealth, jobs: JOBS });
}

test("mergeGate merges green PRs, updates behind PRs, queues failing/conflicting, and waits on pending", () => {
  assert.equal(
    decide({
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
    decide({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "BEHIND",
      statusCheckRollup: [{ name: "verify", status: "COMPLETED", conclusion: "SUCCESS" }],
    }).action,
    "update-branch",
  );

  const failed = decide({
    state: "OPEN",
    isDraft: false,
    mergeable: "MERGEABLE",
    mergeStateStatus: "UNSTABLE",
    statusCheckRollup: [{ name: "rust", status: "COMPLETED", conclusion: "FAILURE" }],
  });
  assert.equal(failed.action, "queue-fix");
  assert.deepEqual(failed.failing, ["rust"]);

  assert.equal(
    decide({
      state: "OPEN",
      isDraft: false,
      mergeable: "CONFLICTING",
      mergeStateStatus: "DIRTY",
      statusCheckRollup: [],
    }).action,
    "queue-fix",
  );

  assert.equal(
    decide({
      state: "OPEN",
      isDraft: true,
      mergeable: "MERGEABLE",
      mergeStateStatus: "CLEAN",
      statusCheckRollup: [{ name: "verify", status: "COMPLETED", conclusion: "SUCCESS" }],
    }).action,
    "skip",
  );

  assert.equal(
    decide({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "BLOCKED",
      statusCheckRollup: [{ name: "verify", status: "IN_PROGRESS", conclusion: "" }],
    }).action,
    "wait",
  );

  assert.equal(
    decide({
      state: "OPEN",
      isDraft: false,
      mergeable: "MERGEABLE",
      mergeStateStatus: "BLOCKED",
      statusCheckRollup: [{ context: "ci/legacy", state: "PENDING" }],
    }).action,
    "wait",
  );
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

test("isReleasePr, mergeGate, and shouldIncludeOpenPr exclude release-please and dependabot discovery", () => {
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
      decide({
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

test("mergeGate refuses to merge a green PR while a main gate is failing", () => {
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
  assert.deepEqual(decide(green([12]), redMain), {
    action: "hold",
    reason: "main-red",
    workflow: "images.yml",
    run: "https://github.example/o/r/actions/runs/10",
    causedBy: 1501,
    fixIssue: 1600,
  });
  assert.deepEqual(decide(green([1600]), redMain), { action: "merge", reason: "green" });
  assert.equal(decide(green([]), redMain).reason, "main-red", "a body that names the fix issue is not a closing reference");
  const otherRepo = { ...green([]), closingIssuesReferences: [{ number: 1600, repository: { name: "r", owner: { login: "other" } } }] };
  assert.equal(decide(otherRepo, redMain).reason, "main-red", "another repository's issue 1600 is not the fix issue");
  assert.equal(decide(green([12]), { state: "unknown", reason: "GRDR-DEV-0016 x" }).reason, "main-unknown");
  assert.deepEqual(decide(green([12]), { state: "green" }), { action: "merge", reason: "green" });
  const failing = { ...green([12]), statusCheckRollup: [{ name: "verify", status: "COMPLETED", conclusion: "FAILURE" }] };
  assert.equal(decide(failing, redMain).action, "queue-fix", "a red main still queues fixes for failing PRs");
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

test("mergeGate waits on a cancelled latest run instead of queueing a fix", () => {
  const decision = decide({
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
    assert.deepEqual(decide({ ...snap, mergeable: "MERGEABLE", statusCheckRollup: [] }), { action: "skip", reason: "merge-train" });
  }
  assert.equal(isTrainPr({ headRefName: "chore/merge-trainer", labels: [] }), false);
});

const HEAD = "c".repeat(40);
const MERGER = { login: "queue-owner", type: "User" };
const FIX_REPO = { name: "r", owner: { login: "o" } };
const RED_MAIN = {
  state: "red",
  workflow: "verify.yml",
  latest: { runId: 11, sha: "b".repeat(40), url: "https://github.example/o/r/actions/runs/11" },
  firstFailing: { runId: 10, sha: "a".repeat(40), url: "https://github.example/o/r/actions/runs/10" },
  incident: { runId: 10, pr: 1501, issue: 1600, repo: "o/r" },
};
const trainStatus = (creator, state = "success", sha = HEAD) => ({ sha, statuses: [{ context: "merge-train", state, creator }] });
// A train member after a green train: its own runs were cancelled and the train posted its status.
function member({ closing = [12], labels = [], rollup = [] } = {}) {
  return {
    state: "OPEN",
    isDraft: false,
    headRefOid: HEAD,
    labels: labels.map((name) => ({ name })),
    closingIssuesReferences: closing.map((number) => ({ number, repository: FIX_REPO })),
    mergeable: "MERGEABLE",
    mergeStateStatus: "CLEAN",
    statusCheckRollup: [
      { workflowName: "verify", name: "tests", status: "COMPLETED", conclusion: "CANCELLED", detailsUrl: "https://github.example/o/r/actions/runs/90/job/1" },
      { workflowName: "verify", name: JOBS.fullCheck, status: "COMPLETED", conclusion: "CANCELLED", detailsUrl: "https://github.example/o/r/actions/runs/90/job/2" },
      { context: "merge-train", state: "SUCCESS" },
      ...rollup,
    ],
  };
}
const gateTrain = (snap, inputs = {}) =>
  mergeGate(snap, { mainHealth: { state: "green" }, jobs: JOBS, trainStatus: trainStatus(MERGER), merger: MERGER, ...inputs });

test("mergeGate merges a member whose current head a merge train verified, in place of its cancelled runs", () => {
  assert.deepEqual(gateTrain(member()), { action: "merge", reason: "merge-train" });
  assert.equal(gateTrain(member(), { trainStatus: null }).action, "wait", "without the status the cancelled runs keep it waiting");
  assert.deepEqual(gateTrain({ ...member(), isDraft: true }), { action: "skip", reason: "draft" });
  assert.equal(gateTrain({ ...member(), mergeable: "UNKNOWN" }).action, "wait");
});

test("mergeGate refuses a merge-train status that the merge queue's own account did not post", () => {
  const cases = {
    "a workflow token": trainStatus({ login: "github-actions[bot]", type: "Bot" }),
    "another login": trainStatus({ login: "someone-else", type: "User" }),
    "a bot named like the merger": trainStatus({ login: "queue-owner", type: "Bot" }),
    "an older head": trainStatus(MERGER, "success", "d".repeat(40)),
    "a failed train": trainStatus(MERGER, "failure"),
    "verified, then failed by a later train": {
      sha: HEAD,
      statuses: [
        { context: "merge-train", state: "failure", creator: MERGER },
        { context: "merge-train", state: "success", creator: MERGER },
      ],
    },
    "a forged success newer than the merger's failure": {
      sha: HEAD,
      statuses: [
        { context: "merge-train", state: "success", creator: { login: "github-actions[bot]", type: "Bot" } },
        { context: "merge-train", state: "failure", creator: MERGER },
      ],
    },
  };
  for (const [name, status] of Object.entries(cases)) {
    assert.equal(gateTrain(member(), { trainStatus: status }).action, "wait", name);
  }
  assert.equal(gateTrain(member(), { merger: { login: "github-actions[bot]", type: "Bot" }, trainStatus: trainStatus({ login: "github-actions[bot]", type: "Bot" }) }).action, "wait", "a bot merger vouches for nothing");
  assert.equal(gateTrain(member(), { merger: null }).action, "wait", "an unknown merger vouches for nothing");
});

test("mergeGate queues a fix for a member whose own check failed even though its train passed", () => {
  const failed = member({ rollup: [{ workflowName: "verify", name: "lint", status: "COMPLETED", conclusion: "FAILURE" }] });
  assert.deepEqual(gateTrain(failed), { action: "queue-fix", reason: "checks-failed", failing: ["lint"] });
  const forgedFailure = member({ rollup: [{ context: "merge-train", state: "FAILURE" }] });
  assert.equal(gateTrain(forgedFailure).action, "merge", "a merge-train context in the rollup is not one of the member's own checks");
});

test("mergeGate holds a non-fix train member while main is red and merges the fix", () => {
  assert.equal(gateTrain(member({ closing: [12] }), { mainHealth: RED_MAIN }).reason, "main-red");
  assert.equal(gateTrain(member({ closing: [12] }), { mainHealth: { state: "unknown", reason: "x" } }).reason, "main-unknown");
  assert.deepEqual(gateTrain(member({ closing: [1600] }), { mainHealth: RED_MAIN }), { action: "merge", reason: "merge-train" });
});

test("mergeGate holds a train member whose closing issue gained a full-lane label after the train picked it", () => {
  // The same gate runs for a member of a resumed train: merge-train only posts statuses.
  const held = { action: "hold", reason: "full-lane-required", label: "tier:high", rerun: "90" };
  assert.deepEqual(gateTrain(member(), { issueLabels: ["tier:high"] }), held);
  assert.deepEqual(gateTrain(member({ labels: ["tier:high"] })), held);
  const fullPassed = member({ rollup: [{ workflowName: "verify", name: JOBS.fullCheck, status: "COMPLETED", conclusion: "SUCCESS", detailsUrl: "https://github.example/o/r/actions/runs/90/attempts/2/job/2" }] });
  assert.deepEqual(gateTrain(fullPassed, { issueLabels: ["tier:high"] }), { action: "merge", reason: "merge-train" });
});
