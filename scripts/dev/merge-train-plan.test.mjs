// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  cancelledGateRuns,
  exclusionReason,
  orderCandidates,
  parseTrainBody,
  planMembers,
  priorityRank,
  releasablePrs,
  splitHalves,
  trainBody,
  trainId,
  trainVerdict,
  treeMatch,
} from "./merge-train-plan.mjs";

const SHA_A = "a".repeat(40);
const SHA_B = "b".repeat(40);
const SHA_C = "c".repeat(40);

function pr(number, overrides = {}) {
  return {
    number,
    state: "OPEN",
    isDraft: false,
    baseRefName: "main",
    mergeable: "MERGEABLE",
    headRefName: `feat/pr-${number}`,
    headRefOid: `${String(number).padStart(4, "0")}${"e".repeat(36)}`,
    labels: [],
    statusCheckRollup: [],
    createdAt: "2026-12-01T00:00:00Z",
    ...overrides,
  };
}

function check(name, status, conclusion, extra = {}) {
  return { workflowName: "verify", name, status, conclusion, ...extra };
}

test("priorityRank orders p0, p1, p2 and then unlabelled, taking the highest label", () => {
  assert.equal(priorityRank([{ name: "priority:p0" }]), 0);
  assert.equal(priorityRank([{ name: "priority:p2" }, { name: "priority:p1" }]), 1);
  assert.equal(priorityRank(["priority:p2"]), 2);
  assert.equal(priorityRank([{ name: "bug" }]), 3);
  assert.equal(priorityRank([{ name: "priority:p9" }]), 3);
  assert.equal(priorityRank(undefined), 3);
});

test("exclusionReason keeps ready pull requests and names why the rest stay out", () => {
  assert.equal(exclusionReason(pr(1)), null);
  assert.equal(exclusionReason(pr(2, { statusCheckRollup: [check("tests", "IN_PROGRESS", "")] })), null);
  assert.equal(exclusionReason(pr(3, { statusCheckRollup: [check("tests", "COMPLETED", "CANCELLED")] })), null);
  assert.equal(exclusionReason(pr(4, { statusCheckRollup: [check("tests", "COMPLETED", "FAILURE")] })), "failed-check");
  assert.equal(exclusionReason(pr(5, { isDraft: true })), "not-included");
  assert.equal(exclusionReason(pr(6, { headRefName: "dependabot/cargo/serde-1" })), "not-included");
  assert.equal(exclusionReason(pr(7, { headRefName: "release-please--branches--main" })), "not-included");
  assert.equal(exclusionReason(pr(8, { headRefName: "chore/merge-train-abc123" })), "not-included");
  assert.equal(exclusionReason(pr(9, { labels: [{ name: "merge-train" }] })), "not-included");
  assert.equal(exclusionReason(pr(10, { mergeable: "CONFLICTING" })), "mergeable-conflicting");
  assert.equal(exclusionReason(pr(11, { mergeable: "UNKNOWN" })), "mergeable-unknown");
  assert.equal(exclusionReason(pr(12, { baseRefName: "release/1.0" })), "other-base");
  assert.equal(exclusionReason(pr(13, { state: "MERGED" })), "not-open");
});

test("exclusionReason judges only the latest run of each check", () => {
  const rerunPassed = [
    check("tests", "COMPLETED", "FAILURE", { detailsUrl: "https://github.com/o/r/actions/runs/100/job/1" }),
    check("tests", "COMPLETED", "SUCCESS", { detailsUrl: "https://github.com/o/r/actions/runs/100/attempts/2/job/2" }),
  ];
  assert.equal(exclusionReason(pr(1, { statusCheckRollup: rerunPassed })), null);
});

test("releasablePrs keeps each open, ready pull request outside an open train", () => {
  const prs = [pr(1), pr(2, { isDraft: true }), pr(3, { state: "CLOSED" }), pr(4, { labels: [{ name: "merge-train" }] }), pr(5)];
  assert.deepEqual(releasablePrs(prs, new Set([5])).map((p) => p.number), [1]);
});

test("cancelledGateRuns re-runs only the cancels the merge gate still waits on", () => {
  const job = (run, name, status, conclusion, workflowName = "verify") => check(name, status, conclusion, { workflowName, detailsUrl: `https://github.com/o/r/actions/runs/${run}/job/1` });
  const cancelled = (run, name, workflowName) => job(run, name, "COMPLETED", "CANCELLED", workflowName);
  assert.deepEqual(cancelledGateRuns(pr(1, { statusCheckRollup: [cancelled(10, "tests"), cancelled(10, "lint"), cancelled(11, "hygiene", "branch-check")] })), ["10", "11"]);
  const newerRunning = [cancelled(10, "tests"), job(12, "tests", "IN_PROGRESS", "")];
  assert.deepEqual(cancelledGateRuns(pr(2, { statusCheckRollup: newerRunning })), [], "a newer run in progress replaces the cancel");
  const newerPassed = [cancelled(51391365210, "hygiene", "branch-check"), job(51391484158, "hygiene", "COMPLETED", "SUCCESS", "branch-check")];
  assert.deepEqual(cancelledGateRuns(pr(3, { statusCheckRollup: newerPassed })), [], "a newer run that passed replaces the cancel");
  const unexpandedMatrix = [cancelled(10, "tools (${{ matrix.os }})"), job(12, "tools (ubuntu)", "COMPLETED", "SUCCESS")];
  assert.deepEqual(cancelledGateRuns(pr(4, { statusCheckRollup: unexpandedMatrix })), []);
  const trainStatus = { context: "merge-train", state: "CANCELLED" };
  assert.deepEqual(cancelledGateRuns(pr(5, { statusCheckRollup: [trainStatus, check("tests", "COMPLETED", "CANCELLED")] })), [], "no run to re-run");
});

test("a head a train verified or failed never rides again", () => {
  const cancelled = check("tests", "COMPLETED", "CANCELLED");
  const verified = pr(1, { statusCheckRollup: [cancelled, { context: "merge-train", state: "SUCCESS" }] });
  const revoked = pr(2, { statusCheckRollup: [cancelled, { context: "merge-train", state: "FAILURE" }] });
  assert.equal(exclusionReason(verified), "train-verified");
  assert.equal(exclusionReason(revoked), "failed-check");
  assert.deepEqual(orderCandidates([verified, revoked, pr(3)]).map((m) => m.pr), [3]);
});

test("exclusionReason skips a head a train already failed alone, but not a new head", () => {
  const dropped = { 1: pr(1).headRefOid };
  assert.equal(exclusionReason(pr(1), dropped), "failed-in-train");
  assert.equal(exclusionReason(pr(1, { headRefOid: SHA_A }), dropped), null);
});

test("orderCandidates sorts by priority, then oldest first, then number", () => {
  const prs = [
    pr(10, { createdAt: "2026-12-05T00:00:00Z" }),
    pr(11, { createdAt: "2026-12-01T00:00:00Z", labels: [{ name: "priority:p2" }] }),
    pr(12, { createdAt: "2026-12-03T00:00:00Z", labels: [{ name: "priority:p0" }] }),
    pr(13, { createdAt: "2026-12-02T00:00:00Z", labels: [{ name: "priority:p1" }] }),
    pr(14, { createdAt: "2026-12-01T00:00:00Z", labels: [{ name: "priority:p1" }] }),
    pr(15, { createdAt: "2026-12-01T00:00:00Z" }),
    pr(16, { isDraft: true, labels: [{ name: "priority:p0" }] }),
    pr(9, { createdAt: "2026-12-01T00:00:00Z" }),
  ];
  assert.deepEqual(
    orderCandidates(prs).map((m) => m.pr),
    [12, 14, 13, 11, 9, 15, 10],
  );
  assert.deepEqual(orderCandidates([pr(3)])[0], { pr: 3, sha: pr(3).headRefOid });
});

const merged = (rebuilt = false) => ({ kind: "merged", rebuilt, tree: SHA_C });
const skipped = (reason) => ({ kind: "skipped", reason });

test("planMembers leaves conflicting members out and stops at the train size", () => {
  const ordered = [1, 2, 3, 4, 5].map((n) => ({ pr: n, sha: SHA_A }));
  const outcomes = { 1: merged(), 2: skipped("conflict"), 3: merged(), 4: merged(true), 5: merged() };
  const tried = [];
  const plan = planMembers(ordered, 3, (member) => {
    tried.push(member.pr);
    return outcomes[member.pr];
  });
  assert.deepEqual(plan.included.map((m) => m.pr), [1, 3, 4]);
  assert.deepEqual(plan.skipped, [{ pr: 2, sha: SHA_A, reason: "conflict" }]);
  assert.deepEqual(tried, [1, 2, 3, 4], "no merge is tried once the train is full");
});

test("planMembers records which members needed generated files rebuilt and the tree after each", () => {
  const plan = planMembers([{ pr: 1, sha: SHA_A }, { pr: 2, sha: SHA_B }], 6, (m) => merged(m.pr === 2));
  assert.deepEqual(plan.included, [
    { pr: 1, sha: SHA_A, rebuilt: false, tree: SHA_C },
    { pr: 2, sha: SHA_B, rebuilt: true, tree: SHA_C },
  ]);
});

test("planMembers yields an empty train when every member conflicts", () => {
  const plan = planMembers([{ pr: 1, sha: SHA_A }], 6, () => skipped("conflict"));
  assert.deepEqual(plan.included, []);
  assert.equal(plan.skipped.length, 1);
});

test("splitHalves splits in order, the first half taking the odd member, until one is left", () => {
  const members = [1, 2, 3, 4, 5].map((n) => ({ pr: n }));
  assert.deepEqual(splitHalves(members).map((h) => h.map((m) => m.pr)), [[1, 2, 3], [4, 5]]);
  assert.deepEqual(splitHalves(members.slice(0, 2)).map((h) => h.map((m) => m.pr)), [[1], [2]]);
  assert.deepEqual(splitHalves(members.slice(0, 1)).map((h) => h.map((m) => m.pr)), [[1]]);
  const isolate = (group) => (group.length === 1 ? [group] : splitHalves(group).flatMap(isolate));
  assert.equal(isolate(members).length, members.length, "bisecting reaches every member alone");
});

test("trainVerdict is pending until checks report and green once all that ran passed", () => {
  assert.equal(trainVerdict([]).state, "pending");
  assert.equal(trainVerdict([check("a", "IN_PROGRESS", ""), check("b", "COMPLETED", "SUCCESS")]).state, "pending");
  assert.equal(trainVerdict([check("a", "COMPLETED", "SUCCESS"), check("b", "COMPLETED", "SKIPPED")]).state, "green");
  assert.equal(trainVerdict([check("a", "COMPLETED", "NEUTRAL"), check("b", "COMPLETED", "SKIPPED")]).state, "pending");
  assert.equal(trainVerdict([{ context: "ext/status", state: "SUCCESS" }]).state, "green");
});

test("trainVerdict turns red on the first failure, with names and links", () => {
  const verdict = trainVerdict([
    check("a", "IN_PROGRESS", ""),
    check("b", "COMPLETED", "FAILURE", { detailsUrl: "https://github.com/o/r/actions/runs/7/job/8" }),
    check("c", "COMPLETED", "TIMED_OUT"),
  ]);
  assert.equal(verdict.state, "red");
  assert.deepEqual(verdict.failing, [
    { name: "b", url: "https://github.com/o/r/actions/runs/7/job/8" },
    { name: "c", url: "" },
  ]);
});

test("trainVerdict never counts repository checks against the members", () => {
  const rollup = [check("Branch hygiene", "COMPLETED", "FAILURE"), check("tests", "COMPLETED", "SUCCESS")];
  assert.equal(trainVerdict(rollup, ["Branch hygiene"]).state, "green");
  assert.equal(trainVerdict(rollup, []).state, "red");
});

test("trainVerdict reports a cancelled run under the train apart from a failure", () => {
  const verdict = trainVerdict([check("a", "COMPLETED", "CANCELLED"), check("b", "COMPLETED", "SUCCESS")]);
  assert.deepEqual(verdict, { state: "cancelled", cancelled: ["a"] });
});

test("treeMatch accepts a tree whose only differences are generated files", () => {
  assert.equal(treeMatch([]), "identical");
  assert.equal(treeMatch(["crates/grdr-proto/descriptors/proto.binpb"]), "generated-only");
  assert.equal(treeMatch(["docs/product/reference/_generated/error-codes.md", "crates/grdr-proto/descriptors/proto.binpb"]), "generated-only");
  assert.equal(treeMatch(["crates/grdr-proto/descriptors/proto.binpb", "programs/grdr/src/main.rs"]), "differs");
  assert.equal(treeMatch(["docs/product/reference/error-codes.md"]), "differs");
});

test("trainId depends on the member heads and their order", () => {
  const one = trainId([{ sha: SHA_A }, { sha: SHA_B }]);
  assert.match(one, /^[0-9a-f]{12}$/);
  assert.equal(one, trainId([{ sha: SHA_A, pr: 9 }, { sha: SHA_B }]));
  assert.notEqual(one, trainId([{ sha: SHA_B }, { sha: SHA_A }]));
  assert.notEqual(one, trainId([{ sha: SHA_A }, { sha: SHA_C }]));
});

test("trainBody lists the members and parseTrainBody reads them back", () => {
  const members = [
    { pr: 12, sha: SHA_A, rebuilt: false, tree: SHA_C },
    { pr: 7, sha: SHA_B, rebuilt: true, tree: SHA_C },
  ];
  const body = trainBody({ id: "abc123def456", baseSha: SHA_C, members });
  assert.match(body, /- #12 at `a{40}`\n/);
  assert.match(body, /- #7 at `b{40}` \(generated files rebuilt in the train\)/);
  assert.deepEqual(parseTrainBody(body), { id: "abc123def456", baseSha: SHA_C, members });
  assert.deepEqual(parseTrainBody(body.replace(/\n/g, "\r\n")).members, members);
});

test("parseTrainBody refuses a body without a valid member block", () => {
  assert.throws(() => parseTrainBody("no block"), /GRDR-DEV-0053/);
  assert.throws(() => parseTrainBody('<!-- grdr-merge-train\n{"id":"x","members":[]}\n-->'), /GRDR-DEV-0053/);
  assert.throws(
    () => parseTrainBody('<!-- grdr-merge-train\n{"id":"x","members":[{"pr":1,"sha":"abc"}]}\n-->'),
    /GRDR-DEV-0053/,
  );
  const rebuiltWithoutTree = { pr: 1, sha: SHA_A, rebuilt: true };
  assert.throws(() => parseTrainBody(`<!-- grdr-merge-train\n${JSON.stringify({ id: "x", members: [rebuiltWithoutTree] })}\n-->`), /GRDR-DEV-0053/);
});

test("parseTrainBody reads a member block written before rebuilds as members that needed none", () => {
  const body = `<!-- grdr-merge-train\n${JSON.stringify({ id: "x", base: SHA_C, members: [{ pr: 3, sha: SHA_A }] })}\n-->`;
  assert.deepEqual(parseTrainBody(body).members, [{ pr: 3, sha: SHA_A, rebuilt: false, tree: undefined }]);
});
