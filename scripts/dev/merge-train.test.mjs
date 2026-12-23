// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { mergeGate } from "./merge-queue.mjs";
import { driveTrain, readOptions, runTrain, trainStatusArgs } from "./merge-train.mjs";

const HEAD = "a".repeat(40);
const MERGER = { login: "queue-owner", type: "User" };
const T1 = { number: 7, url: "https://github.example/o/r/pull/7" };
const T2 = { number: 8, url: "https://github.example/o/r/pull/8" };
const INCIDENT = JSON.stringify({ runId: 10, url: "https://github.example/o/r/actions/runs/10", issue: 1600 });

// The status GitHub records for a merge-train post, as the merge queue reads it back.
function postedStatus(args, creator) {
  const field = (key) => args.find((arg) => arg.startsWith(`${key}=`))?.slice(key.length + 1);
  return { context: field("context"), state: field("state"), creator };
}

// A train context whose GitHub answers come from `train` (the train pull request's view) and
// `members` (each member's view by number); every gh write is recorded in `calls`.
function trainContext(t, { train, members, timeoutMs = 60_000 }) {
  const stateDir = mkdtempSync(join(tmpdir(), "grdr-merge-train-"));
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));
  const calls = [];
  const ghJson = async (args) => {
    if (args[0] === "run") return [];
    if (args[2] !== String(train.number)) return members[args[2]];
    return args[4] === "state" ? { state: "CLOSED" } : train;
  };
  const ctx = {
    ghRepo: "o/r",
    opts: { timeoutMs, pollMs: 1, repoChecks: [] },
    queueStateDir: stateDir,
    droppedFile: join(stateDir, "dropped.json"),
    gh: async (args) => calls.push(args),
    ghJson,
    log: () => {},
  };
  return { ctx, calls };
}

const statusPosts = (calls) => calls.filter((args) => args[0] === "api" && args[2] === "POST").map((args) => [args[3], args[5]]);

// A train member whose own runs the train cancelled; `trainState` is the newest merge-train status.
function cancelledMember(trainState) {
  return {
    state: "OPEN",
    isDraft: false,
    headRefOid: HEAD,
    labels: [],
    closingIssuesReferences: [],
    mergeable: "MERGEABLE",
    mergeStateStatus: "CLEAN",
    statusCheckRollup: [
      { workflowName: "verify", name: "tests", status: "COMPLETED", conclusion: "CANCELLED" },
      { context: "merge-train", state: trainState },
    ],
  };
}

test("readOptions takes one mode and gives the documented defaults", () => {
  const opts = readOptions(["--once"]);
  assert.equal(opts.mode, "once");
  assert.equal(opts.dryRun, false);
  assert.equal(opts.size, 6);
  assert.equal(opts.pollMs, 60_000);
  assert.equal(opts.timeoutMs, 120 * 60_000);
  assert.equal(opts.intervalMs, 60_000);
  assert.equal(opts.keepMemberRuns, false);
  assert.deepEqual(opts.repoChecks, ["Branch hygiene"]);
});

test("readOptions reads every flag", () => {
  const opts = readOptions(["--watch", "--size", "4", "--poll", "30", "--timeout", "90", "--keep-member-runs", "--repo-check", "a", "--repo-check", "b"]);
  assert.equal(opts.mode, "watch");
  assert.equal(opts.size, 4);
  assert.equal(opts.pollMs, 30_000);
  assert.equal(opts.timeoutMs, 90 * 60_000);
  assert.equal(opts.keepMemberRuns, true);
  assert.deepEqual(opts.repoChecks, ["a", "b"]);
  assert.equal(readOptions(["--dry-run"]).dryRun, true);
});

test("readOptions refuses no mode, two modes, unknown flags and bad numbers", () => {
  assert.throws(() => readOptions([]), /GRDR-DEV-0051/);
  assert.throws(() => readOptions(["--once", "--watch"]), /GRDR-DEV-0051/);
  assert.throws(() => readOptions(["--once", "--sizes", "3"]), /GRDR-DEV-0051/);
  assert.throws(() => readOptions(["--once", "--size", "0"]), /GRDR-DEV-0007/);
  assert.throws(() => readOptions(["--once", "--poll", "soon"]), /GRDR-DEV-0007/);
});

test("trainStatusArgs posts a passing or failed merge-train status that links the train", () => {
  assert.deepEqual(trainStatusArgs("o/r", HEAD, T1, "success"), [
    "api", "-X", "POST", `repos/o/r/statuses/${HEAD}`,
    "-f", "state=success",
    "-f", "context=merge-train",
    "-f", "target_url=https://github.example/o/r/pull/7",
    "-f", "description=Verified in merge train #7",
  ]);
  const failed = trainStatusArgs("o/r", HEAD, T2, "failure");
  assert.ok(failed.includes("state=failure") && failed.includes("description=Failed or timed out in merge train #8"), failed.join(" "));
  for (const bad of ["abc", "-f", `${HEAD}/x`]) assert.throws(() => trainStatusArgs("o/r", bad, T1, "success"), /GRDR-DEV-0007/);
  for (const state of ["pending", "error", "constructor", undefined]) assert.throws(() => trainStatusArgs("o/r", HEAD, T1, state), /GRDR-DEV-0007/);
});

test("a head one train verified and a later train failed is not merged", () => {
  const jobs = { fullLabels: new Set(), fullCheck: "full.check" };
  const gate = (trainState, statuses) => mergeGate(cancelledMember(trainState), { mainHealth: { state: "green" }, jobs, trainStatus: { sha: HEAD, statuses }, merger: MERGER });
  const verified = postedStatus(trainStatusArgs("o/r", HEAD, T1, "success"), MERGER);
  const revoked = postedStatus(trainStatusArgs("o/r", HEAD, T2, "failure"), MERGER);
  assert.deepEqual(gate("SUCCESS", [verified]), { action: "merge", reason: "merge-train" });
  assert.equal(gate("FAILURE", [revoked, verified]).action, "wait");
});

test("a red single-member train drops the member and marks its tested head failed", async (t) => {
  const red = { state: "OPEN", headRefOid: "f".repeat(40), statusCheckRollup: [{ workflowName: "verify", name: "tests", status: "COMPLETED", conclusion: "FAILURE" }] };
  const memberView = { state: "OPEN", isDraft: false, headRefOid: HEAD, headRefName: "feat/x" };
  const { ctx, calls } = trainContext(t, { train: { ...T2, ...red }, members: { 5: memberView } });
  await driveTrain(ctx, { ...T2, branch: "chore/merge-train-abc", headSha: red.headRefOid, members: [{ pr: 5, sha: HEAD }], cancelledRuns: {}, openedAt: Date.now() });
  assert.deepEqual(statusPosts(calls), [[`repos/o/r/statuses/${HEAD}`, "state=failure"]]);
  assert.deepEqual(JSON.parse(readFileSync(ctx.droppedFile, "utf8")), { 5: HEAD });
});

test("a timed-out train marks every member's tested head failed and re-runs their cancelled runs", async (t) => {
  const pending = { state: "OPEN", headRefOid: "f".repeat(40), statusCheckRollup: [{ workflowName: "verify", name: "tests", status: "IN_PROGRESS", conclusion: "" }] };
  const other = "b".repeat(40);
  const { ctx, calls } = trainContext(t, { train: { ...T2, ...pending }, members: {}, timeoutMs: 1 });
  const members = [{ pr: 5, sha: HEAD }, { pr: 6, sha: other }];
  await driveTrain(ctx, { ...T2, branch: "chore/merge-train-abc", headSha: pending.headRefOid, members, cancelledRuns: { 6: [77] }, openedAt: 0 });
  assert.deepEqual(statusPosts(calls), [[`repos/o/r/statuses/${HEAD}`, "state=failure"], [`repos/o/r/statuses/${other}`, "state=failure"]]);
  assert.ok(calls.some((args) => args.join(" ") === "run rerun 77"));
});

test("runTrain builds no train while the merge queue records main as red, and releases the members", async (t) => {
  const stateDir = mkdtempSync(join(tmpdir(), "grdr-merge-train-"));
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));
  writeFileSync(join(stateDir, "main-red.json"), INCIDENT);
  const calls = [];
  const events = [];
  const ctx = { queueStateDir: stateDir, gh: async (args) => calls.push(args), log: (event, data) => events.push({ event, ...data }) };
  await runTrain(ctx, [{ pr: 5, sha: HEAD }, { pr: 6, sha: HEAD }], 6, { 5: [77] });
  assert.deepEqual(calls, [["run", "rerun", "77"]]);
  assert.deepEqual(events, [{ event: "main-red", run: "https://github.example/o/r/actions/runs/10", fixIssue: 1600, waiting: [5, 6] }]);
  assert.equal(readFileSync(join(stateDir, "main-red.json"), "utf8"), INCIDENT, "main health is left as it was");
});

test("merge-train, fresh or resumed, never merges a pull request nor writes main-health state", () => {
  const source = readFileSync(new URL("./merge-train.mjs", import.meta.url), "utf8");
  for (const name of ["buildMergePrArgs", "finishMergedPr", "resolveMainHealth", "checkBatchAuditDue", "audit-due.mjs"]) {
    assert.equal(source.includes(name), false, name);
  }
  assert.equal(source.split("main-health.mjs").length, 2, "one import of main-health.mjs");
  assert.match(source, /^import \{ readIncident \} from "\.\/main-health\.mjs";$/m, "main health is only read");
  assert.equal(/["']merge["']\s*,\s*["']--squash["']|["']pr["']\s*,\s*["']merge["']/.test(source), false);
});
