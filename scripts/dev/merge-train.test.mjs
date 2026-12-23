// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { mergeGate } from "./merge-queue.mjs";
import { driveTrain, openTrain, readOptions, runCycle, runTrain, trainStatusArgs } from "./merge-train.mjs";

const HEAD = "a".repeat(40);
const OTHER = "b".repeat(40);
const TRAIN_HEAD = "f".repeat(40);
const MERGER = { login: "queue-owner", type: "User" };
const T1 = { number: 7, url: "https://github.example/o/r/pull/7" };
const T2 = { number: 8, url: "https://github.example/o/r/pull/8" };
const INCIDENT = JSON.stringify({ runId: 10, url: "https://github.example/o/r/actions/runs/10", issue: 1600 });

// The status GitHub records for a merge-train post, as the merge queue reads it back.
function postedStatus(args, creator) {
  const field = (key) => args.find((arg) => arg.startsWith(`${key}=`))?.slice(key.length + 1);
  return { context: field("context"), state: field("state"), creator };
}

// A train context on a fake GitHub: `train` is the train pull request's view, `members` each
// member's view by number (an Error is thrown), `activeRuns` each head's active runs. Every gh
// write is recorded in `calls` and every log event in `events`.
function trainContext(t, { train, members = {}, activeRuns = {}, cancelledRuns = {}, timeoutMs = 60_000 }) {
  const stateDir = mkdtempSync(join(tmpdir(), "grdr-merge-train-"));
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));
  const calls = [];
  const events = [];
  const ghJson = async (args) => {
    if (args[0] === "run") return activeRuns[args[3]] ?? [];
    if (args[1] === "list") return [];
    if (args[2] === String(train.number)) return args[4] === "state" ? { state: "CLOSED" } : train;
    if (members[args[2]] instanceof Error) throw members[args[2]];
    return members[args[2]];
  };
  const ctx = {
    ghRepo: "o/r",
    opts: { timeoutMs, pollMs: 1, repoChecks: [], dryRun: false },
    queueStateDir: stateDir,
    droppedFile: join(stateDir, "dropped.json"),
    cancelledRunsFile: join(stateDir, "cancelled-runs.json"),
    trainFile: (id) => join(stateDir, `${id}.json`),
    gh: async (args) => {
      calls.push(args);
      return args[0] === "pr" && args[1] === "create" ? `${train.url}\n` : "";
    },
    ghJson,
    log: (event, data) => events.push({ event, ...data }),
  };
  writeFileSync(ctx.cancelledRunsFile, JSON.stringify(cancelledRuns));
  return { ctx, calls, events, cancelledRuns: () => JSON.parse(readFileSync(ctx.cancelledRunsFile, "utf8")) };
}

const RED_TRAIN = { ...T2, state: "OPEN", headRefOid: TRAIN_HEAD, statusCheckRollup: [{ workflowName: "verify", name: "tests", status: "COMPLETED", conclusion: "FAILURE" }] };
const reruns = (calls) => calls.filter((args) => args[0] === "run" && args[1] === "rerun").map((args) => args[2]);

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

test("a red single-member train drops the member, marks its tested head failed and keeps its runs cancelled", async (t) => {
  const memberView = { state: "OPEN", isDraft: false, headRefOid: HEAD, headRefName: "feat/x" };
  const { ctx, calls, cancelledRuns } = trainContext(t, { train: RED_TRAIN, members: { 5: memberView }, cancelledRuns: { 5: [77] } });
  await driveTrain(ctx, { ...T2, branch: "chore/merge-train-abc", headSha: TRAIN_HEAD, members: [{ pr: 5, sha: HEAD }], openedAt: Date.now() });
  assert.deepEqual(statusPosts(calls), [[`repos/o/r/statuses/${HEAD}`, "state=failure"]]);
  assert.deepEqual(JSON.parse(readFileSync(ctx.droppedFile, "utf8")), { 5: HEAD });
  assert.deepEqual(reruns(calls), []);
  assert.deepEqual(cancelledRuns(), {});
});

test("a timed-out train marks every member's tested head failed and re-runs their cancelled runs", async (t) => {
  const pending = { ...T2, state: "OPEN", headRefOid: TRAIN_HEAD, statusCheckRollup: [{ workflowName: "verify", name: "tests", status: "IN_PROGRESS", conclusion: "" }] };
  const { ctx, calls, cancelledRuns } = trainContext(t, { train: pending, cancelledRuns: { 6: [77] }, timeoutMs: 1 });
  const members = [{ pr: 5, sha: HEAD }, { pr: 6, sha: OTHER }];
  await driveTrain(ctx, { ...T2, branch: "chore/merge-train-abc", headSha: TRAIN_HEAD, members, openedAt: 0 });
  assert.deepEqual(statusPosts(calls), [[`repos/o/r/statuses/${HEAD}`, "state=failure"], [`repos/o/r/statuses/${OTHER}`, "state=failure"]]);
  assert.deepEqual(reruns(calls), ["77"]);
  assert.deepEqual(cancelledRuns(), {});
});

test("a train cut short after it closed leaves its cancelled runs for the next cycle to re-run", async (t) => {
  const activeRuns = { [HEAD]: [{ databaseId: 77, status: "in_progress" }] };
  const { ctx, calls, cancelledRuns } = trainContext(t, { train: RED_TRAIN, members: { 5: new Error("interrupted") }, activeRuns });
  const built = { id: "abc", branch: "chore/merge-train-abc", baseSha: "c".repeat(40), headSha: TRAIN_HEAD, included: [{ pr: 5, sha: HEAD }, { pr: 6, sha: OTHER }], skipped: [] };
  const train = await openTrain(ctx, built);
  assert.deepEqual(cancelledRuns(), { 5: [77] });
  await assert.rejects(driveTrain(ctx, train), /interrupted/);
  assert.ok(calls.some((args) => args.slice(0, 3).join(" ") === "pr comment 8"), "the train closed before the bisect stopped");
  assert.deepEqual(reruns(calls), []);
  await runCycle(ctx);
  assert.deepEqual(reruns(calls), ["77"]);
  assert.deepEqual(cancelledRuns(), {});
});

test("runTrain builds no train while the merge queue records main as red, and releases the members", async (t) => {
  const { ctx, calls, events, cancelledRuns } = trainContext(t, { train: RED_TRAIN, cancelledRuns: { 5: [77] } });
  writeFileSync(join(ctx.queueStateDir, "main-red.json"), INCIDENT);
  await runTrain(ctx, [{ pr: 5, sha: HEAD }, { pr: 6, sha: HEAD }], 6);
  assert.deepEqual(calls, [["run", "rerun", "77"]]);
  assert.deepEqual(events, [{ event: "main-red", run: "https://github.example/o/r/actions/runs/10", fixIssue: 1600, waiting: [5, 6] }]);
  assert.deepEqual(cancelledRuns(), {});
  assert.equal(readFileSync(join(ctx.queueStateDir, "main-red.json"), "utf8"), INCIDENT, "main health is left as it was");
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
