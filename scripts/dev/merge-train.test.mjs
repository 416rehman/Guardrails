// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { mergeGate } from "./merge-queue.mjs";
import { driveTrain, openTrain, readOptions, releaseCancelledRuns, runCycle, runTrain, trainStatusArgs } from "./merge-train.mjs";

const HEAD = "a".repeat(40);
const OTHER = "b".repeat(40);
const TRAIN_HEAD = "f".repeat(40);
const MERGER = { login: "queue-owner", type: "User" };
const T1 = { number: 7, url: "https://github.example/o/r/pull/7" };
const T2 = { number: 8, url: "https://github.example/o/r/pull/8" };
const INCIDENT = JSON.stringify({ runId: 10, url: "https://github.example/o/r/actions/runs/10", issue: 1600 });
const RED_TRAIN = { ...T2, state: "OPEN", headRefOid: TRAIN_HEAD, statusCheckRollup: [{ workflowName: "verify", name: "tests", status: "COMPLETED", conclusion: "FAILURE" }] };
const BUILT = { id: "abc", branch: "chore/merge-train-abc", baseSha: "c".repeat(40), headSha: TRAIN_HEAD, included: [{ pr: 5, sha: HEAD }, { pr: 6, sha: OTHER }], skipped: [] };

// The status GitHub records for a merge-train post, as the merge queue reads it back.
function postedStatus(args, creator) {
  const field = (key) => args.find((arg) => arg.startsWith(`${key}=`))?.slice(key.length + 1);
  return { context: field("context"), state: field("state"), creator };
}

const job = (run, name, status, conclusion = "") => ({ workflowName: "verify", name, status, conclusion, detailsUrl: `https://github.example/o/r/actions/runs/${run}/job/1` });
const cancelledJob = (run, name = "tests") => job(run, name, "COMPLETED", "CANCELLED");
const runOf = (check) => /\/runs\/(\d+)\//.exec(check.detailsUrl ?? "")?.[1];

// An open pull request at `sha`. Its mergeable state is unknown, so runCycle builds no train from it.
const openPr = (number, sha, rollup = []) => ({
  number, state: "OPEN", isDraft: false, baseRefName: "main", mergeable: "UNKNOWN", headRefName: `feat/${number}`,
  headRefOid: sha, labels: [], statusCheckRollup: rollup, createdAt: "2026-12-01T00:00:00Z",
});

// A merge-train context on a fake GitHub whose pull requests' rollups follow the runs: `gh run
// cancel` marks a run's checks cancelled and a rerun marks them in progress, except for the run ids
// in `failReruns`, whose next rerun fails. `train` is the train pull request's view, `members`
// overrides a member's view by number (an Error is thrown), `active` lists each head's active
// runs and `statuses` each head's commit statuses; `mergerFails` makes `gh api user` fail.
function fakeGitHub(t, { train = RED_TRAIN, members = {}, prs = [], active = {}, statuses = {}, failReruns = [], mergerFails = false, timeoutMs = 60_000, dryRun = false } = {}) {
  const stateDir = mkdtempSync(join(tmpdir(), "grdr-merge-train-"));
  t.after(() => rmSync(stateDir, { recursive: true, force: true }));
  const failing = [...failReruns];
  const calls = [];
  const events = [];
  const setRun = (run, status, conclusion) => {
    for (const check of prs.flatMap((pr) => pr.statusCheckRollup)) {
      if (runOf(check) === run) Object.assign(check, { status, conclusion });
    }
  };
  const gh = async (args) => {
    calls.push(args);
    const [command, sub, id] = args;
    if (command === "pr" && sub === "create") return `${train.url}\n`;
    if (command === "run" && sub === "cancel") setRun(id, "COMPLETED", "CANCELLED");
    if (command === "run" && sub === "rerun") {
      const refused = failing.indexOf(Number(id));
      if (refused >= 0) {
        failing.splice(refused, 1);
        throw new Error("rerun refused");
      }
      setRun(id, "IN_PROGRESS", "");
    }
    if (command === "api" && sub === "user") {
      if (mergerFails) throw new Error("gh api user failed");
      return JSON.stringify(MERGER);
    }
    if (command === "api" && sub.includes("/statuses?")) return JSON.stringify(statuses[sub.split("/")[4]] ?? []);
    return "";
  };
  const ghJson = async (args) => {
    const [command, sub, number] = args;
    if (command === "run" && sub === "list") return active[args[3]] ?? [];
    if (command === "pr" && sub === "list") return args.includes("--label") ? [] : prs;
    if (number === String(train.number)) return args[4] === "state" ? { state: "CLOSED" } : train;
    if (members[number] instanceof Error) throw members[number];
    return members[number] ?? prs.find((pr) => String(pr.number) === number);
  };
  const ctx = {
    ghRepo: "o/r",
    opts: { timeoutMs, pollMs: 1, repoChecks: [], dryRun },
    queueStateDir: stateDir,
    droppedFile: join(stateDir, "dropped.json"),
    trainFile: (trainId) => join(stateDir, `${trainId}.json`),
    gh,
    ghJson,
    log: (event, data) => events.push({ event, ...data }),
  };
  return { ctx, calls, events };
}

const reruns = (calls) => calls.filter((args) => args[0] === "run" && args[1] === "rerun").map((args) => args.slice(2).join(" "));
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
  const memberView = { state: "OPEN", isDraft: false, headRefOid: HEAD, headRefName: "feat/x" };
  const { ctx, calls } = fakeGitHub(t, { members: { 5: memberView } });
  await driveTrain(ctx, { ...T2, branch: "chore/merge-train-abc", headSha: TRAIN_HEAD, members: [{ pr: 5, sha: HEAD }], openedAt: Date.now() });
  assert.deepEqual(statusPosts(calls), [[`repos/o/r/statuses/${HEAD}`, "state=failure"]]);
  assert.deepEqual(JSON.parse(readFileSync(ctx.droppedFile, "utf8")), { 5: HEAD });
  assert.deepEqual(reruns(calls), []);
});

test("a timed-out train marks every member's tested head failed and re-runs their cancelled runs", async (t) => {
  const pending = { ...T2, state: "OPEN", headRefOid: TRAIN_HEAD, statusCheckRollup: [{ workflowName: "verify", name: "tests", status: "IN_PROGRESS", conclusion: "" }] };
  const prs = [openPr(5, HEAD, [job(70, "tests", "COMPLETED", "SUCCESS")]), openPr(6, OTHER, [cancelledJob(77)])];
  const { ctx, calls } = fakeGitHub(t, { train: pending, prs, timeoutMs: 1 });
  await driveTrain(ctx, { ...T2, branch: "chore/merge-train-abc", headSha: TRAIN_HEAD, members: BUILT.included, openedAt: 0 });
  assert.deepEqual(statusPosts(calls), [[`repos/o/r/statuses/${HEAD}`, "state=failure"], [`repos/o/r/statuses/${OTHER}`, "state=failure"]]);
  assert.deepEqual(reruns(calls), ["77 --failed"]);
});

test("a process stopped right after a train cancelled its members' runs strands nothing: the next cycle re-runs them", async (t) => {
  const active = { [HEAD]: [{ databaseId: 77, status: "in_progress" }] };
  const { ctx, calls } = fakeGitHub(t, { active, prs: [openPr(5, HEAD, [job(77, "tests", "IN_PROGRESS")]), openPr(6, OTHER)] });
  await openTrain(ctx, BUILT);
  assert.deepEqual(readdirSync(ctx.queueStateDir), ["abc.json"], "no record of the cancelled runs is kept");
  await runCycle(ctx);
  assert.deepEqual(reruns(calls), ["77 --failed"]);
});

test("a train cut short after it closed leaves nothing cancelled once the next cycle runs", async (t) => {
  const active = { [HEAD]: [{ databaseId: 77, status: "in_progress" }] };
  const prs = [openPr(5, HEAD, [job(77, "tests", "IN_PROGRESS")]), openPr(6, OTHER)];
  const { ctx, calls } = fakeGitHub(t, { members: { 5: new Error("interrupted") }, active, prs });
  await assert.rejects(driveTrain(ctx, await openTrain(ctx, BUILT)), /interrupted/);
  assert.ok(calls.some((args) => args.slice(0, 3).join(" ") === "pr comment 8"), "the train closed before the bisect stopped");
  assert.deepEqual(reruns(calls), []);
  await runCycle(ctx);
  assert.deepEqual(reruns(calls), ["77 --failed"]);
});

test("a cancel a newer run of its workflow replaced, running or passed, is never re-run", async (t) => {
  const prs = [
    openPr(5, HEAD, [cancelledJob(77), job(79, "tests", "IN_PROGRESS")]),
    openPr(6, OTHER, [cancelledJob(80, "hygiene"), job(81, "hygiene", "COMPLETED", "SUCCESS")]),
  ];
  const { ctx, calls } = fakeGitHub(t, { prs });
  await runCycle(ctx);
  assert.deepEqual(reruns(calls), []);
});

test("a head the merge queue accepts as train-verified keeps its runs cancelled", async (t) => {
  const prs = () => [openPr(5, HEAD, [cancelledJob(77), { context: "merge-train", state: "SUCCESS" }]), openPr(6, OTHER, [cancelledJob(78)])];
  const verified = fakeGitHub(t, { prs: prs(), statuses: { [HEAD]: [{ context: "merge-train", state: "success", creator: MERGER }] } });
  await runCycle(verified.ctx);
  assert.deepEqual(reruns(verified.calls), ["78 --failed"]);
  const forged = fakeGitHub(t, { prs: prs(), statuses: { [HEAD]: [{ context: "merge-train", state: "success", creator: { login: "github-actions[bot]", type: "Bot" } }] } });
  await runCycle(forged.ctx);
  assert.deepEqual(reruns(forged.calls), ["77 --failed", "78 --failed"], "a status the merge queue would not accept verifies nothing");
});

test("a head whose train verification cannot be read keeps its runs cancelled for the cycle", async (t) => {
  const prs = [openPr(5, HEAD, [cancelledJob(77), { context: "merge-train", state: "SUCCESS" }]), openPr(6, OTHER, [cancelledJob(78)])];
  const { ctx, calls, events } = fakeGitHub(t, { prs, statuses: { [HEAD]: [{ context: "merge-train", state: "success", creator: MERGER }] }, mergerFails: true });
  await runCycle(ctx);
  assert.deepEqual(reruns(calls), ["78 --failed"]);
  assert.ok(events.some((e) => e.event === "verification-unread" && e.pr === 5));
});

test("a member of an open train keeps its runs cancelled, and a dry run re-runs nothing", async (t) => {
  const prs = () => [openPr(5, HEAD, [cancelledJob(77)]), openPr(6, OTHER, [cancelledJob(78)])];
  const live = fakeGitHub(t, { prs: prs() });
  await releaseCancelledRuns(live.ctx, prs(), new Set([5]));
  assert.deepEqual(reruns(live.calls), ["78 --failed"]);
  const dry = fakeGitHub(t, { prs: prs(), dryRun: true });
  await releaseCancelledRuns(dry.ctx, prs(), new Set([5]));
  assert.deepEqual(reruns(dry.calls), []);
  assert.deepEqual(dry.events, [{ event: "runs-released", runs: [{ pr: 6, run: "78" }], dryRun: true }]);
});

test("a rerun that fails leaves the run cancelled and the next cycle tries again", async (t) => {
  const { ctx, calls, events } = fakeGitHub(t, { prs: [openPr(5, HEAD, [cancelledJob(77)])], failReruns: [77] });
  await runCycle(ctx);
  assert.ok(events.some((e) => e.event === "rerun-failed" && e.run === "77"));
  await runCycle(ctx);
  await runCycle(ctx);
  assert.deepEqual(reruns(calls), ["77 --failed", "77 --failed"], "retried once, then nothing is left cancelled");
});

test("runTrain builds no train while the merge queue records main as red, and releases the members", async (t) => {
  const { ctx, calls, events } = fakeGitHub(t, { prs: [openPr(5, HEAD, [cancelledJob(77)]), openPr(6, OTHER)] });
  writeFileSync(join(ctx.queueStateDir, "main-red.json"), INCIDENT);
  await runTrain(ctx, [{ pr: 5, sha: HEAD }, { pr: 6, sha: OTHER }], 6);
  assert.deepEqual(calls, [["run", "rerun", "77", "--failed"]]);
  assert.deepEqual(events, [{ event: "main-red", run: "https://github.example/o/r/actions/runs/10", fixIssue: 1600, waiting: [5, 6] }]);
  assert.equal(readFileSync(join(ctx.queueStateDir, "main-red.json"), "utf8"), INCIDENT, "main health is left as it was");
});

test("a second merge-train on the same state directory exits with the holder's pid", (t) => {
  const root = mkdtempSync(join(tmpdir(), "grdr-merge-train-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const lockFile = join(root, "state", "merge-train", "train.lock");
  mkdirSync(join(root, "state", "merge-train"), { recursive: true });
  writeFileSync(lockFile, `${process.pid}\n`);
  const env = { ...process.env, GRDR_SHIP_STATE_DIR: join(root, "state"), GRDR_BUILD_ROOT: join(root, "build"), GH_REPO: "o/r" };
  const script = fileURLToPath(new URL("./merge-train.mjs", import.meta.url));
  const res = spawnSync(process.execPath, [script, "--watch", "--repo", root], { env, encoding: "utf8", timeout: 30_000 });
  assert.equal(res.status, 1, res.stderr);
  assert.match(res.stderr, new RegExp(`GRDR-DEV-0054 .*held by pid ${process.pid}`));
  assert.equal(readFileSync(lockFile, "utf8"), `${process.pid}\n`, "the holder's lock is left alone");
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
