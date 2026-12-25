// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  buildMainRunsArgs,
  classifyMainHealth,
  combineGates,
  fixIssueText,
  loadMainGates,
  mayMerge,
  readIncident,
  resolveMainHealth,
} from "./main-health.mjs";

const SHA_A = "a".repeat(40);
const SHA_B = "b".repeat(40);
const SHA_C = "c".repeat(40);
const GATES = { workflows: ["verify.yml", "images.yml"], runWindow: 20 };
// A closing reference as GitHub's closingIssuesReferences gives it.
const closes = (number, owner = "o", name = "r") => ({ number, repository: { name, owner: { login: owner } } });
const run = (id, conclusion, sha, status = "completed") => ({
  databaseId: id,
  status,
  conclusion,
  headSha: sha,
  url: `https://github.example/o/r/actions/runs/${id}`,
});

function stateDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-main-health-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

// `runsByWorkflow` maps a workflow file to its runs; a workflow left out has no runs on main.
function fakeGh(runsByWorkflow, { pr = 1501, issueUrls = ["https://github.example/o/r/issues/1600"], issueState = "OPEN", closeFails = false } = {}) {
  const calls = [];
  const urls = [...issueUrls];
  const runGh = async (args) => {
    calls.push(args);
    const [group, verb] = args;
    if (group === "run" && verb === "list") return JSON.stringify(runsByWorkflow[args[args.indexOf("--workflow") + 1]] ?? []);
    if (group === "run" && verb === "rerun") return "";
    if (group === "api") return `${pr}\n`;
    if (group === "issue" && verb === "view") return `${issueState}\n`;
    if (group === "issue" && verb === "create") return `${urls.length > 1 ? urls.shift() : urls[0]}\n`;
    if (group === "issue" && verb === "close") {
      if (closeFails) throw new Error("gh failed (exit 1)");
      return "";
    }
    throw new Error(`unexpected gh ${args.join(" ")}`);
  };
  return { runGh, calls };
}

const created = (calls) => calls.filter(([group, verb]) => group === "issue" && verb === "create");
const closedIssues = (calls) => calls.filter(([group, verb]) => group === "issue" && verb === "close");
const resolve = (dir, gh) => resolveMainHealth({ ghRepo: "o/r", stateDir: dir, runGh: gh.runGh, gates: GATES });

test("the main gates come from ci-jobs.json and are read as push runs on main", () => {
  const gates = loadMainGates();
  assert.ok(["verify.yml", "images.yml", "helm-install.yml", "codeql.yml"].every((name) => gates.workflows.includes(name)));
  assert.deepEqual(buildMainRunsArgs("images.yml", 20).slice(0, 10), [
    "run", "list", "--workflow", "images.yml", "--branch", "main", "--event", "push", "--limit", "20",
  ]);
  assert.throws(() => loadMainGates('{"main_health": {"workflows": [], "run_window": 20}}'), /GRDR-DEV-0017/);
  assert.throws(() => loadMainGates('{"main_health": {"workflows": ["verify.yml"], "run_window": 0}}'), /GRDR-DEV-0017/);
});

test("classifyMainHealth takes the newest passed or failed run and ignores cancelled and running ones", () => {
  assert.deepEqual(classifyMainHealth([]), { state: "green" });
  assert.deepEqual(classifyMainHealth([run(3, "", SHA_C, "in_progress"), run(2, "success", SHA_B)]), { state: "green" });
  const red = classifyMainHealth([run(5, "", SHA_C, "in_progress"), run(4, "cancelled", SHA_C), run(3, "failure", SHA_B), run(2, "timed_out", SHA_A), run(1, "success", SHA_A)]);
  assert.equal(red.state, "red");
  assert.equal(red.latest.runId, 3);
  assert.deepEqual(red.firstFailing, { runId: 2, sha: SHA_A, url: "https://github.example/o/r/actions/runs/2" });
});

test("a window with no finished run, or an answer that is not a list, is unknown and never green", () => {
  const waiting = classifyMainHealth([run(5, "", SHA_C, "queued"), run(4, "cancelled", SHA_B)]);
  assert.equal(waiting.state, "unknown");
  assert.match(waiting.reason, /waiting for .*runs\/5$/);
  assert.equal(waiting.stalled, undefined);
  const stalled = classifyMainHealth([run(4, "cancelled", SHA_B), run(3, "skipped", SHA_A)]);
  assert.equal(stalled.state, "unknown");
  assert.equal(stalled.stalled.runId, 4);
  assert.equal(classifyMainHealth({ message: "rate limited" }).state, "unknown");
  assert.equal(classifyMainHealth(null).state, "unknown");
});

test("a red images run holds merges even while verify is green", async (t) => {
  const gh = fakeGh({ "verify.yml": [run(20, "success", SHA_C)], "images.yml": [run(9, "failure", SHA_B), run(8, "success", SHA_A)] });
  const health = await resolve(stateDir(t), gh);
  assert.equal(health.state, "red");
  assert.equal(health.workflow, "images.yml");
  assert.equal(mayMerge(health, [closes(12)]), false);
  assert.equal(created(gh.calls)[0][3], "ci: images.yml on main is failing after #1501");
  assert.equal(
    combineGates([{ workflow: "verify.yml", health: { state: "unknown", reason: "x" } }, { workflow: "images.yml", health: { state: "red", firstFailing: {} } }]).workflow,
    "images.yml",
  );
});

test("no finished run holds merges, and a stalled gate is re-run so the hold cannot last for ever", async (t) => {
  const gh = fakeGh({ "verify.yml": [run(4, "cancelled", SHA_B)], "images.yml": [run(3, "success", SHA_A)] });
  const health = await resolve(stateDir(t), gh);
  assert.equal(health.state, "unknown");
  assert.match(health.reason, /^verify\.yml: no passed or failed run in the last 1$/);
  assert.equal(mayMerge(health, [closes(12)]), false);
  assert.deepEqual(gh.calls.filter(([group, verb]) => group === "run" && verb === "rerun"), [["run", "rerun", "4"]]);
  assert.equal(created(gh.calls).length, 0, "an unknown main files no issue");
});

test("only the open fix issue, linked by a closing reference, lets a pull request merge while main is red", async (t) => {
  const dir = stateDir(t);
  const gh = fakeGh({ "verify.yml": [run(9, "failure", SHA_B), run(8, "success", SHA_A)] });
  const health = await resolve(dir, gh);
  assert.deepEqual(health.incident, { runId: 9, sha: SHA_B, url: "https://github.example/o/r/actions/runs/9", workflow: "verify.yml", pr: 1501, issue: 1600, repo: "o/r" });
  assert.equal(mayMerge(health, [closes(1600)]), true);
  assert.equal(mayMerge(health, [closes(12)]), false);
  assert.equal(mayMerge(health, []), false, "body text alone is not a closing reference");
  assert.equal(mayMerge({ state: "red", incident: { issue: null, repo: "o/r" } }, [closes(1600)]), false);
  assert.equal(mayMerge(health, [closes(1600, "other", "r")]), false, "the same number in another repository is not the fix issue");
  assert.equal(mayMerge(health, [closes(1600, "o", "other")]), false);
  assert.equal(mayMerge(health, [closes(1600, "O", "R")]), true, "owner and name compare without case, as GitHub does");
  assert.equal(mayMerge({ ...health, incident: { ...health.incident, repo: undefined } }, [closes(1600)]), false);
  assert.equal(mayMerge({ state: "green" }, []), true);

  const again = await resolve(dir, gh);
  assert.equal(again.incident.issue, 1600);
  assert.equal(created(gh.calls).length, 1, "the same red streak files no second issue while its issue is open");
});

test("a closed fix issue does not exempt, and a still-red main files a fresh one naming it", async (t) => {
  const dir = stateDir(t);
  const runs = { "verify.yml": [run(9, "failure", SHA_B), run(8, "success", SHA_A)] };
  await resolve(dir, fakeGh(runs, { issueUrls: ["https://github.example/o/r/issues/1600"] }));
  const closed = fakeGh(runs, { issueState: "CLOSED", issueUrls: ["https://github.example/o/r/issues/1700"] });
  const health = await resolve(dir, closed);
  assert.equal(health.incident.issue, 1700);
  assert.equal(health.incident.pr, 1501);
  assert.equal(mayMerge(health, [closes(1600)]), false);
  assert.equal(mayMerge(health, [closes(1700)]), true);
  const [create] = created(closed.calls);
  assert.match(create[create.indexOf("--body") + 1], /#1600 was closed, but `main` is still failing/);
  assert.equal(readIncident(dir).issue, 1700);
  assert.equal(closed.calls.filter(([group]) => group === "api").length, 0, "the causing pull request is remembered");
});

test("a green main clears the incident, and a failed issue create is retried on the next pass", async (t) => {
  const dir = stateDir(t);
  const failing = fakeGh({ "verify.yml": [run(9, "failure", SHA_B)] }, { issueUrls: ["not a url"] });
  assert.equal((await resolve(dir, failing)).incident.issue, null);
  const retry = fakeGh({ "verify.yml": [run(10, "failure", SHA_C), run(9, "failure", SHA_B)] });
  assert.equal((await resolve(dir, retry)).incident.issue, 1600);
  assert.equal(retry.calls.filter(([group]) => group === "api").length, 0, "the causing pull request is remembered");

  const green = fakeGh({ "verify.yml": [run(11, "success", SHA_C), run(10, "failure", SHA_C)] });
  assert.deepEqual(await resolve(dir, green), { state: "green" });
  assert.equal(readIncident(dir), null);
});

test("a green main closes the open fix issue, and keeps the incident until the close succeeds", async (t) => {
  const dir = stateDir(t);
  await resolve(dir, fakeGh({ "verify.yml": [run(9, "failure", SHA_B)] }));
  const greenRuns = { "verify.yml": [run(10, "success", SHA_C), run(9, "failure", SHA_B)] };

  const refused = fakeGh(greenRuns, { closeFails: true });
  assert.deepEqual(await resolve(dir, refused), { state: "green" });
  assert.equal(readIncident(dir).issue, 1600, "a failed close is retried on the next pass");

  const green = fakeGh(greenRuns);
  assert.deepEqual(await resolve(dir, green), { state: "green" });
  const [close] = closedIssues(green.calls);
  assert.deepEqual(close.slice(0, 3), ["issue", "close", "1600"]);
  assert.match(close[close.indexOf("--comment") + 1], /^`verify\.yml` and every other main gate pass on `main` again/);
  assert.equal(readIncident(dir), null);

  await resolve(dir, fakeGh({ "verify.yml": [run(9, "failure", SHA_B)] }));
  const alreadyClosed = fakeGh(greenRuns, { issueState: "CLOSED" });
  await resolve(dir, alreadyClosed);
  assert.equal(closedIssues(alreadyClosed.calls).length, 0, "an issue the fix closed is not closed again");
  assert.equal(readIncident(dir), null);
});

test("a closed fix issue holds without a new issue while a newer main run is still running", async (t) => {
  const dir = stateDir(t);
  await resolve(dir, fakeGh({ "verify.yml": [run(9, "failure", SHA_B), run(8, "success", SHA_A)] }));
  const fixRunning = { "verify.yml": [run(10, "", SHA_C, "in_progress"), run(9, "failure", SHA_B), run(8, "success", SHA_A)] };
  const merged = fakeGh(fixRunning, { issueState: "CLOSED", issueUrls: ["https://github.example/o/r/issues/1700"] });
  const health = await resolve(dir, merged);
  assert.equal(health.state, "unknown");
  assert.match(health.reason, /^#1600 is closed and https:\/\/github\.example\/o\/r\/actions\/runs\/10 has not finished$/);
  assert.equal(created(merged.calls).length, 0, "the merged fix files no orphan issue");
  assert.equal(mayMerge(health, [closes(1600)]), false);
  assert.equal(readIncident(dir).issue, 1600);
  assert.equal(classifyMainHealth(fixRunning["verify.yml"]).running.runId, 10);
  assert.equal(classifyMainHealth([run(9, "failure", SHA_B), run(10, "", SHA_C, "in_progress")]).running, undefined, "an older run is not the fix");
});

test("an unreadable run list holds merges with the error code instead of guessing", async (t) => {
  const runGh = async () => {
    throw new Error("gh failed (exit 1)");
  };
  const health = await resolveMainHealth({ ghRepo: "o/r", stateDir: stateDir(t), runGh, gates: GATES });
  assert.equal(health.state, "unknown");
  assert.match(health.reason, /^verify\.yml: GRDR-DEV-0016 /);
});

test("fixIssueText names the workflow, and the commit when no pull request is linked", () => {
  const text = fixIssueText({ workflow: "verify.yml", firstFailing: { sha: SHA_A, url: "u1" }, latest: { url: "u2" }, pr: null });
  assert.equal(text.title, "ci: verify.yml on main is failing after commit aaaaaaaaaaaa");
  assert.match(text.body, /^Pull requests are not merging because the `verify\.yml` run on `main` is failing/);
});
