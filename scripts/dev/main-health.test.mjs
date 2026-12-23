// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildMainRunsArgs, classifyMainHealth, fixIssueText, mayMerge, readIncident, resolveMainHealth } from "./main-health.mjs";

const SHA_A = "a".repeat(40);
const SHA_B = "b".repeat(40);
const SHA_C = "c".repeat(40);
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

function fakeGh(runs, { pr = 1501, issueUrl = "https://github.example/o/r/issues/1600" } = {}) {
  const calls = [];
  const runGh = async (args) => {
    calls.push(args);
    if (args[0] === "run") return JSON.stringify(runs);
    if (args[0] === "api") return `${pr}\n`;
    if (args[0] === "issue") return `${issueUrl}\n`;
    throw new Error(`unexpected gh ${args.join(" ")}`);
  };
  return { runGh, calls };
}

test("the main gate query reads push runs of verify.yml on main", () => {
  const args = buildMainRunsArgs();
  assert.deepEqual(args.slice(0, 8), ["run", "list", "--workflow", "verify.yml", "--branch", "main", "--event", "push"]);
});

test("classifyMainHealth takes the newest passed or failed run and ignores cancelled and running ones", () => {
  assert.deepEqual(classifyMainHealth([]), { state: "green" });
  assert.deepEqual(classifyMainHealth([run(3, "", SHA_C, "in_progress"), run(2, "success", SHA_B)]), { state: "green" });
  const red = classifyMainHealth([run(5, "", SHA_C, "in_progress"), run(4, "cancelled", SHA_C), run(3, "failure", SHA_B), run(2, "timed_out", SHA_A), run(1, "success", SHA_A)]);
  assert.equal(red.state, "red");
  assert.equal(red.latest.runId, 3);
  assert.deepEqual(red.firstFailing, { runId: 2, sha: SHA_A, url: "https://github.example/o/r/actions/runs/2" });
});

test("mayMerge lets only the fix pull request through while main is red, and nothing while main is unknown", () => {
  const red = { state: "red", incident: { issue: 1600 } };
  assert.equal(mayMerge({ state: "green" }, "Closes #12"), true);
  assert.equal(mayMerge(red, "Closes #12"), false);
  assert.equal(mayMerge(red, "Fixes #1600"), true);
  assert.equal(mayMerge({ state: "red", incident: { issue: null } }, "Closes #1600"), false);
  assert.equal(mayMerge({ state: "unknown", reason: "x" }, "Closes #1600"), false);
});

test("a red main files one fix issue naming the failing run and the pull request that caused it", async (t) => {
  const dir = stateDir(t);
  const { runGh, calls } = fakeGh([run(9, "failure", SHA_B), run(8, "success", SHA_A)]);
  const health = await resolveMainHealth({ ghRepo: "o/r", stateDir: dir, runGh });
  assert.equal(health.state, "red");
  assert.deepEqual(health.incident, { runId: 9, sha: SHA_B, url: "https://github.example/o/r/actions/runs/9", pr: 1501, issue: 1600 });
  const create = calls.find((args) => args[0] === "issue");
  assert.equal(create[create.indexOf("--title") + 1], "ci: main is failing after #1501");
  assert.match(create[create.indexOf("--body") + 1], /actions\/runs\/9 on b{40}, the merge of #1501/);
  assert.ok(calls.some((args) => args[0] === "api" && args[1] === `repos/o/r/commits/${SHA_B}/pulls`));

  const again = await resolveMainHealth({ ghRepo: "o/r", stateDir: dir, runGh });
  assert.equal(again.incident.issue, 1600);
  assert.equal(calls.filter((args) => args[0] === "issue").length, 1, "the same red streak files no second issue");
});

test("a green main clears the incident, and a failed issue create is retried on the next pass", async (t) => {
  const dir = stateDir(t);
  const failing = fakeGh([run(9, "failure", SHA_B)], { issueUrl: "not a url" });
  assert.equal((await resolveMainHealth({ ghRepo: "o/r", stateDir: dir, runGh: failing.runGh })).incident.issue, null);
  const retry = fakeGh([run(10, "failure", SHA_C), run(9, "failure", SHA_B)]);
  assert.equal((await resolveMainHealth({ ghRepo: "o/r", stateDir: dir, runGh: retry.runGh })).incident.issue, 1600);
  assert.equal(retry.calls.filter((args) => args[0] === "api").length, 0, "the causing pull request is remembered");

  const green = fakeGh([run(11, "success", SHA_C), run(10, "failure", SHA_C)]);
  assert.deepEqual(await resolveMainHealth({ ghRepo: "o/r", stateDir: dir, runGh: green.runGh }), { state: "green" });
  assert.equal(readIncident(dir), null);
});

test("an unreadable run list holds merges with the error code instead of guessing", async (t) => {
  const runGh = async () => {
    throw new Error("gh failed (exit 1)");
  };
  const health = await resolveMainHealth({ ghRepo: "o/r", stateDir: stateDir(t), runGh });
  assert.equal(health.state, "unknown");
  assert.match(health.reason, /^GRDR-DEV-0016 /);
});

test("fixIssueText names the commit when no pull request is linked", () => {
  const text = fixIssueText({ firstFailing: { sha: SHA_A, url: "u1" }, latest: { url: "u2" }, pr: null });
  assert.equal(text.title, "ci: main is failing after commit aaaaaaaaaaaa");
  assert.match(text.body, /^Pull requests are not merging because/);
});
