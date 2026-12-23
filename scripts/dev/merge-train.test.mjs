// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { readOptions, trainStatusArgs } from "./merge-train.mjs";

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

test("trainStatusArgs posts a passing merge-train status that links the train", () => {
  const sha = "a".repeat(40);
  assert.deepEqual(trainStatusArgs("o/r", sha, { number: 7, url: "https://github.example/o/r/pull/7" }), [
    "api", "-X", "POST", `repos/o/r/statuses/${sha}`,
    "-f", "state=success",
    "-f", "context=merge-train",
    "-f", "target_url=https://github.example/o/r/pull/7",
    "-f", "description=Verified in merge train #7",
  ]);
  for (const bad of ["abc", "-f", `${sha}/x`]) assert.throws(() => trainStatusArgs("o/r", bad, { number: 7, url: "" }), /GRDR-DEV-0007/);
});

test("merge-train, fresh or resumed, never merges a pull request nor writes main-health state", () => {
  const source = readFileSync(new URL("./merge-train.mjs", import.meta.url), "utf8");
  for (const name of ["buildMergePrArgs", "finishMergedPr", "resolveMainHealth", "checkBatchAuditDue", "main-health.mjs", "audit-due.mjs"]) {
    assert.equal(source.includes(name), false, name);
  }
  assert.equal(/["']merge["']\s*,\s*["']--squash["']|["']pr["']\s*,\s*["']merge["']/.test(source), false);
});
