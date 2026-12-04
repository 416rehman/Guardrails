// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for scripts/dev/ship.mjs validation rules and zero-LLM commit gating.

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { validateShipInputs } from "./ship.mjs";

const REPO_ROOT = resolve(import.meta.dirname, "../..");

function makeRuleRepo(t) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-ship-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, ".claude/hooks"), { recursive: true });
  writeFileSync(
    join(dir, ".claude/hooks/branch-rules.json"),
    readFileSync(join(REPO_ROOT, ".claude/hooks/branch-rules.json"), "utf8"),
    "utf8",
  );
  return dir;
}

test("validateShipInputs accepts clean Conventional Commit, branch, D-ref, and issue link", (t) => {
  const dir = makeRuleRepo(t);
  const errs = validateShipInputs({
    issue: 692,
    branch: "feat/692-fast-agent-ship-pipeline",
    commitSubject: "perf(dev): add portable batched audit and fast-ship toolkit",
    bodyText: "Closes #692\n\nDocs: docs/design/00-decisions.md, P14.\n",
    changedFiles: ["scripts/dev/ship.mjs"],
    repoRoot: dir,
  });
  assert.deepEqual(errs, []);
});

test("validateShipInputs rejects D-62 leaks, committed screenshots, and bad commit subjects", (t) => {
  const dir = makeRuleRepo(t);
  const errs = validateShipInputs({
    issue: 692,
    branch: "main",
    commitSubject: "fixes stuff\nCo-Authored-By: Bot",
    bodyText: "Fixes GHSA-abcd-1234-efgh without docs or issue link",
    changedFiles: ["web/screenshots/home.png"],
    repoRoot: dir,
  });
  assert.ok(errs.some((e) => e.includes("invalid target branch")));
  assert.ok(errs.some((e) => e.includes("Conventional Commit")));
  assert.ok(errs.some((e) => e.includes("AI attribution")));
  assert.ok(errs.some((e) => e.includes("D-62")));
  assert.ok(errs.some((e) => e.includes("Closes #692")));
  assert.ok(errs.some((e) => e.includes("committed screenshot")));

  for (const shot of ["desktop/screenshots/home.png", "__screenshots__/root.png", "web/apps/console/__screenshots__/snap.png"]) {
    const shotErrs = validateShipInputs({
      issue: 692,
      branch: "feat/692-fast-agent-ship-pipeline",
      commitSubject: "chore(ui): add shot",
      bodyText: "Closes #692\n\nDocs: docs/design/00-decisions.md, P17.\n",
      changedFiles: [shot],
      repoRoot: dir,
    });
    assert.ok(shotErrs.some((e) => e.includes("committed screenshot") && e.includes(shot)), shot);
  }
});
