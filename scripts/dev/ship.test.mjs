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

test("validateShipInputs waives issue and design-doc requirements for dev-meta-only changes", (t) => {
  const dir = makeRuleRepo(t);
  const devMetaErrs = validateShipInputs({
    issue: 0,
    branch: "chore/dev-meta-tweak",
    commitSubject: "chore(dev-meta): update agent workflow rules",
    bodyText: "Pure dev-meta update without issue or design ref.",
    changedFiles: [".claude/skills/foo/SKILL.md", "scripts/dev/worktree.mjs", "AGENTS.md"],
    repoRoot: dir,
  });
  assert.deepEqual(devMetaErrs, []);

  const folderContextErrs = validateShipInputs({
    issue: 0,
    branch: "chore/folder-context",
    commitSubject: "docs(agents): move web rules into web/AGENTS.md",
    bodyText: "Pure dev-meta update without issue or design ref.",
    changedFiles: ["web/AGENTS.md", "web/CLAUDE.md", "crates/grdr-core/CLAUDE.md", "AGENTS.md"],
    repoRoot: dir,
  });
  assert.deepEqual(folderContextErrs, []);

  mkdirSync(join(dir, "security"), { recursive: true });
  writeFileSync(join(dir, "security/trust-core.paths"), "# trust core\ncrates/grdr-core/**\n", "utf8");
  const contractErrs = validateShipInputs({
    issue: 0,
    branch: "chore/core-contract",
    commitSubject: "docs(core): change the crate contract",
    bodyText: "No issue.",
    changedFiles: ["crates/grdr-core/AGENTS.md"],
    repoRoot: dir,
  });
  assert.ok(contractErrs.some((e) => e.includes("accompanying GitHub issue")), "a trust-core contract needs an issue");

  const mixedErrs = validateShipInputs({
    issue: 700,
    branch: "feat/mixed-prod",
    commitSubject: "feat(core): mixed change",
    bodyText: "Missing issue and design ref",
    changedFiles: ["scripts/dev/worktree.mjs", "crates/grdr-core/src/lib.rs"],
    repoRoot: dir,
  });
  assert.ok(mixedErrs.some((e) => e.includes("Closes #700")));
  assert.ok(mixedErrs.some((e) => e.includes("governing docs/design/")));
});
