// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { BRAND_ALLOW_FILE, BRAND_LITERALS_FILE } from "../../scripts/brand-literals.mjs";
import { evaluateGitHook } from "./git-commit-gate.mjs";
import {
  evaluateReviewCommand,
  evaluateReviewEditPayload,
  evaluateReviewReconsiderGate,
  getReviewStatus,
  loadReviewRules,
  reconsiderReviewApproach,
  recordReviewRound,
  resolveGitContext,
  resolveReviewScope,
} from "./review-check.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = join(HERE, "..", "..");
const HOOK_SCRIPT = join(HERE, "review-check.mjs");

function initTempRepo(t, branch = "feat/test-review") {
  const dir = mkdtempSync(join(tmpdir(), "grdr-review-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => {
    const res = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
    if (res.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${res.stderr}`);
    return res.stdout.trim();
  };
  git("init", "-b", "main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  mkdirSync(join(dir, "crates/grdr-core/src"), { recursive: true });
  writeFileSync(join(dir, "crates/grdr-core/src/lib.rs"), "pub fn base() {}\n", "utf8");
  writeFileSync(join(dir, "crates/grdr-core/src/other.rs"), "pub fn other() {}\n", "utf8");
  for (const file of [BRAND_LITERALS_FILE, BRAND_ALLOW_FILE]) {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), readFileSync(join(REPO_ROOT, file)));
  }
  git("add", ".");
  git("commit", "-m", "chore: base");
  git("update-ref", "refs/remotes/origin/main", "HEAD");
  if (branch !== "main") {
    git("switch", "-c", branch);
  }
  return { dir, git };
}

test("review-rules.json loads canonical configuration", () => {
  const rules = loadReviewRules();
  assert.equal(rules.maxFailedRounds, 3);
  assert.equal(rules.subsequentReviewsDeltaOnly, true);
  assert.equal(rules.groupSimilarBugs, true);
  assert.equal(rules.stateFileName, "grdr-review-rounds.json");
});

test("full scope in round 1, delta scope in rounds 2-3, and 3-round reconsider gate across all tool formats", (t) => {
  const { dir, git } = initTempRepo(t);
  writeFileSync(join(dir, "crates/grdr-core/src/lib.rs"), "pub fn v1() {}\n", "utf8");
  git("add", ".");
  git("commit", "-m", "feat(core): r1");
  const r1Sha = git("rev-parse", "HEAD");

  const s1 = resolveReviewScope({ cwd: dir });
  assert.equal(s1.exitCode, 0);
  assert.equal(s1.mode, "full");
  assert.equal(s1.diffRange, "origin/main...HEAD");
  assert.deepEqual(s1.changedFiles, ["crates/grdr-core/src/lib.rs"]);

  const rec1 = recordReviewRound({ cwd: dir, verdict: "fail", blocking: 1, hardening: 0, summary: "r1 failed" });
  assert.equal(rec1.failedRounds, 1);
  assert.equal(rec1.reconsiderRequired, false);
  assert.deepEqual(evaluateReviewReconsiderGate(dir), []);

  writeFileSync(join(dir, "crates/grdr-core/src/other.rs"), "pub fn other_v2() {}\n", "utf8");
  git("add", ".");
  git("commit", "-m", "fix(core): r2 fix other");
  const r2Sha = git("rev-parse", "HEAD");

  const s2 = resolveReviewScope({ cwd: dir });
  assert.equal(s2.exitCode, 0);
  assert.equal(s2.mode, "delta");
  assert.equal(s2.round, 2);
  assert.equal(s2.diffRange, `${r1Sha}..HEAD`);
  assert.deepEqual(s2.changedFiles, ["crates/grdr-core/src/other.rs"]);

  const rec2 = recordReviewRound({ cwd: dir, verdict: "fail", blocking: 0, hardening: 2, summary: "r2 failed" });
  assert.equal(rec2.failedRounds, 2);
  assert.deepEqual(evaluateReviewReconsiderGate(dir), []);

  writeFileSync(join(dir, "crates/grdr-core/src/other.rs"), "pub fn other_v3() {}\n", "utf8");
  git("add", ".");
  git("commit", "-m", "fix(core): r3 fix other");

  const s3 = resolveReviewScope({ cwd: dir });
  assert.equal(s3.exitCode, 0);
  assert.equal(s3.mode, "delta");
  assert.equal(s3.round, 3);
  assert.equal(s3.diffRange, `${r2Sha}..HEAD`);

  const rec3 = recordReviewRound({ cwd: dir, verdict: "fail", blocking: 1, hardening: 1, summary: "r3 failed" });
  assert.equal(rec3.failedRounds, 3);
  assert.equal(rec3.reconsiderRequired, true);

  const scopeBlocked = spawnSync(process.execPath, [HOOK_SCRIPT, "--scope", "--cwd", dir], { encoding: "utf8" });
  assert.equal(scopeBlocked.status, 2);
  assert.equal(JSON.parse(scopeBlocked.stdout).mode, "reconsider-required");

  const targetFile = join(dir, "crates/grdr-core/src/lib.rs");
  for (const payload of [
    { tool_name: "Edit", cwd: dir, tool_input: { file_path: targetFile, old_string: "a", new_string: "b" } },
    { tool_name: "Write", cwd: dir, tool_input: { file_path: targetFile, content: "x" } },
    { tool_name: "MultiEdit", cwd: dir, tool_input: { file_path: targetFile, edits: [{ old_string: "a", new_string: "b" }] } },
    { toolCall: { name: "edit_file", args: { Path: targetFile, Target: "a", Replacement: "b" } }, cwd: dir },
    { toolCall: { name: "write_file", args: { TargetFile: targetFile, Content: "x" } }, cwd: dir },
  ]) {
    const findings = evaluateReviewEditPayload(payload, dir);
    assert.equal(findings.length, 1);
    assert.match(findings[0], /3\/3 failed review rounds/);
    assert.match(findings[0], /--reconsider/);
  }

  const cliEdit = spawnSync(process.execPath, [HOOK_SCRIPT], {
    input: JSON.stringify({ tool_name: "Edit", cwd: dir, tool_input: { file_path: targetFile } }),
    encoding: "utf8",
  });
  assert.equal(cliEdit.status, 2);
  assert.match(cliEdit.stderr, /--reconsider/);

  for (const cmd of [
    'git commit -m "fix(core): try patch 4"',
    "git push origin feat/test-review",
    "gh pr ready 42",
    `Set-Location "${dir}"; gh pr ready 42`,
  ]) {
    const cmdFindings = evaluateReviewCommand(cmd, dir);
    assert.equal(cmdFindings.length, 1, `expected block for: ${cmd}`);
    assert.match(cmdFindings[0], /3\/3 failed review rounds/);
  }

  assert.deepEqual(
    evaluateReviewCommand(
      'node .claude/hooks/review-check.mjs --reconsider --reason "stop gh pr ready loop and use state enum"',
      dir,
    ),
    [],
  );

  assert.throws(
    () => reconsiderReviewApproach({ cwd: dir, reason: "   " }),
    /requires a non-empty --reason/,
  );

  const reset = reconsiderReviewApproach({ cwd: dir, reason: "replace implicit flags with state enum" });
  assert.equal(reset.approachEpoch, 2);
  assert.equal(reset.failedRounds, 0);
  assert.equal(reset.lastReviewedSha, null);

  assert.deepEqual(evaluateReviewEditPayload({ tool_name: "Edit", cwd: dir, tool_input: { file_path: targetFile } }, dir), []);
  assert.deepEqual(evaluateReviewCommand('git commit -m "refactor(core): explicit enum"', dir), []);

  const sFresh = resolveReviewScope({ cwd: dir });
  assert.equal(sFresh.exitCode, 0);
  assert.equal(sFresh.mode, "full");
  assert.equal(sFresh.approachEpoch, 2);
});

test("pass resets failedRounds, worktree .git files resolve cleanly, and branch switches isolate state", (t) => {
  const { dir, git } = initTempRepo(t, "main");
  const wtParent = mkdtempSync(join(tmpdir(), "grdr-wt-review-"));
  t.after(() => rmSync(wtParent, { recursive: true, force: true }));
  const wtDir = join(wtParent, "wt-10");
  git("worktree", "add", "-b", "feat/wt-branch", wtDir, "HEAD");

  writeFileSync(join(wtDir, "crates/grdr-core/src/lib.rs"), "pub fn wt() {}\n", "utf8");
  spawnSync("git", ["-C", wtDir, "add", "."], { encoding: "utf8" });
  spawnSync("git", ["-C", wtDir, "commit", "-m", "feat(core): wt"], { encoding: "utf8" });

  const ctx = resolveGitContext(join(wtDir, "crates/grdr-core/src"));
  assert.ok(ctx);
  assert.equal(ctx.branch, "feat/wt-branch");

  recordReviewRound({ cwd: wtDir, verdict: "fail", blocking: 1 });
  recordReviewRound({ cwd: wtDir, verdict: "fail", blocking: 1 });
  const passed = recordReviewRound({ cwd: wtDir, verdict: "pass", blocking: 0, hardening: 0 });
  assert.equal(passed.failedRounds, 0);
  assert.equal(passed.reconsiderRequired, false);

  assert.equal(spawnSync("git", ["-C", wtDir, "status", "--porcelain"], { encoding: "utf8" }).stdout.trim(), "");

  recordReviewRound({ cwd: wtDir, verdict: "fail", blocking: 1 });
  recordReviewRound({ cwd: wtDir, verdict: "fail", blocking: 1 });
  recordReviewRound({ cwd: wtDir, verdict: "fail", blocking: 1 });
  assert.equal(evaluateReviewReconsiderGate(wtDir).length, 1);

  spawnSync("git", ["-C", wtDir, "switch", "-c", "feat/other-branch"], { encoding: "utf8" });
  assert.deepEqual(evaluateReviewReconsiderGate(wtDir), []);
  assert.equal(getReviewStatus({ cwd: wtDir }).reconsiderRequired, false);
  const rawSaved = JSON.parse(readFileSync(ctx.statePath, "utf8"));
  assert.equal(rawSaved.branch, "feat/wt-branch");
});

test("git pre-commit gate blocks commits after 3 failed rounds and allows after reconsider (Codex binding)", (t) => {
  const { dir, git } = initTempRepo(t, "feat/git-hook-gate");
  writeFileSync(join(dir, "crates/grdr-core/src/lib.rs"), "pub fn v1() {}\n", "utf8");
  git("add", ".");
  git("commit", "-m", "feat: v1");

  recordReviewRound({ cwd: dir, verdict: "fail", blocking: 1 });
  recordReviewRound({ cwd: dir, verdict: "fail", blocking: 1 });
  recordReviewRound({ cwd: dir, verdict: "fail", blocking: 1 });

  writeFileSync(join(dir, "crates/grdr-core/src/lib.rs"), "pub fn v2() {}\n", "utf8");
  git("add", ".");

  const preCommitBlocked = evaluateGitHook("pre-commit", [], { cwd: dir, env: { GRDR_SKIP_AUDIT_STAMPS: "1" } });
  assert.ok(preCommitBlocked.some((m) => m.includes("3/3 failed review rounds")), preCommitBlocked.join("\n"));

  reconsiderReviewApproach({ cwd: dir, reason: "redesign core state type" });
  const preCommitAllowed = evaluateGitHook("pre-commit", [], { cwd: dir, env: { GRDR_SKIP_AUDIT_STAMPS: "1" } });
  assert.deepEqual(preCommitAllowed, []);
});

test("Claude Code settings registers review-check.mjs on Edit|Write|MultiEdit", () => {
  const settings = JSON.parse(readFileSync(join(REPO_ROOT, ".claude/settings.json"), "utf8"));
  const pre = settings.hooks?.PreToolUse ?? [];
  const editGroup = pre.find((entry) => entry.matcher === "Edit|Write|MultiEdit");
  assert.ok(editGroup, "missing Edit|Write|MultiEdit PreToolUse hook group");
  assert.ok(
    (editGroup.hooks ?? []).some((h) => String(h.command).includes("review-check.mjs")),
    "review-check.mjs missing from Claude Code Edit|Write|MultiEdit PreToolUse hooks",
  );
});
