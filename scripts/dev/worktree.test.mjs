// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for scripts/dev/worktree.mjs covering creation, lock-free rescue, and pruning.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { createWorktree, hasIndexLock, pruneWorktree, rescueWorktree, resolveGitDir } from "./worktree.mjs";

function makeRepo(t) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-wt-repo-"));
  const wtRoot = mkdtempSync(join(tmpdir(), "grdr-wt-pool-"));
  t.after(() => {
    rmSync(dir, { recursive: true, force: true });
    rmSync(wtRoot, { recursive: true, force: true });
  });
  const git = (...args) => execFileSync("git", args, { cwd: dir, encoding: "utf8" });
  git("init", "-b", "main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  writeFileSync(join(dir, "AGENTS.md"), "# AGENTS\n", "utf8");
  git("add", "AGENTS.md");
  git("commit", "-m", "chore: init");
  return { repo: dir, wtRoot };
}

test("createWorktree creates isolated worktree and rescueWorktree preserves dirty edits without touching index.lock", (t) => {
  const { repo, wtRoot } = makeRepo(t);
  const env = { ...process.env, GRDR_WT_ROOT: wtRoot };
  const wt = createWorktree({ repoRoot: repo, issue: 12, branch: "feat/12-sample", base: "main", env });
  assert.equal(existsSync(join(wt, "AGENTS.md")), true);
  assert.equal(hasIndexLock(wt), false);

  writeFileSync(join(wt, "AGENTS.md"), "# Modified\n", "utf8");
  writeFileSync(join(wt, "untracked.txt"), "hello\n", "utf8");
  const lockFile = join(resolveGitDir(wt), "index.lock");
  writeFileSync(lockFile, "stale", "utf8");
  assert.equal(hasIndexLock(wt), true);

  const rescued = rescueWorktree({ repoRoot: repo, srcDir: wt, issue: 12, branch: "feat/12-sample", env });
  assert.equal(rescued.rescued, true);
  assert.notEqual(rescued.worktree, wt);
  assert.equal(existsSync(lockFile), true);
  assert.equal(readFileSync(join(rescued.worktree, "AGENTS.md"), "utf8"), "# Modified\n");
  assert.equal(readFileSync(join(rescued.worktree, "untracked.txt"), "utf8"), "hello\n");
  assert.equal(hasIndexLock(rescued.worktree), false);

  assert.equal(pruneWorktree({ repoRoot: repo, dir: rescued.worktree, env }), true);
  assert.equal(existsSync(rescued.worktree), false);
});
