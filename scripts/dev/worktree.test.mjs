// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for scripts/dev/worktree.mjs covering creation, lock-free rescue, and pruning.

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import { fetchLatestMain, pruneWorktree, reclaimStaleFetchLocks, syncCleanMainCheckout } from "./git-ops.mjs";
import { createWorktree, hasIndexLock, reclaimStaleBuildLocks, rescueWorktree, resolveGitDir } from "./worktree.mjs";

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

function makeRemoteRepo(t) {
  const bare = mkdtempSync(join(tmpdir(), "grdr-bare-repo-"));
  const repo = mkdtempSync(join(tmpdir(), "grdr-clone-repo-"));
  const wtRoot = mkdtempSync(join(tmpdir(), "grdr-wt-pool2-"));
  t.after(() => {
    rmSync(bare, { recursive: true, force: true });
    rmSync(repo, { recursive: true, force: true });
    rmSync(wtRoot, { recursive: true, force: true });
  });
  execFileSync("git", ["init", "--bare", "-b", "main", bare], { encoding: "utf8" });
  execFileSync("git", ["clone", bare, repo], { encoding: "utf8" });
  const git = (...args) => execFileSync("git", args, { cwd: repo, encoding: "utf8" });
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  writeFileSync(join(repo, "AGENTS.md"), "# AGENTS\n", "utf8");
  git("add", "AGENTS.md");
  git("commit", "-m", "chore: init");
  git("push", "-u", "origin", "main");
  return { bare, repo, wtRoot, git };
}

test("reclaimStaleFetchLocks removes stale locks only when git is idle and preserves fresh/non-lock/symlink files", (t) => {
  const { repo } = makeRemoteRepo(t);
  const gitDir = resolveGitDir(repo);
  const originLock = join(gitDir, "refs/remotes/origin/main.lock");
  const fetchHeadLock = join(gitDir, "FETCH_HEAD.lock");
  const originMain = join(gitDir, "refs/remotes/origin/main");
  const configPath = join(gitDir, "config");

  writeFileSync(originLock, "", "utf8");
  writeFileSync(fetchHeadLock, "", "utf8");
  const past = new Date(Date.now() - 300_000);
  utimesSync(originLock, past, past);
  utimesSync(fetchHeadLock, past, past);

  const skipped = reclaimStaleFetchLocks(repo, { staleMs: 120_000, checkActiveGit: () => true });
  assert.equal(skipped.skippedActiveGit, true);
  assert.deepEqual(skipped.removed, []);
  assert.equal(existsSync(originLock), true);
  assert.equal(existsSync(fetchHeadLock), true);

  const freshLock = join(gitDir, "refs/remotes/origin/fresh.lock");
  writeFileSync(freshLock, "", "utf8");

  const symlinkLock = join(gitDir, "refs/remotes/origin/linked.lock");
  const outsideFile = join(gitDir, "do-not-delete.txt");
  writeFileSync(outsideFile, "keep", "utf8");
  let createdLink = false;
  try {
    symlinkSync(outsideFile, symlinkLock);
    createdLink = true;
  } catch (err) {
    if (err?.code !== "EPERM" && err?.code !== "EACCES") throw err;
  }

  const res = reclaimStaleFetchLocks(repo, { staleMs: 120_000, checkActiveGit: () => false });
  assert.equal(res.skippedActiveGit, false);
  assert.equal(existsSync(originLock), false);
  assert.equal(existsSync(fetchHeadLock), false);
  assert.equal(existsSync(freshLock), true);
  assert.equal(existsSync(originMain), true);
  assert.equal(existsSync(configPath), true);
  assert.equal(existsSync(outsideFile), true);
  if (createdLink) assert.equal(existsSync(symlinkLock), true);
});

test("fetchLatestMain recovers stale lock, aligns origin/main and origin/latest-main, and only fast-forwards clean main", (t) => {
  const { bare, repo, wtRoot, git } = makeRemoteRepo(t);
  const env = { ...process.env, GRDR_WT_ROOT: wtRoot };

  const pusher = mkdtempSync(join(tmpdir(), "grdr-pusher-"));
  t.after(() => rmSync(pusher, { recursive: true, force: true }));
  execFileSync("git", ["clone", bare, pusher], { encoding: "utf8" });
  execFileSync("git", ["config", "user.name", "Test"], { cwd: pusher });
  execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: pusher });
  writeFileSync(join(pusher, "next.txt"), "v2\n", "utf8");
  execFileSync("git", ["add", "next.txt"], { cwd: pusher });
  execFileSync("git", ["commit", "-m", "feat: upstream commit"], { cwd: pusher });
  execFileSync("git", ["push", "origin", "main"], { cwd: pusher });
  const newTip = execFileSync("git", ["rev-parse", "HEAD"], { cwd: pusher, encoding: "utf8" }).trim();

  writeFileSync(join(repo, "dirty.txt"), "uncommitted\n", "utf8");
  const dirtyRes = syncCleanMainCheckout(repo);
  assert.equal(dirtyRes.synced, false);
  assert.equal(dirtyRes.reason, "dirty-worktree");

  const originLock = join(resolveGitDir(repo), "refs/remotes/origin/main.lock");
  writeFileSync(originLock, "", "utf8");
  const past = new Date(Date.now() - 300_000);
  utimesSync(originLock, past, past);

  const fetchedRef = fetchLatestMain(repo, {
    force: true,
    syncMain: true,
    staleMs: 120_000,
    checkActiveGit: () => false,
    env,
  });
  assert.equal(fetchedRef, "origin/latest-main");
  assert.equal(existsSync(originLock), false);
  assert.equal(git("rev-parse", "origin/latest-main").trim(), newTip);
  assert.equal(git("rev-parse", "origin/main").trim(), newTip);
  assert.notEqual(git("rev-parse", "HEAD").trim(), newTip);

  rmSync(join(repo, "dirty.txt"));
  const cleanRes = syncCleanMainCheckout(repo);
  assert.equal(cleanRes.synced, true);
  assert.equal(git("rev-parse", "HEAD").trim(), newTip);
});

test("reclaimStaleBuildLocks removes exited-PID stale locks and preserves live-PID locks", (t) => {
  const buildRoot = mkdtempSync(join(tmpdir(), "grdr-build-locks-"));
  t.after(() => rmSync(buildRoot, { recursive: true, force: true }));
  const slotsDir = join(buildRoot, ".slots");
  mkdirSync(slotsDir, { recursive: true });

  const exited = spawnSync(process.execPath, ["-e", "process.exit(0)"]);
  const deadPid = exited.pid || 999999;
  const deadLock = join(slotsDir, "prio-0.lock");
  const deadOwner = join(slotsDir, "prio-0.owner");
  writeFileSync(deadLock, `${deadPid}\n`, "utf8");
  writeFileSync(deadOwner, `${deadPid}\n`, "utf8");
  const past = new Date(Date.now() - 60_000);
  utimesSync(deadLock, past, past);

  const liveLock = join(slotsDir, "slot-0.lock");
  const liveOwner = join(slotsDir, "slot-0.owner");
  writeFileSync(liveLock, `${process.pid}\n`, "utf8");
  writeFileSync(liveOwner, `${process.pid}\n`, "utf8");
  utimesSync(liveLock, past, past);

  const res = reclaimStaleBuildLocks(buildRoot, { staleMs: 5_000 });
  assert.deepEqual(res.removed, [deadLock]);
  assert.equal(existsSync(deadLock), false);
  assert.equal(existsSync(deadOwner), false);
  assert.equal(existsSync(liveLock), true);
  assert.equal(existsSync(liveOwner), true);

  const raceLock = join(slotsDir, "slot-1.lock");
  const raceOwner = join(slotsDir, "slot-1.owner");
  writeFileSync(raceLock, `${process.pid}\n`, "utf8");
  writeFileSync(raceOwner, `${deadPid}\n`, "utf8");
  utimesSync(raceLock, past, past);

  const corruptLock = join(slotsDir, "slot-2.lock");
  writeFileSync(corruptLock, "not-a-pid\n", "utf8");
  utimesSync(corruptLock, past, past);

  const raceRes = reclaimStaleBuildLocks(buildRoot, { staleMs: 5_000 });
  assert.deepEqual(raceRes.removed, []);
  assert.equal(existsSync(raceLock), true);
  assert.equal(existsSync(corruptLock), true);

  assert.throws(() => reclaimStaleBuildLocks(buildRoot, { staleMs: -1 }), /GRDR-DEV-0001/);
  assert.throws(() => reclaimStaleBuildLocks(buildRoot, { staleMs: Number.NaN }), /GRDR-DEV-0001/);
  assert.throws(() => reclaimStaleFetchLocks(buildRoot, { staleMs: -1 }), /GRDR-DEV-0001/);

  const worktreeCli = fileURLToPath(new URL("./worktree.mjs", import.meta.url));
  for (const badArgs of [
    ["rescue-locks", "--stale-ms", "-5"],
    ["rescue-locks", "--stale-ms", "10abc"],
    ["rescue-locks", "--build-root", ""],
    ["rescue-locks", "--build-root", "   "],
    ["rescue-locks", "--build-root", "--force"],
  ]) {
    const cliRes = spawnSync(process.execPath, [worktreeCli, ...badArgs], { encoding: "utf8" });
    assert.equal(cliRes.status, 2, `expected exit 2 for ${badArgs.join(" ")}`);
  }
});
