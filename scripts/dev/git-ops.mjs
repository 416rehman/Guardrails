// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// The git steps the merge scripts share with worktree.mjs, each under a file lock: fetching main into
// origin/latest-main (rescuing stale fetch locks), fast-forwarding a clean main checkout, and
// removing a worktree.

import { execFileSync } from "node:child_process";
import { closeSync, existsSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";

const FETCH_THROTTLE_MS = 60_000;
export const LOCK_STALE_MS = 120_000;
const PRUNE_GIT_TIMEOUT_MS = 60_000;
const GIT_LOCK_ERROR_RE = /Unable to create '.*\.lock': File exists|cannot lock ref/i;
const WIN_GIT_PROC_RE = /^"(?:git|git-[^"]+)\.exe",/im;
const POSIX_GIT_PROC_RE = /^git(-|$)/;

export function resolveWorktreeRoot(repoRoot, env = process.env) {
  if (env.GRDR_WT_ROOT && env.GRDR_WT_ROOT.trim()) return resolve(env.GRDR_WT_ROOT.trim());
  return resolve(repoRoot, ".worktrees");
}

export function withFileLock(lockPath, fn) {
  mkdirSync(dirname(lockPath), { recursive: true });
  for (let i = 0; i < 180; i += 1) {
    try {
      const fd = openSync(lockPath, "wx");
      writeFileSync(fd, `${process.pid}\n`);
      closeSync(fd);
      try {
        return fn();
      } finally {
        try {
          unlinkSync(lockPath);
        } catch {}
      }
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      try {
        if (Date.now() - statSync(lockPath).mtimeMs > LOCK_STALE_MS) unlinkSync(lockPath);
      } catch {}
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500);
    }
  }
  throw new Error(`GRDR-DEV-0001 timed out waiting for lock ${lockPath}`);
}

export function isAnyGitProcessRunning() {
  try {
    if (process.platform === "win32") {
      const out = execFileSync("tasklist", ["/NH", "/FO", "CSV"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
      return WIN_GIT_PROC_RE.test(out);
    }
    try {
      execFileSync("pgrep", ["^git(-|$)"], { stdio: ["ignore", "ignore", "ignore"] });
      return true;
    } catch (pgrepErr) {
      if (pgrepErr?.status === 1) return false;
      const out = execFileSync("ps", ["-eo", "comm"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
      return out.split(/\r?\n/).some((line) => POSIX_GIT_PROC_RE.test(basename(line.trim())));
    }
  } catch {
    return true;
  }
}

export function assertValidStaleMs(staleMs) {
  if (!Number.isSafeInteger(staleMs) || staleMs < 0) {
    throw new Error(`GRDR-DEV-0001 invalid staleMs: ${String(staleMs)}`);
  }
  return staleMs;
}

export function isSafeRegularDir(dirPath) {
  try {
    const st = lstatSync(dirPath);
    return !st.isSymbolicLink() && st.isDirectory();
  } catch {
    return false;
  }
}

export function isSafeSingleLinkFile(st) {
  return !st.isSymbolicLink() && st.isFile() && (st.nlink === undefined || st.nlink <= 1);
}

export function isUnchangedRegularLock(lockPath, prevSt) {
  try {
    const cur = lstatSync(lockPath);
    return isSafeSingleLinkFile(cur) && cur.ino === prevSt.ino && Math.trunc(cur.mtimeMs) === Math.trunc(prevSt.mtimeMs);
  } catch {
    return false;
  }
}

function checkRelativeSegments(baseDir, rawTarget) {
  if (isAbsolute(rawTarget)) return;
  const parts = rawTarget.replace(/\\/g, "/").split("/").filter(Boolean);
  let cur = baseDir;
  for (const seg of parts) {
    if (seg === ".") continue;
    if (seg === "..") { cur = dirname(cur); continue; }
    cur = join(cur, seg);
    if (lstatSync(cur).isSymbolicLink()) {
      throw new Error(`GRDR-DEV-0001 refusing symlinked gitdir segment ${cur}`);
    }
  }
}

function resolveGitPaths(repoRoot) {
  const absRepo = resolve(repoRoot);
  const dotGit = join(absRepo, ".git");
  try {
    const dotSt = lstatSync(dotGit);
    if (dotSt.isSymbolicLink()) throw new Error(`GRDR-DEV-0001 refusing symlinked ${dotGit}`);
    if (dotSt.isFile()) {
      const m = readFileSync(dotGit, "utf8").match(/^gitdir:\s*(.+)$/m);
      if (m) checkRelativeSegments(absRepo, m[1].trim());
    }
  } catch (err) {
    if (err?.code !== "ENOENT") throw err;
  }
  const out = execFileSync("git", ["-C", absRepo, "rev-parse", "--git-dir", "--git-common-dir"], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim().split(/\r?\n/);
  if (out.length < 2 || !out[0] || !out[1]) {
    throw new Error(`GRDR-DEV-0001 cannot resolve git dirs for ${absRepo}`);
  }
  const dirs = out.map((raw) => {
    const abs = resolve(absRepo, raw.trim());
    if (!isSafeRegularDir(abs)) throw new Error(`GRDR-DEV-0001 refusing unsafe git dir ${abs}`);
    return abs;
  });
  return { gitDir: dirs[0], commonGitDir: dirs[1] };
}

function hasSafeDirChain(rootDir, segments) {
  let current = rootDir;
  for (const seg of segments) {
    current = join(current, seg);
    if (!isSafeRegularDir(current)) return false;
  }
  return true;
}

function collectOriginLockFiles(dirPath, out, depth = 0) {
  if (depth > 16 || !isSafeRegularDir(dirPath)) return;
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) collectOriginLockFiles(full, out, depth + 1);
    else if (entry.isFile() && entry.name.endsWith(".lock")) out.push(full);
  }
}

export function reclaimStaleFetchLocks(
  repoRoot,
  { staleMs = LOCK_STALE_MS, force = false, checkActiveGit = isAnyGitProcessRunning } = {},
) {
  const validStaleMs = assertValidStaleMs(staleMs);
  const { gitDir, commonGitDir } = resolveGitPaths(repoRoot);
  if (checkActiveGit()) return { removed: [], skippedActiveGit: true };

  const candidates = new Set([join(commonGitDir, "FETCH_HEAD.lock"), join(gitDir, "FETCH_HEAD.lock")]);
  if (hasSafeDirChain(commonGitDir, ["refs", "remotes", "origin"])) {
    const originLocks = [];
    collectOriginLockFiles(join(commonGitDir, "refs", "remotes", "origin"), originLocks);
    for (const p of originLocks) candidates.add(p);
  }
  const removed = [];
  const now = Date.now();
  for (const lockPath of candidates) {
    let st;
    try { st = lstatSync(lockPath); } catch { continue; }
    if (!isSafeSingleLinkFile(st) || (!force && now - st.mtimeMs < validStaleMs)) continue;
    if (checkActiveGit()) return { removed, skippedActiveGit: true };
    if (!isUnchangedRegularLock(lockPath, st)) continue;
    try { unlinkSync(lockPath); removed.push(lockPath); } catch (err) { if (err?.code !== "ENOENT") throw err; }
  }
  return { removed, skippedActiveGit: false };
}

export function syncCleanMainCheckout(repoRoot) {
  const absRepo = resolve(repoRoot);
  try {
    const branch = execFileSync("git", ["-C", absRepo, "rev-parse", "--abbrev-ref", "HEAD"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
    if (branch !== "main") return { synced: false, reason: "not-on-main" };
    const status = execFileSync("git", ["-C", absRepo, "status", "--porcelain"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
    if (status) return { synced: false, reason: "dirty-worktree" };
    execFileSync("git", ["-C", absRepo, "merge", "--ff-only", "origin/main"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const head = execFileSync("git", ["-C", absRepo, "rev-parse", "--short", "HEAD"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
    return { synced: true, head };
  } catch {
    return { synced: false, reason: "git-error" };
  }
}

export function fetchLatestMain(
  repoRoot,
  { force = false, syncMain = false, staleMs = LOCK_STALE_MS, checkActiveGit = isAnyGitProcessRunning, env = process.env } = {},
) {
  const absRepo = resolve(repoRoot);
  const wtRoot = resolveWorktreeRoot(absRepo, env);
  const stampFile = resolve(wtRoot, ".fetch-latest-main.stamp");
  const lockFile = resolve(wtRoot, ".fetch-latest-main.lock");
  return withFileLock(lockFile, () => {
    if (!force && existsSync(stampFile)) {
      const ageMs = Date.now() - statSync(stampFile).mtimeMs;
      if (ageMs < FETCH_THROTTLE_MS) {
        if (syncMain) syncCleanMainCheckout(absRepo);
        return "origin/latest-main";
      }
    }
    const runWithLockRecovery = (args) => {
      const runGit = () => execFileSync("git", ["-C", absRepo, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
      try {
        return runGit();
      } catch (err) {
        const msg = `${err?.stderr ?? ""}\n${err?.message ?? ""}`;
        if (!GIT_LOCK_ERROR_RE.test(msg)) throw err;
        const rescued = reclaimStaleFetchLocks(absRepo, { staleMs, checkActiveGit });
        if (rescued.removed.length === 0) throw err;
        return runGit();
      }
    };
    runWithLockRecovery(["fetch", "origin", "--no-tags", "--refmap=", "+refs/heads/main:refs/remotes/origin/latest-main"]);
    runWithLockRecovery(["update-ref", "refs/remotes/origin/main", "refs/remotes/origin/latest-main"]);
    writeFileSync(stampFile, `${new Date().toISOString()}\n`, "utf8");
    if (syncMain) syncCleanMainCheckout(absRepo);
    return "origin/latest-main";
  });
}

export function pruneWorktree({ repoRoot, dir, env = process.env }) {
  const target = resolve(dir);
  if (!existsSync(target)) return false;
  const wtRoot = resolveWorktreeRoot(repoRoot, env);
  return withFileLock(resolve(wtRoot, ".worktree-op.lock"), () => {
    try {
      execFileSync("git", ["-C", resolve(repoRoot), "worktree", "remove", "--force", target], {
        stdio: ["ignore", "pipe", "pipe"],
        timeout: PRUNE_GIT_TIMEOUT_MS,
      });
    } catch {
      try {
        rmSync(target, { recursive: true, force: true });
        execFileSync("git", ["-C", resolve(repoRoot), "worktree", "prune"], {
          stdio: ["ignore", "pipe", "pipe"],
          timeout: PRUNE_GIT_TIMEOUT_MS,
        });
      } catch {
        return false;
      }
    }
    return true;
  });
}
