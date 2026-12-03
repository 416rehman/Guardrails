// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Serialized NVMe worktree creation, stale-lock rescue, and cleanup without .git/ internals edits.

import { execFileSync } from "node:child_process";
import {
  closeSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const FETCH_THROTTLE_MS = 60_000;
const LOCK_STALE_MS = 120_000;

export function resolveWorktreeRoot(repoRoot, env = process.env) {
  if (env.GRDR_WT_ROOT && env.GRDR_WT_ROOT.trim()) return resolve(env.GRDR_WT_ROOT.trim());
  if (process.platform === "win32" && existsSync("F:/")) return "F:/guardrails-wt";
  return resolve(repoRoot, ".worktrees");
}

export function resolveGitDir(wtDir) {
  const dotGit = resolve(wtDir, ".git");
  if (existsSync(dotGit) && statSync(dotGit).isFile()) {
    const m = readFileSync(dotGit, "utf8").match(/^gitdir:\s*(.+)$/m);
    if (m) {
      const target = m[1].trim();
      return isAbsolute(target) ? target : resolve(wtDir, target);
    }
  }
  return dotGit;
}

export function hasIndexLock(wtDir) {
  return existsSync(resolve(resolveGitDir(wtDir), "index.lock"));
}

function withFileLock(lockPath, fn) {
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

export function fetchLatestMain(repoRoot, { force = false, env = process.env } = {}) {
  const wtRoot = resolveWorktreeRoot(repoRoot, env);
  const stampFile = resolve(wtRoot, ".fetch-latest-main.stamp");
  const lockFile = resolve(wtRoot, ".fetch-latest-main.lock");
  return withFileLock(lockFile, () => {
    if (!force && existsSync(stampFile)) {
      const ageMs = Date.now() - statSync(stampFile).mtimeMs;
      if (ageMs < FETCH_THROTTLE_MS) {
        return "origin/latest-main";
      }
    }
    execFileSync("git", ["-C", resolve(repoRoot), "fetch", "origin", "--no-tags", "--refmap=", "+refs/heads/main:refs/remotes/origin/latest-main"], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    writeFileSync(stampFile, `${new Date().toISOString()}\n`, "utf8");
    return "origin/latest-main";
  });
}

export function createWorktree({ repoRoot, issue, branch, base = "origin/latest-main", dirName, env = process.env }) {
  const wtRoot = resolveWorktreeRoot(repoRoot, env);
  mkdirSync(wtRoot, { recursive: true });
  const dst = resolve(wtRoot, dirName || `issue-${issue}`);
  if (existsSync(join(dst, "AGENTS.md"))) {
    return dst;
  }
  return withFileLock(resolve(wtRoot, ".worktree-op.lock"), () => {
    if (existsSync(join(dst, "AGENTS.md"))) return dst;
    execFileSync("git", ["-C", resolve(repoRoot), "worktree", "add", dst, "-b", branch, base], {
      stdio: ["ignore", "pipe", "pipe"],
    });
    return dst;
  });
}

export function rescueWorktree({ repoRoot, srcDir, issue, branch, force = false, env = process.env }) {
  const src = resolve(srcDir);
  if (!force && !hasIndexLock(src)) return { worktree: src, branch, rescued: false };
  const wtRoot = resolveWorktreeRoot(repoRoot, env);
  const tag = Date.now() % 100_000;
  const dst = resolve(wtRoot, `rescue-${issue}-${tag}`);
  const cleanBranch = `${branch.replace(/-[rc]\d+$/, "")}-r${tag}`;
  const headSha = execFileSync("git", ["-C", src, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  const statusOut = execFileSync("git", ["-C", src, "status", "--porcelain", "-z"], { encoding: "utf8" });

  withFileLock(resolve(wtRoot, ".worktree-op.lock"), () => {
    execFileSync("git", ["-C", resolve(repoRoot), "worktree", "add", dst, "-b", cleanBranch, headSha], {
      stdio: ["ignore", "pipe", "pipe"],
    });
  });

  const entries = statusOut.split("\0").filter(Boolean);
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    const code = entry.slice(0, 2);
    const rel = entry.slice(3);
    if (code.includes("R") || code.includes("C")) i += 1;
    if (!rel) continue;
    const sf = resolve(src, rel);
    const df = resolve(dst, rel);
    if (code.includes("D") && !existsSync(sf)) {
      if (existsSync(df)) rmSync(df, { recursive: true, force: true });
    } else if (existsSync(sf)) {
      const st = statSync(sf);
      if (st.isDirectory()) {
        cpSync(sf, df, { recursive: true, force: true });
      } else {
        mkdirSync(dirname(df), { recursive: true });
        copyFileSync(sf, df);
      }
    }
  }
  for (const shotDir of ["web/screenshots", "desktop/screenshots"]) {
    const absShots = resolve(src, shotDir);
    if (existsSync(absShots) && readdirSync(absShots).length > 0) {
      cpSync(absShots, resolve(dst, shotDir), { recursive: true, force: true });
    }
  }
  return { worktree: dst, branch: cleanBranch, rescued: true };
}

export function pruneWorktree({ repoRoot, dir, env = process.env }) {
  const target = resolve(dir);
  if (!existsSync(target)) return false;
  const wtRoot = resolveWorktreeRoot(repoRoot, env);
  return withFileLock(resolve(wtRoot, ".worktree-op.lock"), () => {
    try {
      execFileSync("git", ["-C", resolve(repoRoot), "worktree", "remove", "--force", target], {
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch {
      rmSync(target, { recursive: true, force: true });
      execFileSync("git", ["-C", resolve(repoRoot), "worktree", "prune"], {
        stdio: ["ignore", "pipe", "pipe"],
      });
    }
    return true;
  });
}

function getFlag(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < argv.length) return argv[idx + 1];
  const pref = argv.find((a) => a.startsWith(`${flag}=`));
  return pref ? pref.slice(flag.length + 1) : fallback;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const [sub, ...rest] = process.argv.slice(2);
  const repoRoot = getFlag(rest, "--repo", process.cwd());
  if (sub === "fetch") {
    console.log(fetchLatestMain(repoRoot, { force: rest.includes("--force") }));
  } else if (sub === "create") {
    const issue = getFlag(rest, "--issue", "");
    const branch = getFlag(rest, "--branch", "");
    const base = getFlag(rest, "--base", "origin/latest-main");
    if (!branch) throw new Error("GRDR-DEV-0001 missing --branch");
    if (!rest.includes("--no-fetch")) fetchLatestMain(repoRoot);
    console.log(createWorktree({ repoRoot, issue, branch, base, dirName: getFlag(rest, "--name", undefined) }));
  } else if (sub === "rescue") {
    const srcDir = getFlag(rest, "--src", "");
    const issue = getFlag(rest, "--issue", "0");
    const branch = getFlag(rest, "--branch", "");
    if (!srcDir || !branch) throw new Error("GRDR-DEV-0001 rescue requires --src and --branch");
    console.log(JSON.stringify(rescueWorktree({ repoRoot, srcDir, issue, branch, force: rest.includes("--force") })));
  } else if (sub === "prune") {
    const dir = getFlag(rest, "--dir", "");
    if (!dir) throw new Error("GRDR-DEV-0001 prune requires --dir");
    console.log(pruneWorktree({ repoRoot, dir }) ? "pruned" : "missing");
  } else {
    console.error("Usage: worktree.mjs <fetch|create|rescue|prune> [options]");
    process.exit(2);
  }
}
