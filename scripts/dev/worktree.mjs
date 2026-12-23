// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Serialized NVMe worktree creation, stale-lock rescue, and cleanup without .git/ internals edits.

import { execFileSync } from "node:child_process";
import { copyFileSync, cpSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, unlinkSync } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { linkAgentSkills } from "./agent-context.mjs";
import { resolveBuildRoot } from "./dev-roots.mjs";
import {
  LOCK_STALE_MS, assertValidStaleMs, fetchLatestMain, isSafeRegularDir, isSafeSingleLinkFile, isUnchangedRegularLock,
  pruneWorktree, reclaimStaleFetchLocks, resolveWorktreeRoot, syncCleanMainCheckout, withFileLock,
} from "./git-ops.mjs";

const BUILD_SLOT_STALE_MS = 5_000;

export function resolveGitDir(wtDir) {
  const dotGit = resolve(wtDir, ".git");
  try {
    const m = readFileSync(dotGit, "utf8").match(/^gitdir:\s*(.+)$/m);
    if (m) {
      const target = m[1].trim();
      return isAbsolute(target) ? target : resolve(wtDir, target);
    }
  } catch {}
  return dotGit;
}

export function hasIndexLock(wtDir) {
  return existsSync(resolve(resolveGitDir(wtDir), "index.lock"));
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; } catch (err) { return err?.code !== "ESRCH"; }
}

function isSlotOwnerDead(lockPath, ownerPath) {
  for (const file of [lockPath, ownerPath]) {
    let st;
    try { st = lstatSync(file); } catch (err) { if (err?.code === "ENOENT") continue; return false; }
    if (!isSafeSingleLinkFile(st)) return false;
    let text;
    try { text = readFileSync(file, "utf8"); } catch (err) { if (err?.code === "ENOENT") continue; return false; }
    const firstLine = text.split(/\r?\n/)[0].trim();
    if (/^\d+$/.test(firstLine)) return !isPidAlive(Number.parseInt(firstLine, 10));
    if (text.length > 0) return false;
  }
  return false;
}

export function reclaimStaleBuildLocks(buildRoot, { staleMs = BUILD_SLOT_STALE_MS } = {}) {
  const validStaleMs = assertValidStaleMs(staleMs);
  const absBuildRoot = resolve(buildRoot);
  if (!isSafeRegularDir(absBuildRoot)) return { removed: [] };
  const slotsDir = join(absBuildRoot, ".slots");
  if (!isSafeRegularDir(slotsDir)) return { removed: [] };

  const removed = [];
  const now = Date.now();
  for (const entry of readdirSync(slotsDir, { withFileTypes: true })) {
    if (entry.isSymbolicLink() || !entry.isFile() || !entry.name.endsWith(".lock")) continue;
    const lockPath = join(slotsDir, entry.name);
    let st;
    try { st = lstatSync(lockPath); } catch { continue; }
    if (!isSafeSingleLinkFile(st) || now - st.mtimeMs < validStaleMs) continue;
    const ownerPath = lockPath.replace(/\.lock$/, ".owner");
    if (!isSlotOwnerDead(lockPath, ownerPath)) continue;
    if (!isUnchangedRegularLock(lockPath, st)) continue;
    try { unlinkSync(lockPath); removed.push(lockPath); } catch (err) { if (err?.code !== "ENOENT") throw err; }
    try {
      const ownerSt = lstatSync(ownerPath);
      if (isSafeSingleLinkFile(ownerSt)) unlinkSync(ownerPath);
    } catch {}
  }
  return { removed };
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
    try {
      linkAgentSkills(dst);
    } catch {
      // Only non-Claude agents need the skills link; the worktree works without it.
    }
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

function getFlag(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < argv.length) return argv[idx + 1];
  const pref = argv.find((a) => a.startsWith(`${flag}=`));
  return pref ? pref.slice(flag.length + 1) : fallback;
}

function getStrictFlag(argv, flag) {
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === flag) {
      if (i + 1 >= argv.length || !argv[i + 1]?.trim() || argv[i + 1].trim().startsWith("-")) {
        throw new Error(`GRDR-DEV-0001 invalid or missing value for ${flag}`);
      }
      return { provided: true, value: argv[i + 1] };
    }
    if (a.startsWith(`${flag}=`)) {
      const val = a.slice(flag.length + 1);
      if (!val.trim() || val.trim().startsWith("-")) {
        throw new Error(`GRDR-DEV-0001 invalid or missing value for ${flag}`);
      }
      return { provided: true, value: val };
    }
  }
  return { provided: false, value: undefined };
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const [sub, ...rest] = process.argv.slice(2);
  const repoRoot = getFlag(rest, "--repo", process.cwd());
  if (sub === "fetch") {
    console.log(fetchLatestMain(repoRoot, { force: rest.includes("--force"), syncMain: rest.includes("--sync-main") }));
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
  } else if (sub === "sync-main") {
    console.log(JSON.stringify(syncCleanMainCheckout(repoRoot)));
  } else if (sub === "rescue-locks") {
    let staleOpt;
    let buildOpt;
    try {
      staleOpt = getStrictFlag(rest, "--stale-ms");
      buildOpt = getStrictFlag(rest, "--build-root");
    } catch (err) {
      console.error(err.message);
      process.exit(2);
    }
    let fetchStaleMs = LOCK_STALE_MS;
    let buildStaleMs = BUILD_SLOT_STALE_MS;
    if (staleOpt.provided) {
      const parsed = /^\d+$/.test(staleOpt.value) ? Number.parseInt(staleOpt.value, 10) : Number.NaN;
      if (!Number.isSafeInteger(parsed)) {
        console.error(`GRDR-DEV-0001 invalid --stale-ms: ${staleOpt.value}`);
        process.exit(2);
      }
      fetchStaleMs = parsed;
      buildStaleMs = parsed;
    }
    const buildRoot = buildOpt.provided ? buildOpt.value : resolveBuildRoot();
    const fetchLocks = reclaimStaleFetchLocks(repoRoot, { staleMs: fetchStaleMs, force: rest.includes("--force") });
    const buildLocks = reclaimStaleBuildLocks(buildRoot, { staleMs: buildStaleMs });
    console.log(JSON.stringify({ fetchLocks, buildLocks }));
  } else {
    console.error("Usage: worktree.mjs <fetch|create|rescue|prune|sync-main|rescue-locks> [options]");
    process.exit(2);
  }
}
