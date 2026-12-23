#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Merges origin/main into open PR branches whose only conflicts are generated files, rebuilds those
// files from the merged sources and pushes the merge, so a stale generated file never needs an agent.
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ensurePinnedTools } from "./proto-gate.mjs";
import { fetchLatestMain } from "./worktree.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const MERGE_COMMIT = "chore: merge main and rebuild generated files";
const SAFE_BRANCH = /^[A-Za-z0-9][A-Za-z0-9._/-]*$/;
const PR_FIELDS = "number,state,isDraft,headRefName,headRefOid,isCrossRepository,mergeStateStatus";

// Each generator owns the tracked files under its prefixes and rebuilds all of them from the tree.
export const GENERATORS = [
  {
    name: "docs",
    prefixes: ["docs/product/reference/_generated/"],
    rebuild: (wt) => run("node", ["scripts/check-docs-gen.mjs", "--write"], wt),
  },
  {
    name: "proto",
    prefixes: ["crates/grdr-proto/descriptors/"],
    rebuild: (wt, tools) =>
      run(tools.buf, ["build", "--as-file-descriptor-set", "-o", join(wt, "crates/grdr-proto/descriptors/proto.binpb")], join(wt, "contracts/proto")),
  },
];

export function classifyConflicts(files, generators = GENERATORS) {
  const owned = new Set();
  const unowned = [];
  for (const file of files) {
    const gen = generators.find((g) => g.prefixes.some((p) => file.startsWith(p)));
    if (gen) owned.add(gen.name);
    else unowned.push(file);
  }
  return { generators: [...owned], unowned };
}

function run(cmd, args, cwd) {
  return execFileSync(cmd, args, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

function git(cwd, args) {
  return run("git", ["-C", cwd, ...args], undefined).trim();
}

function lines(text) {
  return text.split("\n").map((l) => l.trim()).filter(Boolean);
}

function ghJson(args) {
  return JSON.parse(run("gh", args, REPO_ROOT));
}

// Resolves conflicts in generated files by rebuilding them all; returns the paths still unmerged.
export function resolveGeneratedConflicts(dir, conflicted, tools) {
  for (const file of conflicted) git(dir, ["checkout", "--theirs", "--", file]);
  for (const gen of GENERATORS) gen.rebuild(dir, tools);
  git(dir, ["add", "--", ...conflicted, ...GENERATORS.flatMap((g) => g.prefixes)]);
  return lines(git(dir, ["diff", "--name-only", "--diff-filter=U"]));
}

export function loadGeneratorTools(repoRoot) {
  const toolsRes = ensurePinnedTools(repoRoot, ["buf"]);
  if (!toolsRes.ok) throw new Error(`${toolsRes.code} ${toolsRes.message}`);
  return toolsRes.tools;
}

// beforePush(dir) sees the merged worktree and may refuse the push (result "mismatch").
export function resolvePr(snap, { buildRoot, tools, dryRun, repoRoot = REPO_ROOT, beforePush }) {
  const branch = snap.headRefName;
  if (snap.state !== "OPEN" || snap.isCrossRepository || !SAFE_BRANCH.test(branch) || branch.startsWith("dependabot/")) {
    return { pr: snap.number, result: "skip" };
  }
  git(repoRoot, ["fetch", "origin", "--no-tags", `+refs/heads/${branch}:refs/remotes/origin/${branch}`]);
  mkdirSync(join(buildRoot, "resolve-generated"), { recursive: true });
  const dir = join(buildRoot, "resolve-generated", `pr-${snap.number}`);
  const local = `resolve-generated/pr-${snap.number}`;
  if (existsSync(dir)) git(repoRoot, ["worktree", "remove", "--force", dir]);
  git(repoRoot, ["worktree", "add", "-B", local, dir, `origin/${branch}`]);
  try {
    const merge = spawnSync("git", ["-C", dir, "merge", "--no-ff", "--no-commit", "origin/latest-main"], { encoding: "utf8" });
    const conflicted = lines(git(dir, ["diff", "--name-only", "--diff-filter=U"]));
    if (merge.status !== 0 && conflicted.length === 0) {
      return { pr: snap.number, result: "merge-error", detail: (merge.stderr || merge.stdout).trim().slice(0, 300) };
    }
    const { unowned } = classifyConflicts(conflicted);
    if (unowned.length > 0) {
      git(dir, ["merge", "--abort"]);
      return { pr: snap.number, result: "code-conflict", files: unowned };
    }
    const left = resolveGeneratedConflicts(dir, conflicted, tools);
    if (left.length > 0) return { pr: snap.number, result: "unresolved", files: left };
    if (dryRun) return { pr: snap.number, result: "would-resolve", files: conflicted };
    git(dir, ["commit", "-m", MERGE_COMMIT]);
    const head = git(dir, ["rev-parse", "HEAD"]);
    if (beforePush && !beforePush(dir)) return { pr: snap.number, result: "mismatch", head };
    git(dir, ["push", "origin", `HEAD:refs/heads/${branch}`]);
    return { pr: snap.number, result: "resolved", files: conflicted, head };
  } finally {
    git(repoRoot, ["worktree", "remove", "--force", dir]);
    git(repoRoot, ["branch", "-D", local]);
  }
}

function parseArgs(argv) {
  const opts = { prs: [], skip: new Set(), all: false, dryRun: false };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--all") opts.all = true;
    else if (arg === "--dry-run") opts.dryRun = true;
    else if (arg === "--pr") opts.prs.push(Number(argv[(i += 1)]));
    else if (arg === "--skip") for (const n of String(argv[(i += 1)]).split(",")) opts.skip.add(Number(n));
    else throw new Error(`GRDR-DEV-0050 unknown argument ${arg}`);
  }
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const buildRoot = resolve(process.env.GRDR_BUILD_ROOT || join(REPO_ROOT, "target", "build"));
  const tools = loadGeneratorTools(REPO_ROOT);
  fetchLatestMain(REPO_ROOT, { force: true });
  const snaps = opts.all
    ? ghJson(["pr", "list", "--state", "open", "--limit", "500", "--json", PR_FIELDS]).filter((s) => s.mergeStateStatus === "DIRTY")
    : opts.prs.map((n) => ghJson(["pr", "view", String(n), "--json", PR_FIELDS]));
  for (const snap of snaps) {
    if (opts.skip.has(snap.number)) continue;
    let outcome;
    try {
      outcome = resolvePr(snap, { buildRoot, tools, dryRun: opts.dryRun });
    } catch (err) {
      outcome = { pr: snap.number, result: "error", detail: String(err.stderr || err.message).trim().slice(0, 300) };
    }
    console.log(JSON.stringify(outcome));
  }
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) main();
