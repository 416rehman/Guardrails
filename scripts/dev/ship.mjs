// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Zero-LLM 15-second PR shipper validating branch, commit, body, and D-62 rules.

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { checkPrBodyAlignment } from "../../.claude/hooks/docs-check.mjs";
import { isDevMetaOnlyFiles, loadRules } from "../../.claude/hooks/branch-findings.mjs";
import { findCommittedScreenshots } from "../../.claude/hooks/screenshot-ban.mjs";
import { globSpecToMatcher } from "../../.claude/hooks/security-audit-glob.mjs";
import { fetchLatestMain } from "./git-ops.mjs";
import { classifyLane } from "./risk-lane.mjs";
import { rescueWorktree } from "./worktree.mjs";

const D62_FORBIDDEN_RE =
  /(?:\bGHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}\b|\bCVE-\d{4}-\d+\b|\bsuspected vulnerability\b|\bsecurity advisory\b|\bexploit\b|\battack vector\b)/i;
const CONVENTIONAL_SUBJECT_RE =
  /^(feat|fix|chore|docs|refactor|test|ci|build|perf|style)(\([a-z0-9._-]+\))?:\s+\S/;
const AI_TRAILER_RE = /(?:^|\n)Co-Authored-By\s*:|\bGenerated with\b|\u{1F916}/iu;
const WORK_PREFIXES = new Set(["feat", "fix", "chore", "docs", "refactor"]);
const SLUG_RE = /^[a-z0-9][a-z0-9._-]{1,78}$/;
const ISSUE_NUM_RE = /^[1-9][0-9]*$/;
const ISSUE_WORD_RE = /^[a-z0-9]+$/;
const ISSUE_LINK_RE = /(?:Closes|Fixes|Resolves|Refs?)\s+#([1-9]\d*)\b/gi;

function isValidWorkBranch(branch) {
  const text = String(branch ?? "");
  const slash = text.indexOf("/");
  if (slash <= 0 || text.indexOf("/", slash + 1) !== -1) return false;
  const prefix = text.slice(0, slash);
  const rest = text.slice(slash + 1);
  if (WORK_PREFIXES.has(prefix)) return SLUG_RE.test(rest);
  if (prefix === "issue") {
    const dash = rest.indexOf("-");
    if (dash <= 0 || !ISSUE_NUM_RE.test(rest.slice(0, dash))) return false;
    const parts = rest.slice(dash + 1).split("-");
    return parts.length > 0 && parts.every((part) => ISSUE_WORD_RE.test(part));
  }
  return false;
}

export function resolveShipStateDir(env = process.env) {
  if (env.GRDR_SHIP_STATE_DIR && env.GRDR_SHIP_STATE_DIR.trim()) return resolve(env.GRDR_SHIP_STATE_DIR.trim());
  return resolve(homedir(), ".cache", "guardrails-state");
}

function hasIssueLink(bodyText, issue) {
  const target = Number(issue);
  for (const m of String(bodyText || "").matchAll(ISSUE_LINK_RE)) {
    if (Number.parseInt(m[1], 10) === target) return true;
  }
  return false;
}

// The dev-meta push check in docs-check.mjs is the authority; this only spares a wasted PR body.
function trustCorePredicate(repoRoot) {
  const path = resolve(repoRoot, "security/trust-core.paths");
  const lines = existsSync(path) ? readFileSync(path, "utf8").split(/\r?\n/) : [];
  const matchers = lines.filter((line) => line.trim() && !line.trim().startsWith("#")).map(globSpecToMatcher).filter(Boolean);
  return (file) => matchers.some((matcher) => matcher.test(file));
}

export function validateShipInputs({
  issue,
  branch,
  commitSubject,
  bodyText,
  changedFiles = [],
  repoRoot = process.cwd(),
}) {
  const errors = [];
  let rules;
  if (!branch || branch === "main" || branch === "master" || branch === "HEAD") {
    errors.push(`ship: invalid target branch "${String(branch)}"`);
  } else {
    rules = loadRules(readFileSync(resolve(repoRoot, ".claude/hooks/branch-rules.json"), "utf8"), {
      isTrustCore: trustCorePredicate(repoRoot),
    });
    if (!isValidWorkBranch(branch)) {
      errors.push(`ship: branch "${branch}" does not match .claude/hooks/branch-rules.json`);
    }
  }

  const subject = String(commitSubject ?? "");
  if (/[\r\n]/.test(subject) || subject.length > 72 || !CONVENTIONAL_SUBJECT_RE.test(subject)) {
    errors.push("ship: commit subject must be a single Conventional Commit line of at most 72 chars");
  }
  if (AI_TRAILER_RE.test(subject)) {
    errors.push("ship: commit subject must not contain AI attribution trailers");
  }
  if (D62_FORBIDDEN_RE.test(subject) || D62_FORBIDDEN_RE.test(bodyText || "")) {
    errors.push("ship: forbidden D-62 security disclosure phrasing found in commit or PR body");
  }
  const devMetaOnly = Boolean(rules && isDevMetaOnlyFiles(changedFiles, rules));
  if (!devMetaOnly) {
    if (issue && !hasIssueLink(bodyText, issue)) {
      errors.push(`ship: PR body must link issue #${issue} (for example, Closes #${issue})`);
    }
    for (const finding of checkPrBodyAlignment(bodyText)) {
      errors.push(`ship: ${finding}`);
    }
  }
  const badShots = findCommittedScreenshots(changedFiles);
  if (badShots.length > 0) {
    errors.push(`ship: refusing committed screenshot files: ${badShots.join(", ")}`);
  }
  return errors;
}

function runCmd(bin, args, cwd, extraEnv = {}) {
  return execFileSync(bin, args, {
    cwd,
    env: { ...process.env, GH_PROMPT_DISABLED: "1", CARGO_TERM_COLOR: "never", ...extraEnv },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function resolveMainRepo(wtDir) {
  try {
    const common = runCmd("git", ["-C", wtDir, "rev-parse", "--git-common-dir"], wtDir).trim();
    const absCommon = resolve(wtDir, common);
    return dirname(absCommon);
  } catch {
    return wtDir;
  }
}

export function shipWorktree({
  issue,
  cwd,
  repoRoot,
  branch,
  commitSubject,
  bodyFile,
  prNumber,
  commentFile,
  screenshots = [],
  noPush = false,
  ghRepo = process.env.GH_REPO || "416rehman/Guardrails",
  env = process.env,
}) {
  const mainRepo = resolve(repoRoot || resolveMainRepo(cwd));
  const rescued = rescueWorktree({ repoRoot: mainRepo, srcDir: cwd, issue, branch, env });
  const wt = rescued.worktree;
  const activeBranch = rescued.branch;
  const bodyText = readFileSync(resolve(bodyFile), "utf8");

  runCmd("git", ["-C", wt, "add", "-A"], wt);
  const staged = runCmd("git", ["-C", wt, "diff", "--cached", "--name-only", "-z"], wt)
    .split("\0")
    .filter(Boolean);
  let branchChanged = [];
  try {
    branchChanged = runCmd("git", ["-C", wt, "diff", "--name-only", "-z", "origin/latest-main...HEAD"], wt)
      .split("\0")
      .filter(Boolean);
  } catch {}
  const allChangedFiles = [...new Set([...staged, ...branchChanged])];
  const diffLinesOut = runCmd("git", ["-C", wt, "diff", "--cached", "--numstat"], wt);
  let diffLines = 0;
  for (const row of diffLinesOut.split(/\r?\n/)) {
    const [a, r] = row.split("\t");
    if (Number.isFinite(Number(a))) diffLines += Number(a);
    if (Number.isFinite(Number(r))) diffLines += Number(r);
  }

  const branchOut = runCmd("git", ["-C", wt, "rev-parse", "--abbrev-ref", "HEAD"], wt).trim();
  const branchToUse = branchOut && branchOut !== "HEAD" ? branchOut : activeBranch;
  const errors = validateShipInputs({
    issue,
    branch: branchToUse,
    commitSubject,
    bodyText,
    changedFiles: allChangedFiles,
    repoRoot: wt,
  });
  if (errors.length > 0) {
    throw new Error(errors.join("\n"));
  }

  const laneInfo = classifyLane(allChangedFiles, { cwd: wt, diffLines });
  if (staged.length > 0) {
    runCmd("git", ["-C", wt, "commit", "-m", commitSubject], wt);
  }

  fetchLatestMain(mainRepo, { env });
  try {
    runCmd("git", ["-C", wt, "merge", "--no-edit", "origin/latest-main"], wt);
  } catch {
    try {
      runCmd("git", ["-C", wt, "merge", "--abort"], wt);
    } catch {}
    const conflictErr = new Error("GRDR-DEV-0042 merge conflict with origin/latest-main");
    conflictErr.exitCode = 42;
    throw conflictErr;
  }

  const headSha = runCmd("git", ["-C", wt, "rev-parse", "HEAD"], wt).trim();
  if (noPush) {
    return { branch: branchToUse, headSha, worktree: wt, laneInfo, pushed: false };
  }

  runCmd("git", ["-C", wt, "push", "-u", "origin", branchToUse], wt, { GH_REPO: ghRepo });
  const existingPr = prNumber ? Number(prNumber) : findOpenPr(wt, branchToUse, ghRepo);
  const stateDir = resolveShipStateDir(env);
  const tmpBody = join(stateDir, `pr-body-${issue}-${Date.now()}.md`);
  mkdirSync(dirname(tmpBody), { recursive: true });
  writeFileSync(tmpBody, bodyText, "utf8");

  let finalPr = existingPr;
  if (finalPr) {
    runCmd("gh", ["pr", "edit", String(finalPr), "--title", commitSubject, "--body-file", tmpBody], wt, { GH_REPO: ghRepo });
    try {
      runCmd("gh", ["pr", "ready", String(finalPr)], wt, { GH_REPO: ghRepo });
    } catch {}
  } else {
    const prUrl = runCmd(
      "gh",
      ["pr", "create", "--base", "main", "--head", branchToUse, "--title", commitSubject, "--body-file", tmpBody],
      wt,
      { GH_REPO: ghRepo },
    ).trim();
    const numMatch = prUrl.match(/\/pull\/(\d+)/);
    finalPr = numMatch ? Number.parseInt(numMatch[1], 10) : findOpenPr(wt, branchToUse, ghRepo);
  }

  if (finalPr) {
    const validShots = laneInfo.uiFiles.length > 0 ? screenshots.map((s) => resolve(wt, s)).filter((s) => existsSync(s)) : [];
    if (commentFile && existsSync(resolve(commentFile))) {
      const commentArgs = ["pr", "comment", String(finalPr), "--body-file", resolve(commentFile)];
      for (const shot of validShots) commentArgs.push("--attach", shot);
      runCmd("gh", commentArgs, wt, { GH_REPO: ghRepo });
    } else if (validShots.length > 0) {
      const shotArgs = ["pr", "comment", String(finalPr), "--body", "Rendered UI screenshots attached."];
      for (const shot of validShots) shotArgs.push("--attach", shot);
      runCmd("gh", shotArgs, wt, { GH_REPO: ghRepo });
    }

    const watchDir = join(stateDir, "ci-watch");
    mkdirSync(watchDir, { recursive: true });
    writeFileSync(
      join(watchDir, `${finalPr}.json`),
      `${JSON.stringify({ pr: finalPr, issue: Number(issue), branch: branchToUse, headSha, worktree: wt, queuedAt: new Date().toISOString() }, null, 2)}\n`,
      "utf8",
    );
  }

  return { pr: finalPr, branch: branchToUse, headSha, worktree: wt, laneInfo, pushed: true };
}

function findOpenPr(wt, branch, ghRepo) {
  try {
    const out = runCmd("gh", ["pr", "list", "--state", "open", "--head", branch, "--json", "number"], wt, { GH_REPO: ghRepo });
    const list = JSON.parse(out);
    return Array.isArray(list) && list.length > 0 ? Number(list[0].number) : undefined;
  } catch {
    return undefined;
  }
}

function getFlag(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < argv.length) return argv[idx + 1];
  const pref = argv.find((a) => a.startsWith(`${flag}=`));
  return pref ? pref.slice(flag.length + 1) : fallback;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const argv = process.argv.slice(2);
  try {
    const shotsRaw = getFlag(argv, "--screenshots", "");
    const res = shipWorktree({
      issue: Number.parseInt(getFlag(argv, "--issue", "0"), 10),
      cwd: getFlag(argv, "--cwd", process.cwd()),
      repoRoot: getFlag(argv, "--repo", ""),
      branch: getFlag(argv, "--branch", ""),
      commitSubject: getFlag(argv, "--commit", ""),
      bodyFile: getFlag(argv, "--body-file", ""),
      prNumber: getFlag(argv, "--pr", ""),
      commentFile: getFlag(argv, "--comment-file", ""),
      screenshots: shotsRaw ? shotsRaw.split(",").map((s) => s.trim()).filter(Boolean) : [],
      noPush: argv.includes("--no-push"),
    });
    console.log(JSON.stringify(res, null, 2));
  } catch (err) {
    console.error(err?.message || String(err));
    process.exit(err?.exitCode || 1);
  }
}
