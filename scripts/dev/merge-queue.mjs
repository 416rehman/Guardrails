// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Zero-LLM parallel pull request updater, squash-merger, and wave-audit notifier. It is the only
// process that merges a pull request and the only writer of main-health state; every merge goes
// through mergeGate (ADR-0060).

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { checkBatchAuditDue } from "./audit-due.mjs";
import { loadCiJobs } from "./ci-plan.mjs";
import { resolveAuditStateDir } from "./dev-roots.mjs";
import { fetchLatestMain, pruneWorktree } from "./git-ops.mjs";
import { closingIssueNumbers, holdReason, mayMerge, resolveMainHealth } from "./main-health.mjs";
import { checkName, checkOutcome, latestChecksByKey, parseActionsRunUrl } from "./pr-checks.mjs";

export const DEFAULT_GH_TIMEOUT_MS = 120_000;
const DEFAULT_GH_MAX_BUFFER_BYTES = 32 * 1024 * 1024;
const OPEN_PR_LIST_LIMIT = "200";
const PR_SNAPSHOT_FIELDS =
  "number,state,title,body,isDraft,isCrossRepository,baseRefName,mergeable,mergeStateStatus,headRefName,headRefOid,labels,statusCheckRollup,closingIssuesReferences";
const GH_REPO_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const HEX_SHA_RE = /^[0-9a-f]{7,64}$/i;
const GIT_FORBIDDEN_REF_CHARS_RE = /[\x00-\x20\x7f~^:?*\[\\]|@\{/;
const PROTECTED_BRANCHES = new Set(["main", "master"]);
const RELEASE_PLEASE_BRANCH_PREFIX = "release-please--branches--";
const AUTORELEASE_LABEL_PREFIX = "autorelease:";
const DEPENDABOT_BRANCH_PREFIX = "dependabot/";
export const TRAIN_BRANCH_PREFIX = "chore/merge-train-";
export const TRAIN_LABEL = "merge-train";
export const TRAIN_STATUS_CONTEXT = "merge-train";
const STATUS_PAGE_SIZE = 100;

function parsePositiveIntOrNull(value) {
  const num =
    typeof value === "number"
      ? value
      : typeof value === "string" && /^\d+$/.test(value.trim())
        ? Number.parseInt(value.trim(), 10)
        : Number.NaN;
  return Number.isSafeInteger(num) && num > 0 ? num : null;
}

export function validatePositiveInt(value, label) {
  const num = parsePositiveIntOrNull(value);
  if (!num) {
    throw new Error(`GRDR-DEV-0007 invalid positive integer for ${label}: ${String(value)}`);
  }
  return num;
}

function validateGhRepo(ghRepo) {
  if (
    typeof ghRepo !== "string" ||
    !GH_REPO_RE.test(ghRepo) ||
    ghRepo.split("/").some((part) => part === "." || part === ".." || part.startsWith(".git"))
  ) {
    throw new Error(`GRDR-DEV-0006 invalid ghRepo identifier: ${String(ghRepo)}`);
  }
  return ghRepo;
}

function isSafeBranchRefName(refName) {
  if (
    typeof refName !== "string" ||
    !refName ||
    refName.startsWith("/") ||
    refName.endsWith("/") ||
    GIT_FORBIDDEN_REF_CHARS_RE.test(refName)
  ) {
    return false;
  }
  const segments = refName.split("/");
  return segments.every(
    (seg) =>
      seg.length > 0 &&
      seg !== "." &&
      seg !== ".." &&
      !seg.startsWith(".") &&
      !seg.endsWith(".") &&
      !seg.endsWith(".lock"),
  );
}

export function buildMergePrArgs(prNum, sha) {
  const validPr = validatePositiveInt(prNum, "prNum");
  if (typeof sha !== "string" || !HEX_SHA_RE.test(sha)) {
    throw new Error(`GRDR-DEV-0007 invalid commit sha: ${String(sha)}`);
  }
  return ["pr", "merge", String(validPr), "--squash", "--match-head-commit", sha];
}

export function buildDeleteBranchArgs(ghRepo, snap) {
  validateGhRepo(ghRepo);
  if (!snap || snap.isCrossRepository !== false) return null;
  const ref = snap.headRefName;
  if (!isSafeBranchRefName(ref)) return null;
  if (PROTECTED_BRANCHES.has(ref) || (snap.baseRefName && ref === snap.baseRefName)) return null;
  const encodedBranch = ref.split("/").map(encodeURIComponent).join("/");
  return ["api", "-X", "DELETE", `repos/${ghRepo}/git/refs/heads/${encodedBranch}`];
}

export function isTrainPr(prSnapshot) {
  const headRef = typeof prSnapshot?.headRefName === "string" ? prSnapshot.headRefName.trim() : "";
  const labels = Array.isArray(prSnapshot?.labels) ? prSnapshot.labels : [];
  return headRef.startsWith(TRAIN_BRANCH_PREFIX) || labels.some((label) => (label?.name ?? label) === TRAIN_LABEL);
}

export function isReleasePr(prSnapshot) {
  const headRef = typeof prSnapshot?.headRefName === "string" ? prSnapshot.headRefName.trim() : "";
  if (headRef.startsWith(RELEASE_PLEASE_BRANCH_PREFIX)) return true;
  const labels = Array.isArray(prSnapshot?.labels) ? prSnapshot.labels : [];
  return labels.some((label) => {
    const name = typeof label === "string" ? label : label?.name;
    return typeof name === "string" && name.trim().toLowerCase().startsWith(AUTORELEASE_LABEL_PREFIX);
  });
}

export function shouldIncludeOpenPr(prSnapshot) {
  if (!prSnapshot || prSnapshot.isDraft || isReleasePr(prSnapshot) || isTrainPr(prSnapshot)) return false;
  const headRef = typeof prSnapshot.headRefName === "string" ? prSnapshot.headRefName.trim() : "";
  return !headRef.startsWith(DEPENDABOT_BRANCH_PREFIX);
}

function isBotAccount(account) {
  return account?.type === "Bot" || String(account?.login ?? "").endsWith("[bot]");
}

// Anyone with write access can post a commit status, and a workflow token posts as
// github-actions[bot], so only a merge-train status from the account the merge queue runs as
// vouches for a head. `trainStatus` is { sha, statuses }: the statuses of `sha`, newest first.
export function trainVerified(snap, trainStatus, merger) {
  if (!merger?.login || isBotAccount(merger) || !trainStatus || trainStatus.sha !== snap.headRefOid) return false;
  const statuses = Array.isArray(trainStatus.statuses) ? trainStatus.statuses : [];
  const latest = statuses.find((status) => status?.context === TRAIN_STATUS_CONTEXT && status.creator?.login === merger.login && !isBotAccount(status.creator));
  return latest?.state === "success";
}

function ownChecks(snap) {
  const rollup = Array.isArray(snap.statusCheckRollup) ? snap.statusCheckRollup : [];
  const checks = { pending: [], failing: [], passing: 0 };
  for (const check of latestChecksByKey(rollup)) {
    if (check.context === TRAIN_STATUS_CONTEXT) continue;
    const outcome = checkOutcome(check);
    // A cancelled run is no code failure: merge-train cancels member runs while it tests them.
    if (outcome === "pending" || outcome === "cancelled") checks.pending.push(checkName(check));
    else if (outcome === "failed") checks.failing.push(checkName(check));
    else checks.passing += 1;
  }
  return checks;
}

// The one merge decision. A pull request merges when it is open, ready and mergeable, none of its
// own checks failed, and either all of them passed or a merge train verified its current head;
// then only while main is healthy (or it closes the fix issue) and its full-lane labels are met.
export function mergeGate(snap, { issueLabels = [], mainHealth, jobs, trainStatus = null, merger = null }) {
  if (!snap || snap.state !== "OPEN" || snap.isDraft) return { action: "skip", reason: snap?.isDraft ? "draft" : "not-open" };
  if (isReleasePr(snap)) return { action: "skip", reason: "release-pr" };
  if (isTrainPr(snap)) return { action: "skip", reason: "merge-train" };
  if (snap.mergeable === "CONFLICTING" || snap.mergeStateStatus === "DIRTY") return { action: "queue-fix", reason: "conflicting", failing: [] };
  const { pending, failing, passing } = ownChecks(snap);
  if (failing.length > 0) return { action: "queue-fix", reason: "checks-failed", failing };
  if (snap.mergeStateStatus === "BEHIND") return { action: "update-branch", reason: "behind" };
  const ownGreen = pending.length === 0 && passing > 0;
  const inTrain = !ownGreen && trainVerified(snap, trainStatus, merger);
  if (!(ownGreen || inTrain) || snap.mergeable !== "MERGEABLE") return { action: "wait", pending };
  if (!mayMerge(mainHealth, snap.closingIssuesReferences)) return holdReason(mainHealth);
  return fullLaneHold(snap, issueLabels, jobs) ?? { action: "merge", reason: inTrain ? "merge-train" : "green" };
}

// Labelling an issue does not re-plan the pull requests that close it, so the labels of the pull
// request and of its closing issues are checked again here against the latest full.check run,
// which runs only on the full lane. `rerun` is the verify run to start again, when one is known.
export function fullLaneHold(prSnapshot, issueLabels, jobs) {
  const prLabels = (Array.isArray(prSnapshot?.labels) ? prSnapshot.labels : []).map((label) => (typeof label === "string" ? label : label?.name));
  const label = [...prLabels, ...issueLabels].find((name) => jobs.fullLabels.has(name));
  if (!label) return null;
  const rollup = Array.isArray(prSnapshot.statusCheckRollup) ? prSnapshot.statusCheckRollup : [];
  const check = latestChecksByKey(rollup).find((entry) => entry.name === jobs.fullCheck);
  if (String(check?.conclusion || "").toUpperCase() === "SUCCESS") return null;
  const run = parseActionsRunUrl(check?.detailsUrl);
  return { action: "hold", reason: "full-lane-required", label, rerun: run ? String(run.runId) : null };
}

export async function runGh(
  args,
  ghRepo,
  { timeoutMs = DEFAULT_GH_TIMEOUT_MS, maxBufferBytes = DEFAULT_GH_MAX_BUFFER_BYTES, env = process.env } = {},
) {
  validateGhRepo(ghRepo);
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error(`GRDR-DEV-0008 invalid gh timeoutMs: ${String(timeoutMs)}`);
  }
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const stdoutChunks = [];
    const stderrChunks = [];
    let totalBytes = 0;

    const child = spawn("gh", args, {
      env: { ...env, GH_REPO: ghRepo, GH_PROMPT_DISABLED: "1" },
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      shell: false,
    });

    const finish = (err, out) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) rejectPromise(err);
      else resolvePromise(out);
    };

    const onChunk = (target, chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > maxBufferBytes) {
        try {
          child.kill();
        } catch {}
        finish(new Error(`GRDR-DEV-0009 gh output exceeded ${maxBufferBytes} bytes`));
        return;
      }
      target.push(chunk);
    };

    const timer = setTimeout(() => {
      try {
        child.kill();
      } catch {}
      finish(new Error(`GRDR-DEV-0010 gh command timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    timer.unref?.();

    child.stdout.on("data", (chunk) => onChunk(stdoutChunks, chunk));
    child.stderr.on("data", (chunk) => onChunk(stderrChunks, chunk));
    child.on("error", (err) => finish(err));
    child.on("close", (code, signal) => {
      if (settled) return;
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      if (code === 0) {
        finish(null, stdout);
        return;
      }
      const stderr = Buffer.concat(stderrChunks).toString("utf8").trim();
      const why = signal ? `signal ${signal}` : `exit ${code}`;
      finish(new Error(`GRDR-DEV-0011 gh failed (${why})${stderr ? `: ${stderr}` : ""}`));
    });
  });
}

function removeFixQueueEntry(stateDir, prNum) {
  try {
    unlinkSync(join(stateDir, "ci-fix-queue", `${prNum}.json`));
  } catch {}
}

export async function closingIssueLabels(snap, ghRepo, env) {
  const labels = [];
  for (const issue of closingIssueNumbers(snap.closingIssuesReferences, ghRepo)) {
    const out = await runGh(["issue", "view", String(issue), "--json", "labels", "--jq", ".labels[].name"], ghRepo, { env });
    labels.push(...out.split("\n").map((line) => line.trim()).filter(Boolean));
  }
  return labels;
}

// The account the merge queue runs as, or null when gh cannot say; read once per pass. `gh(args)`
// runs gh against the repository and resolves to its output.
export async function readMergerAccount(gh) {
  try {
    const account = JSON.parse(await gh(["api", "user", "--jq", "{login: .login, type: .type}"]));
    return typeof account?.login === "string" && account.login ? account : null;
  } catch {
    return null;
  }
}

// The rollup shows only the newest status per context and not who posted it, so the statuses are
// read, for their creators, only when it shows a passing merge-train status.
export async function readTrainInputs(snap, ghRepo, gh, readMerger) {
  const rollup = Array.isArray(snap.statusCheckRollup) ? snap.statusCheckRollup : [];
  const claimed = rollup.some((check) => check?.context === TRAIN_STATUS_CONTEXT && String(check.state).toUpperCase() === "SUCCESS");
  if (!claimed || !HEX_SHA_RE.test(String(snap.headRefOid))) return { trainStatus: null, merger: null };
  const path = `repos/${ghRepo}/commits/${snap.headRefOid}/statuses?per_page=${STATUS_PAGE_SIZE}`;
  const statuses = JSON.parse(await gh(["api", path]));
  return { trainStatus: { sha: snap.headRefOid, statuses }, merger: await readMerger() };
}

async function processPrEntry(entry, { stateDir, repoRoot, ghRepo, env, mainHealth, readMerger }) {
  const prNum = validatePositiveInt(entry?.pr, "entry.pr");
  const snap = entry.snapshot
    ? entry.snapshot
    : JSON.parse(await runGh(["pr", "view", String(prNum), "--json", PR_SNAPSHOT_FIELDS], ghRepo, { env }));
  const gh = (args) => runGh(args, ghRepo, { env });
  const inputs = { mainHealth, jobs: loadCiJobs(), ...(await readTrainInputs(snap, ghRepo, gh, readMerger)) };
  let decision = mergeGate(snap, inputs);
  // Labels only add holds, so closing issues are read only for a pull request that would merge without them.
  if (decision.action === "merge") decision = mergeGate(snap, { ...inputs, issueLabels: await closingIssueLabels(snap, ghRepo, env) });
  if (decision.action === "skip") {
    if (snap.state !== "OPEN" || decision.reason === "release-pr") {
      removeFixQueueEntry(stateDir, prNum);
    }
    if (snap.state !== "OPEN" && entry.watchFile) {
      const doneDir = join(stateDir, "ci-done");
      mkdirSync(doneDir, { recursive: true });
      renameSync(entry.watchFile, join(doneDir, `${prNum}.json`));
    }
    return { pr: prNum, ...decision };
  }
  if (decision.action === "update-branch") {
    try {
      await runGh(["pr", "update-branch", String(prNum)], ghRepo, { env });
    } catch {}
    return { pr: prNum, ...decision };
  }
  if (decision.action === "queue-fix") {
    writeFixQueueEntry(stateDir, { pr: prNum, issue: entry.issue, branch: snap.headRefName, decision, worktree: entry.worktree });
    return { pr: prNum, ...decision };
  }
  if (decision.action === "hold" && decision.rerun) {
    try {
      await runGh(["run", "rerun", decision.rerun], ghRepo, { env });
    } catch {}
  }
  if (decision.action === "merge") {
    const sha = snap.headRefOid;
    await runGh(buildMergePrArgs(prNum, sha), ghRepo, { env });
    await finishMergedPr(entry, snap, sha, { stateDir, repoRoot, ghRepo, env });
    return { pr: prNum, action: "merged", sha, via: decision.reason };
  }
  return { pr: prNum, ...decision };
}

export function writeFixQueueEntry(stateDir, { pr, issue, branch, decision, worktree }) {
  const fixDir = join(stateDir, "ci-fix-queue");
  mkdirSync(fixDir, { recursive: true });
  writeFileSync(
    join(fixDir, `${pr}.json`),
    `${JSON.stringify({ pr, issue: issue || null, branch, decision, worktree: worktree || null, updatedAt: new Date().toISOString() }, null, 2)}\n`,
    "utf8",
  );
}

// After a squash merge: delete the branch, close linked issues, prune the worktree and log it.
async function finishMergedPr(entry, snap, sha, { stateDir, repoRoot, ghRepo, env }) {
  const prNum = validatePositiveInt(entry?.pr, "entry.pr");
  const deleteArgs = buildDeleteBranchArgs(ghRepo, snap);
  if (deleteArgs) {
    try {
      await runGh(deleteArgs, ghRepo, { env });
    } catch {}
  }
  const linked = new Set();
  const primaryIssue = parsePositiveIntOrNull(entry.issue);
  if (primaryIssue) linked.add(primaryIssue);
  for (const m of String(snap.body || "").matchAll(/(?:Closes|Fixes|Resolves)\s+#(\d+)/gi)) {
    const matchedIssue = parsePositiveIntOrNull(m[1]);
    if (matchedIssue) linked.add(matchedIssue);
  }
  for (const issueId of linked) {
    try {
      const st = JSON.parse(await runGh(["issue", "view", String(issueId), "--json", "state"], ghRepo, { env }));
      if (st.state === "OPEN") {
        await runGh(["issue", "close", String(issueId), "-c", `Closed by #${prNum}.`], ghRepo, { env });
      }
    } catch {}
  }
  if (entry.worktree && existsSync(entry.worktree)) {
    try {
      pruneWorktree({ repoRoot, dir: entry.worktree });
    } catch {}
  }
  if (entry.watchFile && existsSync(entry.watchFile)) {
    const doneDir = join(stateDir, "ci-done");
    mkdirSync(doneDir, { recursive: true });
    renameSync(entry.watchFile, join(doneDir, `${prNum}.json`));
  }
  removeFixQueueEntry(stateDir, prNum);
  const mergedLog = join(stateDir, "merged.jsonl");
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(
    mergedLog,
    `${JSON.stringify({ pr: prNum, sha, branch: snap.headRefName, mergedAt: new Date().toISOString() })}\n`,
    { encoding: "utf8", flag: "a" },
  );
}

export async function runMergeQueueOnce({
  repoRoot = process.cwd(),
  includeOpen = false,
  workers = 6,
  ghRepo = process.env.GH_REPO || "416rehman/Guardrails",
  env = process.env,
} = {}) {
  validateGhRepo(ghRepo);
  const stateDir = resolveAuditStateDir(env);
  const watchDir = join(stateDir, "ci-watch");
  mkdirSync(watchDir, { recursive: true });
  const tasksByPr = new Map();

  for (const name of readdirSync(watchDir)) {
    if (!name.endsWith(".json")) continue;
    const watchFile = join(watchDir, name);
    try {
      const rec = JSON.parse(readFileSync(watchFile, "utf8"));
      const prNum = parsePositiveIntOrNull(rec?.pr);
      if (prNum) tasksByPr.set(prNum, { ...rec, pr: prNum, watchFile });
    } catch {}
  }

  const shouldBatchList = includeOpen || tasksByPr.size > 0;
  if (shouldBatchList) {
    try {
      const open = JSON.parse(
        await runGh(["pr", "list", "--state", "open", "--limit", OPEN_PR_LIST_LIMIT, "--json", PR_SNAPSHOT_FIELDS], ghRepo, { env }),
      );
      for (const item of open) {
        const prNum = parsePositiveIntOrNull(item?.number);
        if (!prNum) continue;
        if (tasksByPr.has(prNum)) {
          tasksByPr.get(prNum).snapshot = item;
        } else if (includeOpen && shouldIncludeOpenPr(item)) {
          tasksByPr.set(prNum, { pr: prNum, snapshot: item });
        }
      }
    } catch {}
  }

  const mainHealth = await resolveMainHealth({ ghRepo, stateDir, runGh, env });
  let merger;
  const readMerger = () => (merger ??= readMergerAccount((args) => runGh(args, ghRepo, { env })));
  const queue = [...tasksByPr.values()];
  const results = [];
  let cursor = 0;
  async function worker() {
    while (cursor < queue.length) {
      const item = queue[cursor];
      cursor += 1;
      try {
        results.push(await processPrEntry(item, { stateDir, repoRoot, ghRepo, env, mainHealth, readMerger }));
      } catch (err) {
        results.push({ pr: item.pr, action: "error", error: err?.message || String(err) });
      }
    }
  }
  const nWorkers = Math.max(1, Math.min(workers, queue.length || 1));
  await Promise.all(Array.from({ length: nWorkers }, () => worker()));

  if (results.some((r) => r.action === "merged")) {
    try {
      fetchLatestMain(repoRoot, { force: true, syncMain: true, env });
      checkBatchAuditDue({ repoRoot, stateDir, toRef: "origin/latest-main", env });
    } catch {}
  }
  return results;
}

function getFlag(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < argv.length) return argv[idx + 1];
  const pref = argv.find((a) => a.startsWith(`${flag}=`));
  return pref ? pref.slice(flag.length + 1) : fallback;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const argv = process.argv.slice(2);
  const watch = argv.includes("--watch");
  const includeOpen = argv.includes("--include-open");
  const repoRoot = resolve(getFlag(argv, "--repo", process.cwd()));
  const intervalS = Math.max(10, Number.parseInt(getFlag(argv, "--interval", "30"), 10) || 30);
  const workers = Math.max(1, Number.parseInt(getFlag(argv, "--workers", "6"), 10) || 6);

  for (;;) {
    const res = await runMergeQueueOnce({ repoRoot, includeOpen, workers });
    console.log(`[${new Date().toISOString()}] merge-queue pass: ${JSON.stringify(res)}`);
    if (!watch) break;
    await new Promise((r) => setTimeout(r, intervalS * 1000));
  }
}
