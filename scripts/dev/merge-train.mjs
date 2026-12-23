#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Tests up to K ready pull requests together in one CI run on a train branch, then marks the head
// of each member it verified with a merge-train commit status, which merge-queue.mjs, the only
// merger, accepts in place of the member's own cancelled runs; a red or timed-out train marks its
// members' heads failed, revoking any earlier verification, and a red one is bisected until each
// failing member is isolated (the bors and GitHub merge queue batching pattern). Each cycle re-runs,
// from GitHub's own list, the runs trains cancelled on heads no train holds or verified.
import { execFileSync, spawnSync } from "node:child_process";
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import { loadCiJobs } from "./ci-plan.mjs";
import { resolveAuditStateDir, resolveBuildRoot, takePidLock } from "./dev-roots.mjs";
import { fetchLatestMain } from "./git-ops.mjs";
import { readIncident } from "./main-health.mjs";
import { TRAIN_BRANCH_PREFIX, TRAIN_LABEL, TRAIN_STATUS_CONTEXT, buildDeleteBranchArgs } from "./merge-queue.mjs";
import { closingIssueLabels, readMergerAccount, readTrainInputs, runGh, trainVerified, validatePositiveInt, writeFixQueueEntry } from "./merge-queue.mjs";
import { BASE_BRANCH, exclusionReason, latestCancelledRuns, orderCandidates, parseTrainBody, planMembers, releasableHeads } from "./merge-train-plan.mjs";
import { splitHalves } from "./merge-train-plan.mjs";
import { trainBody, trainId, trainVerdict, treeMatch } from "./merge-train-plan.mjs";
import { classifyConflicts, loadGeneratorTools, resolveGeneratedConflicts, resolvePr } from "./resolve-generated.mjs";

const PR_FIELDS =
  "number,state,title,body,isDraft,isCrossRepository,baseRefName,mergeable,headRefName,headRefOid,labels,statusCheckRollup,createdAt,closingIssuesReferences";
const OPEN_PR_LIST_LIMIT = "200";
const RUN_LIST_LIMIT = "50";
const RUN_PAGE_SIZE = 100;
const CANCELLED_RUN_PAGES = 5;
const PR_URL_RE = /\/pull\/([1-9]\d*)\b/;
const OBJECT_ID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const ACTIVE_RUN_STATES = new Set(["queued", "in_progress", "waiting", "requested", "pending"]);
const DETAIL_CHARS = 300;
const HEAD_SYNC_ATTEMPTS = 10;
const HEAD_SYNC_DELAY_MS = 3000;
const STATUS_DESCRIPTIONS = new Map([
  ["success", "Verified in merge train"],
  ["failure", "Failed or timed out in merge train"],
]);
const USAGE =
  "Usage: merge-train.mjs (--once | --watch | --dry-run) [--size 6] [--poll 60] [--timeout 120] [--interval 60] [--keep-member-runs] [--repo-check <name>]... [--repo <root>]";
const OPTIONS = {
  once: { type: "boolean", default: false },
  watch: { type: "boolean", default: false },
  "dry-run": { type: "boolean", default: false },
  size: { type: "string", default: "6" },
  poll: { type: "string", default: "60" },
  timeout: { type: "string", default: "120" },
  interval: { type: "string", default: "60" },
  "keep-member-runs": { type: "boolean", default: false },
  // Checks that read repository state rather than the tree under test never count against members.
  "repo-check": { type: "string", multiple: true, default: ["Branch hygiene"] },
  repo: { type: "string" },
};

function git(cwd, args) {
  return execFileSync("git", ["-C", cwd, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], windowsHide: true }).trim();
}

function tryGit(cwd, args) {
  const res = spawnSync("git", ["-C", cwd, ...args], { encoding: "utf8", windowsHide: true });
  return { ok: res.status === 0, output: `${res.stdout ?? ""}${res.stderr ?? ""}`.trim().slice(0, DETAIL_CHARS) };
}

function errorDetail(err) {
  return String(err?.stderr || err?.message || err).slice(0, DETAIL_CHARS);
}

function readJson(path, fallback) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return fallback;
  }
}

function writeJson(path, value) {
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, "utf8");
}

function createContext(opts, env) {
  const repoRoot = resolve(opts.repo ?? process.cwd());
  const ghRepo =
    env.GH_REPO?.trim() || execFileSync("gh", ["repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"], { cwd: repoRoot, encoding: "utf8" }).trim();
  const queueStateDir = resolveAuditStateDir(env);
  const buildRoot = resolveBuildRoot(env);
  const stateDir = join(queueStateDir, "merge-train");
  mkdirSync(join(stateDir, "trains"), { recursive: true });
  const logFile = join(stateDir, "merge-train.jsonl");
  const gh = (args) => runGh(args, ghRepo, { env });
  let tools;
  return {
    tools: () => (tools ??= loadGeneratorTools(repoRoot)),
    repoRoot, ghRepo, env, opts, gh, buildRoot, queueStateDir,
    droppedFile: join(stateDir, "dropped.json"),
    lockFile: join(stateDir, "train.lock"),
    trainFile: (id) => join(stateDir, "trains", `${id}.json`),
    workDir: join(buildRoot, "merge-train"),
    ghJson: async (args) => JSON.parse(await gh(args)),
    log(event, data = {}) {
      const line = JSON.stringify({ at: new Date().toISOString(), event, ...data });
      appendFileSync(logFile, `${line}\n`, "utf8");
      console.log(line);
    },
  };
}

function deleteTrainBranch(ctx, branch) {
  return ctx.gh(buildDeleteBranchArgs(ctx.ghRepo, { isCrossRepository: false, headRefName: branch, baseRefName: BASE_BRANCH }));
}

function viewPr(ctx, pr) {
  return ctx.ghJson(["pr", "view", String(pr), "--json", PR_FIELDS]);
}

// A member stays in the train only while it is open, ready for review and at the tested head:
// a pull request turned back into a draft is waiting on a review and must not merge.
function memberStillEligible(snap, member) {
  return snap.state === "OPEN" && !snap.isDraft && snap.headRefOid === member.sha;
}

// Each member that is still eligible at the head the train is about to test.
async function currentMembers(ctx, members) {
  const current = [];
  for (const member of members) {
    const snap = await viewPr(ctx, member.pr);
    if (memberStillEligible(snap, member)) current.push(member);
    else ctx.log("member-left", { pr: member.pr, state: snap.state, sha: member.sha, head: snap.headRefOid });
  }
  return current;
}

// One fetch for every head; a ref that cannot be fetched fails it, so fall back to one at a time.
function fetchMemberHeads(ctx, dir, members) {
  const refs = members.map((m) => `refs/pull/${m.pr}/head`);
  if (tryGit(dir, ["fetch", "--no-tags", "origin", ...refs]).ok) return;
  for (const ref of refs) {
    const fetched = tryGit(dir, ["fetch", "--no-tags", "origin", ref]);
    if (!fetched.ok) ctx.log("fetch-failed", { ref, detail: fetched.output });
  }
}

function skipMember(dir, reason) {
  tryGit(dir, ["merge", "--abort"]);
  return { kind: "skipped", reason };
}

function lines(text) {
  return text.split("\n").map((line) => line.trim()).filter(Boolean);
}

// A member whose only conflicts are generated files is kept, with those files rebuilt in the train.
function mergeMember(ctx, dir, member) {
  if (!tryGit(dir, ["cat-file", "-e", `${member.sha}^{commit}`]).ok) return { kind: "skipped", reason: "head-not-fetched" };
  if (tryGit(dir, ["merge-base", "--is-ancestor", member.sha, "HEAD"]).ok) return { kind: "skipped", reason: "already-in-base" };
  const rebuilt = !tryGit(dir, ["merge", "--no-ff", "--no-commit", member.sha]).ok;
  if (rebuilt) {
    const conflicted = lines(git(dir, ["diff", "--name-only", "--diff-filter=U"]));
    if (conflicted.length === 0) return skipMember(dir, "merge-failed");
    if (classifyConflicts(conflicted).unowned.length > 0) return skipMember(dir, "conflict");
    try {
      if (resolveGeneratedConflicts(dir, conflicted, ctx.tools()).length > 0) return skipMember(dir, "generated-unresolved");
    } catch (err) {
      return skipMember(dir, `rebuild-failed: ${errorDetail(err)}`);
    }
  }
  const commit = tryGit(dir, ["commit", "-m", `chore(dev): merge train member #${member.pr}`]);
  if (!commit.ok) return skipMember(dir, `commit-refused: ${commit.output}`);
  return { kind: "merged", rebuilt, tree: git(dir, ["rev-parse", "HEAD^{tree}"]) };
}

// Merges the members in order onto freshly fetched main in a throwaway worktree, leaving out each
// one that conflicts outside generated files, and pushes the result unless this is a dry run.
async function buildTrain(ctx, ordered, size) {
  fetchLatestMain(ctx.repoRoot, { force: true, env: ctx.env });
  const baseSha = git(ctx.repoRoot, ["rev-parse", "origin/latest-main"]);
  mkdirSync(ctx.workDir, { recursive: true });
  const dir = join(ctx.workDir, `build-${process.pid}-${Date.now()}`);
  git(ctx.repoRoot, ["worktree", "add", "--detach", dir, baseSha]);
  try {
    fetchMemberHeads(ctx, dir, ordered);
    const plan = planMembers(ordered, size, (member) => mergeMember(ctx, dir, member));
    if (plan.included.length === 0 || ctx.opts.dryRun) return { baseSha, ...plan };
    const id = trainId(plan.included);
    const branch = `${TRAIN_BRANCH_PREFIX}${id}`;
    if (tryGit(dir, ["ls-remote", "--exit-code", "--heads", "origin", branch]).ok) await deleteTrainBranch(ctx, branch);
    git(dir, ["push", "origin", `HEAD:refs/heads/${branch}`]);
    return { baseSha, ...plan, id, branch, headSha: git(dir, ["rev-parse", "HEAD"]) };
  } finally {
    tryGit(ctx.repoRoot, ["worktree", "remove", "--force", dir]);
  }
}

async function cancelActiveRuns(ctx, sha) {
  const runs = await ctx.ghJson(["run", "list", "--commit", sha, "--event", "pull_request", "--limit", RUN_LIST_LIMIT, "--json", "databaseId,status"]);
  for (const run of runs.filter((r) => ACTIVE_RUN_STATES.has(r.status))) {
    try {
      await ctx.gh(["run", "cancel", String(run.databaseId)]);
    } catch (err) {
      ctx.log("cancel-failed", { run: run.databaseId, detail: errorDetail(err) });
    }
  }
}

// Cancelled pull_request runs from the Actions API, up to CANCELLED_RUN_PAGES pages; `filter` adds query terms.
async function listCancelledRuns(ctx, filter = "") {
  const runs = [];
  for (let page = 1; page <= CANCELLED_RUN_PAGES; page += 1) {
    const query = `status=cancelled&event=pull_request&per_page=${RUN_PAGE_SIZE}&page=${page}${filter}`;
    const { workflow_runs: batch } = await ctx.ghJson(["api", `repos/${ctx.ghRepo}/actions/runs?${query}`]);
    if (!Array.isArray(batch)) break;
    runs.push(...batch);
    if (batch.length < RUN_PAGE_SIZE) break;
  }
  return runs;
}

// A rerun that fails leaves the run cancelled, and the next cycle finds it again.
async function rerunRuns(ctx, picked) {
  for (const { pr, run } of picked) {
    try {
      await ctx.gh(["run", "rerun", String(run), "--failed"]);
    } catch (err) {
      ctx.log("rerun-failed", { pr, run, detail: errorDetail(err) });
    }
  }
}

// Re-runs at once the runs a train cancelled on members it neither verified nor dropped. Only a
// shortcut: releaseCancelledRuns finds the same runs on the next cycle.
async function releaseMembers(ctx, members) {
  if (ctx.opts.dryRun) return;
  for (const member of members) {
    const heads = new Map([[member.sha, member.pr]]);
    await rerunRuns(ctx, latestCancelledRuns(await listCancelledRuns(ctx, `&head_sha=${member.sha}`), heads));
  }
}

// Re-runs the newest cancelled run of each workflow on the current head of each open, ready pull
// request that rides in no open train, read from GitHub rather than from a record, so a train
// stopped at any point strands nothing. A head the merge queue would accept as train-verified
// keeps its runs cancelled. A dry run only logs them.
export async function releaseCancelledRuns(ctx, prs, riding) {
  const heads = releasableHeads(prs, riding);
  if (heads.size === 0) return;
  const picked = latestCancelledRuns(await listCancelledRuns(ctx), heads);
  let merger;
  const readMerger = () => (merger ??= readMergerAccount(ctx.gh));
  const released = [];
  for (const pr of new Set(picked.map((entry) => entry.pr))) {
    const snap = prs.find((candidate) => candidate.number === pr);
    try {
      const inputs = await readTrainInputs(snap, ctx.ghRepo, ctx.gh, readMerger);
      if (!trainVerified(snap, inputs.trainStatus, inputs.merger)) released.push(...picked.filter((entry) => entry.pr === pr));
    } catch (err) {
      ctx.log("verification-unread", { pr, detail: errorDetail(err) });
    }
  }
  if (released.length === 0) return;
  ctx.log("runs-released", { runs: released, dryRun: ctx.opts.dryRun });
  if (!ctx.opts.dryRun) await rerunRuns(ctx, released);
}

export async function openTrain(ctx, built) {
  await ctx.gh(["label", "create", TRAIN_LABEL, "--force", "--description", "Merge train pull request; never merged itself"]);
  const body = trainBody({ id: built.id, baseSha: built.baseSha, members: built.included });
  const title = `chore(dev): merge train ${built.id}`;
  const out = await ctx.gh(["pr", "create", "--base", BASE_BRANCH, "--head", built.branch, "--title", title, "--body", body, "--label", TRAIN_LABEL]);
  const url = out.trim().split(/\s+/).pop() ?? "";
  const number = Number(PR_URL_RE.exec(url)?.[1]);
  if (!Number.isSafeInteger(number)) throw new Error(`GRDR-DEV-0052 gh pr create returned no pull request URL: ${out.slice(0, DETAIL_CHARS)}`);
  if (!ctx.opts.keepMemberRuns) {
    for (const member of built.included) await cancelActiveRuns(ctx, member.sha);
  }
  const train = { id: built.id, number, url, branch: built.branch, headSha: built.headSha, baseSha: built.baseSha, members: built.included, openedAt: Date.now() };
  writeJson(ctx.trainFile(train.id), train);
  ctx.log("train-opened", { train: number, id: train.id, members: train.members, skipped: built.skipped });
  return train;
}

async function waitForTrain(ctx, train) {
  const deadline = train.openedAt + ctx.opts.timeoutMs;
  for (;;) {
    const snap = await ctx.ghJson(["pr", "view", String(train.number), "--json", "state,headRefOid,statusCheckRollup"]);
    if (snap.state !== "OPEN" || snap.headRefOid !== train.headSha) return { state: "closed" };
    const verdict = trainVerdict(snap.statusCheckRollup, ctx.opts.repoChecks);
    if (verdict.state !== "pending") return verdict;
    if (Date.now() >= deadline) return { state: "timeout", pending: verdict.pending };
    await sleep(ctx.opts.pollMs);
  }
}

async function closeTrain(ctx, train, summary) {
  try {
    await ctx.gh(["pr", "comment", String(train.number), "--body", summary]);
    await deleteTrainBranch(ctx, train.branch);
  } catch (err) {
    ctx.log("close-step-failed", { train: train.number, detail: errorDetail(err) });
  }
  const snap = await ctx.ghJson(["pr", "view", String(train.number), "--json", "state"]);
  if (snap.state === "OPEN") await ctx.gh(["pr", "close", String(train.number)]);
}

// Rebuilds a member's generated files on current main the way the train did, pushing the merge
// only when the result keeps every source file of the tree the train tested for the member.
function rebuildOnMain(ctx, member, snap) {
  fetchLatestMain(ctx.repoRoot, { force: true, env: ctx.env });
  const keepsTestedTree = (dir) => treeMatch(lines(git(dir, ["diff", "--name-only", member.tree, "HEAD"]))) !== "differs";
  try {
    return resolvePr(snap, { buildRoot: ctx.buildRoot, tools: ctx.tools(), repoRoot: ctx.repoRoot, beforePush: keepsTestedTree });
  } catch (err) {
    return { result: "error", detail: errorDetail(err) };
  }
}

async function waitForHead(ctx, pr, sha) {
  for (let attempt = 0; attempt < HEAD_SYNC_ATTEMPTS; attempt += 1) {
    if ((await ctx.ghJson(["pr", "view", String(pr), "--json", "headRefOid"])).headRefOid === sha) return true;
    await sleep(HEAD_SYNC_DELAY_MS);
  }
  return false;
}

// `state` is "success" or "failure"; the merge queue reads the newest one its own account posted.
export function trainStatusArgs(ghRepo, sha, train, state) {
  if (!OBJECT_ID_RE.test(String(sha))) throw new Error(`GRDR-DEV-0007 invalid commit sha: ${String(sha)}`);
  const description = STATUS_DESCRIPTIONS.get(state);
  if (!description) throw new Error(`GRDR-DEV-0007 invalid merge-train status state: ${String(state)}`);
  return [
    "api", "-X", "POST", `repos/${ghRepo}/statuses/${sha}`,
    "-f", `state=${state}`,
    "-f", `context=${TRAIN_STATUS_CONTEXT}`,
    "-f", `target_url=${train.url}`,
    "-f", `description=${description} #${train.number}`,
  ];
}

// Posts the merge-train status on the head merge-queue will merge: for a member whose generated
// files the train rebuilt, the head the rebuild on main pushed. `rerun` says whether the runs the
// train cancelled still belong to the member's head, so they run again when it is not verified.
async function verifyMember(ctx, train, member, snap) {
  let sha = member.sha;
  if (member.rebuilt) {
    const outcome = rebuildOnMain(ctx, member, snap);
    if (outcome.result !== "resolved") return { result: `rebuild-${outcome.result}`, rerun: true, detail: outcome.detail };
    sha = outcome.head;
    if (!(await waitForHead(ctx, member.pr, sha))) return { result: "rebuilt-head-not-seen", rerun: false, sha };
  }
  try {
    await ctx.gh(trainStatusArgs(ctx.ghRepo, sha, train, "success"));
  } catch (err) {
    return { result: "status-failed", rerun: !member.rebuilt, sha, detail: errorDetail(err) };
  }
  if (member.rebuilt && !ctx.opts.keepMemberRuns) await cancelActiveRuns(ctx, sha);
  return { result: "verified", rerun: false, sha };
}

async function verifyMembers(ctx, train) {
  const results = [];
  for (const member of train.members) {
    const snap = await viewPr(ctx, member.pr);
    if (!memberStillEligible(snap, member)) {
      const result = snap.state !== "OPEN" ? snap.state.toLowerCase() : snap.isDraft ? "draft" : "head-changed";
      results.push({ pr: member.pr, result });
      continue;
    }
    results.push({ pr: member.pr, ...(await verifyMember(ctx, train, member, snap)) });
  }
  return results;
}

// Marks each member's tested head failed, so a verification an earlier train posted on the same
// head no longer lets the merge queue merge it.
async function revokeMembers(ctx, train) {
  for (const member of train.members) {
    try {
      await ctx.gh(trainStatusArgs(ctx.ghRepo, member.sha, train, "failure"));
    } catch (err) {
      ctx.log("revoke-failed", { pr: member.pr, sha: member.sha, detail: errorDetail(err) });
    }
  }
}

function failureLines(failing) {
  return failing.map((f) => `- ${f.url ? `[${f.name}](${f.url})` : f.name}`).join("\n");
}

async function dropMember(ctx, train, member, failing) {
  const snap = await viewPr(ctx, member.pr);
  if (snap.state !== "OPEN" || snap.headRefOid !== member.sha) return;
  const body = `Merge train [#${train.number}](${train.url}) tested this pull request alone at ${member.sha} and these checks failed:\n\n${failureLines(failing)}\n\nPush a fix and the next train takes it again.`;
  await ctx.gh(["pr", "comment", String(member.pr), "--body", body]);
  const decision = { action: "queue-fix", reason: "merge-train-failed", train: train.number, failing: failing.map((f) => f.name) };
  writeFixQueueEntry(ctx.queueStateDir, { pr: member.pr, branch: snap.headRefName, decision });
  writeJson(ctx.droppedFile, { ...readJson(ctx.droppedFile, {}), [member.pr]: member.sha });
  ctx.log("member-dropped", { pr: member.pr, sha: member.sha, train: train.number });
}

export async function driveTrain(ctx, train) {
  const verdict = await waitForTrain(ctx, train);
  ctx.log("train-verdict", { train: train.number, id: train.id, ...verdict });
  if (verdict.state === "green") {
    const results = await verifyMembers(ctx, train);
    const lines = results.map((r) => `- #${r.pr}: ${r.result}`).join("\n");
    await closeTrain(ctx, train, `Merge train passed; the merge queue merges each verified member. Members:\n\n${lines}`);
    await releaseMembers(ctx, train.members.filter((m) => results.some((r) => r.pr === m.pr && r.rerun)));
    ctx.log("train-done", { train: train.number, results });
    return;
  }
  if (verdict.state !== "closed") await cancelActiveRuns(ctx, train.headSha);
  if (verdict.state === "red" || verdict.state === "timeout") await revokeMembers(ctx, train);
  if (verdict.state !== "red") {
    await closeTrain(ctx, train, `Merge train stopped (${verdict.state}); its members go back to their own checks.`);
    await releaseMembers(ctx, train.members);
    return;
  }
  const single = train.members.length === 1;
  const next = single ? "The member is dropped from trains until it changes." : "Bisecting: each half runs as its own train.";
  await closeTrain(ctx, train, `Merge train failed:\n\n${failureLines(verdict.failing)}\n\n${next}`);
  if (single) {
    await dropMember(ctx, train, train.members[0], verdict.failing);
    return;
  }
  for (const half of splitHalves(train.members)) {
    await runTrain(ctx, await currentMembers(ctx, half), half.length);
  }
}

// No train, bisect halves included, is built while merge-queue.mjs records main as red: it would
// fail on main's fault and drop members that are not at fault.
export async function runTrain(ctx, ordered, size) {
  if (ordered.length === 0) return;
  const incident = readIncident(ctx.queueStateDir);
  if (incident) {
    ctx.log("main-red", { run: incident.url, fixIssue: incident.issue ?? null, waiting: ordered.map((m) => m.pr) });
    await releaseMembers(ctx, ordered);
    return;
  }
  const built = await buildTrain(ctx, ordered, size);
  ctx.log("train-built", { base: built.baseSha, included: built.included, skipped: built.skipped, dryRun: ctx.opts.dryRun });
  await releaseMembers(ctx, built.skipped);
  if (built.included.length === 0 || ctx.opts.dryRun) return;
  await driveTrain(ctx, await openTrain(ctx, built));
}

// A train left open by an earlier run is driven to the end before a new one starts. A dry run
// drives none and returns their members, so it plans the next train without them.
async function resumeOpenTrains(ctx) {
  const riding = new Set();
  const open = await ctx.ghJson(["pr", "list", "--state", "open", "--label", TRAIN_LABEL, "--json", "number,url,body,headRefName,headRefOid"]);
  for (const pr of open) {
    let parsed;
    try {
      parsed = parseTrainBody(pr.body);
    } catch (err) {
      ctx.log("train-unreadable", { train: pr.number, detail: err.message });
      continue;
    }
    const saved = readJson(ctx.trainFile(parsed.id), {});
    const train = { ...parsed, number: pr.number, url: pr.url, branch: pr.headRefName, headSha: pr.headRefOid, openedAt: saved.openedAt ?? Date.now() };
    ctx.log("train-resumed", { train: pr.number, id: parsed.id });
    if (ctx.opts.dryRun) for (const member of train.members) riding.add(member.pr);
    else await driveTrain(ctx, train);
  }
  return riding;
}

export async function runCycle(ctx) {
  const riding = await resumeOpenTrains(ctx);
  const listed = await ctx.ghJson(["pr", "list", "--state", "open", "--base", BASE_BRANCH, "--limit", OPEN_PR_LIST_LIMIT, "--json", PR_FIELDS]);
  await releaseCancelledRuns(ctx, listed, riding);
  const prs = listed.filter((pr) => !riding.has(pr.number));
  const dropped = readJson(ctx.droppedFile, {});
  const excluded = prs.map((pr) => ({ pr: pr.number, reason: exclusionReason(pr, dropped) })).filter((e) => e.reason);
  // A pull request whose labels, or whose closing issues' labels, ask for the full lane merges only
  // after its own full-lane run (merge-queue mergeGate), which a train PR's lane cannot stand in for.
  const { fullLabels } = loadCiJobs();
  const ordered = [];
  for (const member of orderCandidates(prs, dropped)) {
    const pr = prs.find((p) => p.number === member.pr);
    const labels = [...(pr?.labels ?? []).map((l) => l.name), ...(await closingIssueLabels(pr, ctx.ghRepo, ctx.env))];
    if (labels.some((label) => fullLabels.has(label))) excluded.push({ pr: member.pr, reason: "full-lane-label" });
    else ordered.push(member);
  }
  ctx.log("candidates", { open: prs.length, ordered: ordered.map((m) => m.pr), excluded });
  await runTrain(ctx, ordered, ctx.opts.size);
}

export function readOptions(argv) {
  let values;
  try {
    ({ values } = parseArgs({ args: argv, options: OPTIONS, strict: true, allowPositionals: false }));
  } catch (err) {
    throw new Error(`GRDR-DEV-0051 ${err.message}\n${USAGE}`);
  }
  const modes = ["once", "watch", "dry-run"].filter((mode) => values[mode]);
  if (modes.length !== 1) throw new Error(`GRDR-DEV-0051 choose exactly one of --once, --watch or --dry-run\n${USAGE}`);
  return {
    mode: modes[0],
    dryRun: values["dry-run"],
    size: validatePositiveInt(values.size, "--size"),
    pollMs: validatePositiveInt(values.poll, "--poll") * 1000,
    timeoutMs: validatePositiveInt(values.timeout, "--timeout") * 60_000,
    intervalMs: validatePositiveInt(values.interval, "--interval") * 1000,
    keepMemberRuns: values["keep-member-runs"],
    repoChecks: values["repo-check"],
    repo: values.repo,
  };
}

async function main(argv, env) {
  const opts = readOptions(argv);
  const ctx = createContext(opts, env);
  const releaseLock = takePidLock(ctx.lockFile);
  process.once("exit", releaseLock);
  for (const signal of ["SIGINT", "SIGTERM"]) {
    process.once(signal, () => {
      releaseLock();
      process.kill(process.pid, signal);
    });
  }
  for (;;) {
    try {
      await runCycle(ctx);
    } catch (err) {
      ctx.log("cycle-failed", { detail: errorDetail(err) });
      if (opts.mode !== "watch") throw err;
    }
    if (opts.mode !== "watch") return;
    await sleep(opts.intervalMs);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  main(process.argv.slice(2), process.env).catch((err) => {
    console.error(err?.message ?? String(err));
    process.exitCode = 1;
  });
}
