#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Tests up to K ready pull requests together in one CI run on a train branch, then squash-merges
// each one at the commit the train tested; a red train is bisected until each failing member is
// isolated (the bors and GitHub merge queue batching pattern for a repository without the queue).
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import { checkBatchAuditDue, resolveAuditStateDir } from "./batch-audit.mjs";
import { resolveBuildRoot } from "./build-pool.mjs";
import { TRAIN_BRANCH_PREFIX, TRAIN_LABEL, buildDeleteBranchArgs, buildMergePrArgs, checkName, checkOutcome } from "./merge-queue.mjs";
import { finishMergedPr, latestChecksByKey, runGh, shouldIncludeOpenPr, validatePositiveInt, writeFixQueueEntry } from "./merge-queue.mjs";
import { fetchLatestMain } from "./worktree.mjs";

// fetchLatestMain tracks main, so trains build on main and only take pull requests into it.
const BASE_BRANCH = "main";
const PR_FIELDS =
  "number,state,title,body,isDraft,isCrossRepository,baseRefName,mergeable,headRefName,headRefOid,labels,statusCheckRollup,createdAt";
const OPEN_PR_LIST_LIMIT = "200";
const RUN_LIST_LIMIT = "50";
const PRIORITY_LABEL_RE = /^priority:p([0-2])$/;
const UNLABELLED_PRIORITY = 3;
const MEMBER_BLOCK_RE = /<!-- grdr-merge-train\n([\s\S]*?)\n-->/;
const COMMIT_SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const PR_URL_RE = /\/pull\/([1-9]\d*)\b/;
const TRAIN_ID_LENGTH = 12;
const ACTIVE_RUN_STATES = new Set(["queued", "in_progress", "waiting", "requested", "pending"]);
const DETAIL_CHARS = 300;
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

export function priorityRank(labels) {
  let rank = UNLABELLED_PRIORITY;
  for (const label of Array.isArray(labels) ? labels : []) {
    const match = PRIORITY_LABEL_RE.exec(String(label?.name ?? label).trim());
    if (match) rank = Math.min(rank, Number(match[1]));
  }
  return rank;
}

// Null for a pull request the train may take, else why it may not. `dropped` maps a pull
// request to the head a train already failed alone, so that head is not tested again.
export function exclusionReason(pr, dropped = {}) {
  if (pr?.state !== "OPEN") return "not-open";
  if (pr.baseRefName !== BASE_BRANCH) return "other-base";
  if (!shouldIncludeOpenPr(pr)) return "not-included";
  if (pr.mergeable !== "MERGEABLE") return `mergeable-${String(pr.mergeable).toLowerCase()}`;
  const checks = latestChecksByKey(Array.isArray(pr.statusCheckRollup) ? pr.statusCheckRollup : []);
  if (checks.some((check) => checkOutcome(check) === "failed")) return "failed-check";
  if (dropped[pr.number] === pr.headRefOid) return "failed-in-train";
  return null;
}

// Every pull request the train may take, highest priority first and oldest first within one.
export function orderCandidates(prs, dropped = {}) {
  return prs
    .filter((pr) => exclusionReason(pr, dropped) === null)
    .map((pr) => ({ pr, rank: priorityRank(pr.labels), created: Date.parse(pr.createdAt) || 0 }))
    .sort((a, b) => a.rank - b.rank || a.created - b.created || a.pr.number - b.pr.number)
    .map(({ pr }) => ({ pr: pr.number, sha: pr.headRefOid }));
}

// tryMerge(member) returns "merged", or why the member stays out ("conflict", "commit-refused", ...).
export function planMembers(ordered, size, tryMerge) {
  const included = [];
  const skipped = [];
  for (const member of ordered) {
    if (included.length >= size) break;
    const outcome = tryMerge(member);
    if (outcome === "merged") included.push(member);
    else skipped.push({ ...member, reason: outcome });
  }
  return { included, skipped };
}

export function splitHalves(members) {
  const mid = Math.ceil(members.length / 2);
  return [members.slice(0, mid), members.slice(mid)].filter((half) => half.length > 0);
}

// "red" as soon as a check fails, "pending" while any runs, "cancelled" when a run was cancelled
// under the train, and "green" once at least one check passed and none is left. Skipped and
// neutral checks count for nothing.
export function trainVerdict(rollup, repoChecks = []) {
  const ignored = new Set(repoChecks);
  const failing = [];
  const pending = [];
  const cancelled = [];
  let passed = 0;
  for (const check of latestChecksByKey(Array.isArray(rollup) ? rollup : [])) {
    const name = checkName(check);
    if (ignored.has(name)) continue;
    const outcome = checkOutcome(check);
    if (outcome === "failed") failing.push({ name, url: check.detailsUrl || check.targetUrl || "" });
    else if (outcome === "pending") pending.push(name);
    else if (outcome === "cancelled") cancelled.push(name);
    else if (outcome === "passed") passed += 1;
  }
  if (failing.length > 0) return { state: "red", failing };
  if (pending.length > 0) return { state: "pending", pending };
  if (cancelled.length > 0) return { state: "cancelled", cancelled };
  return passed > 0 ? { state: "green" } : { state: "pending", pending };
}

export function trainId(members) {
  return createHash("sha256")
    .update(members.map((member) => member.sha).join("\n"))
    .digest("hex")
    .slice(0, TRAIN_ID_LENGTH);
}

export function trainBody({ id, baseSha, members }) {
  const block = JSON.stringify({ id, base: baseSha, members: members.map(({ pr, sha }) => ({ pr, sha })) });
  return [
    `Merge train ${id} tests these pull requests together on \`${baseSha}\`. When its checks pass, each one is squash-merged at the commit listed; this pull request itself is never merged.`,
    "",
    ...members.map((member) => `- #${member.pr} at \`${member.sha}\``),
    "",
    `<!-- grdr-merge-train\n${block}\n-->`,
    "",
  ].join("\n");
}

function isMemberRecord(member) {
  return Number.isSafeInteger(member?.pr) && member.pr > 0 && COMMIT_SHA_RE.test(String(member.sha));
}

export function parseTrainBody(body) {
  const match = MEMBER_BLOCK_RE.exec(String(body ?? "").replace(/\r\n/g, "\n"));
  if (!match) throw new Error("GRDR-DEV-0053 merge train body has no member block");
  const parsed = JSON.parse(match[1]);
  const members = Array.isArray(parsed?.members) ? parsed.members : [];
  if (typeof parsed?.id !== "string" || members.length === 0 || !members.every(isMemberRecord)) {
    throw new Error("GRDR-DEV-0053 merge train member block needs an id and members with a pr and a full sha");
  }
  return { id: parsed.id, baseSha: parsed.base, members: members.map(({ pr, sha }) => ({ pr, sha })) };
}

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
  const stateDir = join(resolveAuditStateDir(env), "merge-train");
  mkdirSync(join(stateDir, "trains"), { recursive: true });
  const logFile = join(stateDir, "merge-train.jsonl");
  const gh = (args) => runGh(args, ghRepo, { env });
  return {
    repoRoot, ghRepo, env, opts, gh,
    droppedFile: join(stateDir, "dropped.json"),
    trainFile: (id) => join(stateDir, "trains", `${id}.json`),
    queueStateDir: resolveAuditStateDir(env),
    workDir: join(resolveBuildRoot(env), "merge-train"),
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

function mergeMember(dir, member) {
  if (!tryGit(dir, ["cat-file", "-e", `${member.sha}^{commit}`]).ok) return "head-not-fetched";
  if (tryGit(dir, ["merge-base", "--is-ancestor", member.sha, "HEAD"]).ok) return "already-in-base";
  if (!tryGit(dir, ["merge", "--no-ff", "--no-commit", member.sha]).ok) {
    tryGit(dir, ["merge", "--abort"]);
    return "conflict";
  }
  const commit = tryGit(dir, ["commit", "-m", `chore(dev): merge train member #${member.pr}`]);
  if (commit.ok) return "merged";
  tryGit(dir, ["merge", "--abort"]);
  return `commit-refused: ${commit.output}`;
}

// Merges the members in order onto freshly fetched main in a throwaway worktree, leaving out each
// one that conflicts, and pushes the result unless this is a dry run.
async function buildTrain(ctx, ordered, size) {
  fetchLatestMain(ctx.repoRoot, { force: true, env: ctx.env });
  const baseSha = git(ctx.repoRoot, ["rev-parse", "origin/latest-main"]);
  mkdirSync(ctx.workDir, { recursive: true });
  const dir = join(ctx.workDir, `build-${process.pid}-${Date.now()}`);
  git(ctx.repoRoot, ["worktree", "add", "--detach", dir, baseSha]);
  try {
    fetchMemberHeads(ctx, dir, ordered);
    const plan = planMembers(ordered, size, (member) => mergeMember(dir, member));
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
  const cancelled = [];
  for (const run of runs.filter((r) => ACTIVE_RUN_STATES.has(r.status))) {
    try {
      await ctx.gh(["run", "cancel", String(run.databaseId)]);
      cancelled.push(run.databaseId);
    } catch (err) {
      ctx.log("cancel-failed", { run: run.databaseId, detail: errorDetail(err) });
    }
  }
  return cancelled;
}

// Re-runs the member runs a train cancelled, for members it neither merged nor dropped.
async function releaseMembers(ctx, members, cancelledRuns) {
  for (const member of members) {
    for (const run of cancelledRuns[member.pr] ?? []) {
      try {
        await ctx.gh(["run", "rerun", String(run)]);
      } catch (err) {
        ctx.log("rerun-failed", { pr: member.pr, run, detail: errorDetail(err) });
      }
    }
  }
}

function pickRuns(cancelledRuns, members) {
  return Object.fromEntries(members.filter((m) => cancelledRuns[m.pr]).map((m) => [m.pr, cancelledRuns[m.pr]]));
}

async function openTrain(ctx, built, inheritedRuns) {
  await ctx.gh(["label", "create", TRAIN_LABEL, "--force", "--description", "Merge train pull request; never merged itself"]);
  const body = trainBody({ id: built.id, baseSha: built.baseSha, members: built.included });
  const title = `chore(dev): merge train ${built.id}`;
  const out = await ctx.gh(["pr", "create", "--base", BASE_BRANCH, "--head", built.branch, "--title", title, "--body", body, "--label", TRAIN_LABEL]);
  const url = out.trim().split(/\s+/).pop() ?? "";
  const number = Number(PR_URL_RE.exec(url)?.[1]);
  if (!Number.isSafeInteger(number)) throw new Error(`GRDR-DEV-0052 gh pr create returned no pull request URL: ${out.slice(0, DETAIL_CHARS)}`);
  const cancelledRuns = { ...inheritedRuns };
  if (!ctx.opts.keepMemberRuns) {
    for (const member of built.included) {
      cancelledRuns[member.pr] = [...(cancelledRuns[member.pr] ?? []), ...(await cancelActiveRuns(ctx, member.sha))];
    }
  }
  const train = { id: built.id, number, url, branch: built.branch, headSha: built.headSha, baseSha: built.baseSha, members: built.included, cancelledRuns, openedAt: Date.now() };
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

async function mergeMembers(ctx, train) {
  const results = [];
  for (const member of train.members) {
    const snap = await viewPr(ctx, member.pr);
    if (!memberStillEligible(snap, member)) {
      const result = snap.state !== "OPEN" ? snap.state.toLowerCase() : snap.isDraft ? "draft" : "head-changed";
      results.push({ pr: member.pr, result });
      continue;
    }
    try {
      await ctx.gh(buildMergePrArgs(member.pr, member.sha));
    } catch (err) {
      results.push({ pr: member.pr, result: "merge-failed", detail: errorDetail(err) });
      continue;
    }
    try {
      await ctx.gh(["pr", "comment", String(member.pr), "--body", `Verified in merge train [#${train.number}](${train.url}) at ${member.sha}; merged.`]);
    } catch (err) {
      ctx.log("comment-failed", { pr: member.pr, detail: errorDetail(err) });
    }
    await finishMergedPr({ pr: member.pr }, snap, member.sha, { stateDir: ctx.queueStateDir, repoRoot: ctx.repoRoot, ghRepo: ctx.ghRepo, env: ctx.env });
    results.push({ pr: member.pr, result: "merged" });
  }
  if (results.some((r) => r.result === "merged")) {
    fetchLatestMain(ctx.repoRoot, { force: true, syncMain: true, env: ctx.env });
    checkBatchAuditDue({ repoRoot: ctx.repoRoot, stateDir: ctx.queueStateDir, toRef: "origin/latest-main", env: ctx.env });
  }
  return results;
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

async function driveTrain(ctx, train) {
  const verdict = await waitForTrain(ctx, train);
  ctx.log("train-verdict", { train: train.number, id: train.id, ...verdict });
  if (verdict.state === "green") {
    const results = await mergeMembers(ctx, train);
    const lines = results.map((r) => `- #${r.pr}: ${r.result}`).join("\n");
    await closeTrain(ctx, train, `Merge train passed. Members:\n\n${lines}`);
    await releaseMembers(ctx, train.members.filter((m) => results.some((r) => r.pr === m.pr && r.result === "merge-failed")), train.cancelledRuns);
    ctx.log("train-done", { train: train.number, results });
    return;
  }
  if (verdict.state !== "closed") await cancelActiveRuns(ctx, train.headSha);
  if (verdict.state !== "red") {
    await closeTrain(ctx, train, `Merge train stopped (${verdict.state}); its members go back to their own checks.`);
    await releaseMembers(ctx, train.members, train.cancelledRuns);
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
    await runTrain(ctx, await currentMembers(ctx, half), half.length, pickRuns(train.cancelledRuns, half));
  }
}

async function runTrain(ctx, ordered, size, inheritedRuns = {}) {
  if (ordered.length === 0) return;
  const built = await buildTrain(ctx, ordered, size);
  ctx.log("train-built", { base: built.baseSha, included: built.included, skipped: built.skipped, dryRun: ctx.opts.dryRun });
  await releaseMembers(ctx, built.skipped, inheritedRuns);
  if (built.included.length === 0 || ctx.opts.dryRun) return;
  await driveTrain(ctx, await openTrain(ctx, built, pickRuns(inheritedRuns, built.included)));
}

// A train left open by an earlier run is driven to the end before a new one starts.
async function resumeOpenTrains(ctx) {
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
    const train = { ...parsed, number: pr.number, url: pr.url, branch: pr.headRefName, headSha: pr.headRefOid, cancelledRuns: saved.cancelledRuns ?? {}, openedAt: saved.openedAt ?? Date.now() };
    ctx.log("train-resumed", { train: pr.number, id: parsed.id });
    if (!ctx.opts.dryRun) await driveTrain(ctx, train);
  }
  return open.length;
}

async function runCycle(ctx) {
  if ((await resumeOpenTrains(ctx)) > 0 && ctx.opts.dryRun) return;
  const prs = await ctx.ghJson(["pr", "list", "--state", "open", "--base", BASE_BRANCH, "--limit", OPEN_PR_LIST_LIMIT, "--json", PR_FIELDS]);
  const dropped = readJson(ctx.droppedFile, {});
  const ordered = orderCandidates(prs, dropped);
  const excluded = prs.map((pr) => ({ pr: pr.number, reason: exclusionReason(pr, dropped) })).filter((e) => e.reason);
  ctx.log("candidates", { open: prs.length, ordered: ordered.map((m) => m.pr), excluded });
  await runTrain(ctx, ordered, ctx.opts.size);
}

function readOptions(argv) {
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
