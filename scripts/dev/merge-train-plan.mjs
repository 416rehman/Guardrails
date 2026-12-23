// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// The decisions of merge-train.mjs, free of git and GitHub calls: which pull requests a train
// takes and in what order, which members it keeps, how it bisects and how it reads its checks.
import { createHash } from "node:crypto";

import { TRAIN_STATUS_CONTEXT, shouldIncludeOpenPr } from "./merge-queue.mjs";
import { checkName, checkOutcome, latestChecksByKey } from "./pr-checks.mjs";
import { classifyConflicts } from "./resolve-generated.mjs";

// fetchLatestMain tracks main, so trains build on main and only take pull requests into it.
export const BASE_BRANCH = "main";
const PRIORITY_LABEL_RE = /^priority:p([0-2])$/;
const UNLABELLED_PRIORITY = 3;
const MEMBER_BLOCK_RE = /<!-- grdr-merge-train\n([\s\S]*?)\n-->/;
const OBJECT_ID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const TRAIN_ID_LENGTH = 12;

export function priorityRank(labels) {
  let rank = UNLABELLED_PRIORITY;
  for (const label of Array.isArray(labels) ? labels : []) {
    const match = PRIORITY_LABEL_RE.exec(String(label?.name ?? label).trim());
    if (match) rank = Math.min(rank, Number(match[1]));
  }
  return rank;
}

// Null for a pull request the train may take, else why it may not. `dropped` maps a pull
// request to the head a train already failed alone, so that head is not tested again. A head a
// train verified waits for the merge queue and never rides again.
export function exclusionReason(pr, dropped = {}) {
  if (pr?.state !== "OPEN") return "not-open";
  if (pr.baseRefName !== BASE_BRANCH) return "other-base";
  if (!shouldIncludeOpenPr(pr)) return "not-included";
  if (pr.mergeable !== "MERGEABLE") return `mergeable-${String(pr.mergeable).toLowerCase()}`;
  const checks = latestChecksByKey(Array.isArray(pr.statusCheckRollup) ? pr.statusCheckRollup : []);
  if (checks.some((check) => checkOutcome(check) === "failed")) return "failed-check";
  if (checks.some((check) => check.context === TRAIN_STATUS_CONTEXT && checkOutcome(check) === "passed")) return "train-verified";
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

// The heads a cycle may re-run cancelled runs on, mapped to their pull request: the current head of
// each open, ready pull request that rides in no open train.
export function releasableHeads(prs, riding = new Set()) {
  const free = (Array.isArray(prs) ? prs : []).filter((pr) => pr?.state === "OPEN" && shouldIncludeOpenPr(pr) && !riding.has(pr.number));
  return new Map(free.filter((pr) => OBJECT_ID_RE.test(String(pr.headRefOid))).map((pr) => [pr.headRefOid, pr.number]));
}

// `runs` are workflow runs as the Actions API lists them. For each workflow on each head of `heads`,
// the newest of its cancelled runs.
export function latestCancelledRuns(runs, heads) {
  const latest = new Map();
  for (const run of Array.isArray(runs) ? runs : []) {
    if (run?.conclusion !== "cancelled" || !heads.has(run.head_sha) || !Number.isSafeInteger(run.id)) continue;
    const key = JSON.stringify([run.head_sha, run.workflow_id]);
    if ((latest.get(key)?.id ?? 0) < run.id) latest.set(key, run);
  }
  return Array.from(latest.values(), (run) => ({ pr: heads.get(run.head_sha), run: run.id }));
}

// tryMerge(member) returns { kind: "merged", rebuilt, tree } with the tree the train holds after
// the member, or { kind: "skipped", reason } for a member that stays out.
export function planMembers(ordered, size, tryMerge) {
  const included = [];
  const skipped = [];
  for (const member of ordered) {
    if (included.length >= size) break;
    const outcome = tryMerge(member);
    if (outcome.kind === "merged") included.push({ ...member, rebuilt: outcome.rebuilt, tree: outcome.tree });
    else skipped.push({ ...member, reason: outcome.reason });
  }
  return { included, skipped };
}

export function splitHalves(members) {
  const mid = Math.ceil(members.length / 2);
  return [members.slice(0, mid), members.slice(mid)].filter((half) => half.length > 0);
}

// How a tree about to merge compares with the tree the train tested, from the paths that differ:
// "identical", "generated-only" (generated files are rebuilt from their sources) or "differs".
export function treeMatch(differingPaths) {
  if (differingPaths.length === 0) return "identical";
  return classifyConflicts(differingPaths).unowned.length === 0 ? "generated-only" : "differs";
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

function memberRecord({ pr, sha, rebuilt, tree }) {
  return { pr, sha, rebuilt: rebuilt === true, tree };
}

export function trainBody({ id, baseSha, members }) {
  const block = JSON.stringify({ id, base: baseSha, members: members.map(memberRecord) });
  return [
    `Merge train ${id} tests these pull requests together on \`${baseSha}\`. When its checks pass, each one still at the commit listed gets a \`merge-train\` status and the merge queue merges it; this pull request itself is never merged.`,
    "",
    ...members.map((m) => `- #${m.pr} at \`${m.sha}\`${m.rebuilt ? " (generated files rebuilt in the train)" : ""}`),
    "",
    `<!-- grdr-merge-train\n${block}\n-->`,
    "",
  ].join("\n");
}

// A rebuilt member needs the tested tree, which its merge is checked against.
function isMemberRecord(member) {
  const valid = Number.isSafeInteger(member?.pr) && member.pr > 0 && OBJECT_ID_RE.test(String(member.sha));
  return valid && (member.rebuilt !== true || OBJECT_ID_RE.test(String(member.tree)));
}

export function parseTrainBody(body) {
  const match = MEMBER_BLOCK_RE.exec(String(body ?? "").replace(/\r\n/g, "\n"));
  if (!match) throw new Error("GRDR-DEV-0053 merge train body has no member block");
  const parsed = JSON.parse(match[1]);
  const members = Array.isArray(parsed?.members) ? parsed.members : [];
  if (typeof parsed?.id !== "string" || members.length === 0 || !members.every(isMemberRecord)) {
    throw new Error("GRDR-DEV-0053 merge train member block needs an id and members with a pr and a full sha");
  }
  return { id: parsed.id, baseSha: parsed.base, members: members.map(memberRecord) };
}
