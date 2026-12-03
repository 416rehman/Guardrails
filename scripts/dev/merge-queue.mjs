// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Zero-LLM parallel pull request updater, squash-merger, and wave-audit notifier.

import { execFile } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { checkBatchAuditDue, resolveAuditStateDir } from "./batch-audit.mjs";
import { fetchLatestMain, pruneWorktree } from "./worktree.mjs";

const execFileAsync = promisify(execFile);

function checkTimestampMs(check) {
  const completedAt = typeof check?.completedAt === "string" ? check.completedAt.trim() : "";
  const raw = completedAt && !completedAt.startsWith("0001-01-01")
    ? completedAt
    : (typeof check?.startedAt === "string" ? check.startedAt.trim() : "");
  const ms = raw ? Date.parse(raw) : 0;
  return Number.isFinite(ms) ? ms : 0;
}

function latestChecksByKey(checks) {
  const byKey = new Map();
  for (const check of checks) {
    const key = `${check?.workflowName || ""}::${check?.name || check?.context || "unknown"}`;
    const ts = checkTimestampMs(check);
    const prev = byKey.get(key);
    if (!prev || ts >= prev.ts) {
      byKey.set(key, { check, ts });
    }
  }
  return Array.from(byKey.values(), (entry) => entry.check);
}

export function classifyPrAction(prSnapshot) {
  if (!prSnapshot || prSnapshot.state !== "OPEN" || prSnapshot.isDraft) {
    return { action: "skip", reason: prSnapshot?.isDraft ? "draft" : "not-open" };
  }
  if (prSnapshot.mergeable === "CONFLICTING" || prSnapshot.mergeStateStatus === "DIRTY") {
    return { action: "queue-fix", reason: "conflicting", failing: [] };
  }
  const checks = latestChecksByKey(Array.isArray(prSnapshot.statusCheckRollup) ? prSnapshot.statusCheckRollup : []);
  const pending = [];
  const failing = [];
  let passing = 0;
  for (const check of checks) {
    const name = check.name || check.context || "unknown";
    const status = String(check.status || "").toUpperCase();
    const conclusion = String(check.conclusion || check.state || "").toUpperCase();
    if (
      ["QUEUED", "IN_PROGRESS", "PENDING", "WAITING"].includes(status) ||
      ["PENDING", "EXPECTED", "QUEUED", "IN_PROGRESS", "WAITING"].includes(conclusion) ||
      (!conclusion && status !== "COMPLETED")
    ) {
      pending.push(name);
    } else if (["SUCCESS", "SKIPPED", "NEUTRAL"].includes(conclusion)) {
      passing += 1;
    } else {
      failing.push(name);
    }
  }
  if (failing.length > 0) {
    return { action: "queue-fix", reason: "checks-failed", failing };
  }
  if (prSnapshot.mergeStateStatus === "BEHIND") {
    return { action: "update-branch", reason: "behind" };
  }
  if (pending.length === 0 && passing > 0 && prSnapshot.mergeable === "MERGEABLE") {
    return { action: "merge", reason: "green" };
  }
  return { action: "wait", pending };
}

async function runGh(args, ghRepo) {
  const { stdout } = await execFileAsync("gh", args, {
    env: { ...process.env, GH_REPO: ghRepo, GH_PROMPT_DISABLED: "1" },
    encoding: "utf8",
  });
  return stdout;
}

function removeFixQueueEntry(stateDir, prNum) {
  try {
    unlinkSync(join(stateDir, "ci-fix-queue", `${prNum}.json`));
  } catch {}
}

async function processPrEntry(entry, { stateDir, repoRoot, ghRepo }) {
  const prNum = Number(entry.pr);
  const raw = await runGh(
    ["pr", "view", String(prNum), "--json", "number,state,title,body,isDraft,mergeable,mergeStateStatus,headRefName,headRefOid,statusCheckRollup"],
    ghRepo,
  );
  const snap = JSON.parse(raw);
  const decision = classifyPrAction(snap);
  if (decision.action === "skip") {
    if (snap.state !== "OPEN") {
      removeFixQueueEntry(stateDir, prNum);
      if (entry.watchFile) {
        const doneDir = join(stateDir, "ci-done");
        mkdirSync(doneDir, { recursive: true });
        renameSync(entry.watchFile, join(doneDir, `${prNum}.json`));
      }
    }
    return { pr: prNum, ...decision };
  }
  if (decision.action === "update-branch") {
    try {
      await runGh(["pr", "update-branch", String(prNum)], ghRepo);
    } catch {}
    return { pr: prNum, ...decision };
  }
  if (decision.action === "queue-fix") {
    const fixDir = join(stateDir, "ci-fix-queue");
    mkdirSync(fixDir, { recursive: true });
    writeFileSync(
      join(fixDir, `${prNum}.json`),
      `${JSON.stringify({ pr: prNum, issue: entry.issue || null, branch: snap.headRefName, decision, worktree: entry.worktree || null, updatedAt: new Date().toISOString() }, null, 2)}\n`,
      "utf8",
    );
    return { pr: prNum, ...decision };
  }
  if (decision.action === "merge") {
    const sha = snap.headRefOid;
    await runGh(["pr", "merge", String(prNum), "--squash", "--match-head-commit", sha, "--delete-branch"], ghRepo);
    const linked = new Set();
    if (entry.issue) linked.add(Number(entry.issue));
    for (const m of String(snap.body || "").matchAll(/(?:Closes|Fixes|Resolves)\s+#(\d+)/gi)) {
      linked.add(Number(m[1]));
    }
    for (const issueId of linked) {
      try {
        const st = JSON.parse(await runGh(["issue", "view", String(issueId), "--json", "state"], ghRepo));
        if (st.state === "OPEN") {
          await runGh(["issue", "close", String(issueId), "-c", `Closed by #${prNum}.`], ghRepo);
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
    return { pr: prNum, action: "merged", sha };
  }
  return { pr: prNum, ...decision };
}

export async function runMergeQueueOnce({
  repoRoot = process.cwd(),
  includeOpen = false,
  workers = 6,
  ghRepo = process.env.GH_REPO || "416rehman/Guardrails",
  env = process.env,
} = {}) {
  const stateDir = resolveAuditStateDir(env);
  const watchDir = join(stateDir, "ci-watch");
  mkdirSync(watchDir, { recursive: true });
  const tasksByPr = new Map();

  for (const name of readdirSync(watchDir)) {
    if (!name.endsWith(".json")) continue;
    const watchFile = join(watchDir, name);
    try {
      const rec = JSON.parse(readFileSync(watchFile, "utf8"));
      if (rec?.pr) tasksByPr.set(Number(rec.pr), { ...rec, watchFile });
    } catch {}
  }

  if (includeOpen) {
    try {
      const open = JSON.parse(await runGh(["pr", "list", "--state", "open", "--limit", "50", "--json", "number,isDraft"], ghRepo));
      for (const item of open) {
        if (!item.isDraft && !tasksByPr.has(Number(item.number))) {
          tasksByPr.set(Number(item.number), { pr: Number(item.number) });
        }
      }
    } catch {}
  }

  const queue = [...tasksByPr.values()];
  const results = [];
  let cursor = 0;
  async function worker() {
    while (cursor < queue.length) {
      const item = queue[cursor];
      cursor += 1;
      try {
        results.push(await processPrEntry(item, { stateDir, repoRoot, ghRepo }));
      } catch (err) {
        results.push({ pr: item.pr, action: "error", error: err?.message || String(err) });
      }
    }
  }
  const nWorkers = Math.max(1, Math.min(workers, queue.length || 1));
  await Promise.all(Array.from({ length: nWorkers }, () => worker()));

  if (results.some((r) => r.action === "merged")) {
    try {
      fetchLatestMain(repoRoot, { force: true, env });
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
