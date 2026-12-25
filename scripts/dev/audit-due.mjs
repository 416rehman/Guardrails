// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Plans the next batched wave audit from the merged commits since the audit watermark and flags
// it due once enough commits, or enough trust-core ones, have merged; batch-audit.mjs runs it.

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { parseSimpleToml } from "../toml-parse.mjs";
import { resolveAuditStateDir } from "./dev-roots.mjs";
import { classifyLane } from "./risk-lane.mjs";

export const BUCKETS = ["trust-core-security", "architecture-review", "ui-visual-sweep"];

function gitLines(repoRoot, args) {
  return execFileSync("git", ["-C", resolve(repoRoot), "--no-replace-objects", "-c", "core.fsmonitor=false", ...args], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "ignore"],
  });
}

function readBatchConfig(repoRoot) {
  const tiersPath = resolve(repoRoot, ".claude/risk-tiers.toml");
  const tiers = existsSync(tiersPath) ? parseSimpleToml(readFileSync(tiersPath, "utf8")) : {};
  const cfg = tiers?.batch_audit || {};
  return {
    batchSizeCommits: Number(cfg.batch_size_commits || 20),
    trustCoreBatchMaxCommits: Number(cfg.trust_core_batch_max_commits || 10),
  };
}

export function readWatermark(stateDir) {
  const path = join(stateDir, "batch-audit-watermark.json");
  if (!existsSync(path)) return undefined;
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    return undefined;
  }
}

export function markWatermark({ stateDir, sha, waveId = "", summary = "" }) {
  mkdirSync(stateDir, { recursive: true });
  const record = {
    lastAuditedSha: sha,
    waveId,
    summary,
    updatedAt: new Date().toISOString(),
  };
  writeFileSync(join(stateDir, "batch-audit-watermark.json"), `${JSON.stringify(record, null, 2)}\n`, "utf8");
  const dueFlag = join(stateDir, "batch-audit-due.json");
  if (existsSync(dueFlag)) {
    try {
      unlinkSync(dueFlag);
    } catch {}
  }
  return record;
}

export function collectWavePlan({ repoRoot, sinceSha, toRef = "HEAD", force = false, env = process.env }) {
  const root = resolve(repoRoot);
  const stateDir = resolveAuditStateDir(env);
  const cfg = readBatchConfig(root);
  const watermark = readWatermark(stateDir);
  let effectiveSince = sinceSha || watermark?.lastAuditedSha || "";
  if (effectiveSince) {
    try {
      gitLines(root, ["rev-parse", "--verify", effectiveSince]);
    } catch {
      effectiveSince = "";
    }
  }
  const headSha = gitLines(root, ["rev-parse", toRef]).trim();
  const rangeArgs = effectiveSince
    ? ["log", "--no-merges", "--format=%H\t%s", `${effectiveSince}..${toRef}`]
    : ["log", "--no-merges", "-n", String(cfg.batchSizeCommits), "--format=%H\t%s", toRef];
  const rawCommits = gitLines(root, rangeArgs).split(/\r?\n/).filter(Boolean);

  const buckets = {
    "trust-core-security": { commits: [], files: new Set() },
    "architecture-review": { commits: [], files: new Set() },
    "ui-visual-sweep": { commits: [], files: new Set() },
  };
  const allCommits = [];
  for (const row of rawCommits) {
    const [sha, ...subjectParts] = row.split("\t");
    const subject = subjectParts.join("\t");
    const changed = gitLines(root, ["diff-tree", "--root", "--no-commit-id", "--name-only", "-r", "--no-renames", sha])
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    const info = classifyLane(changed, { cwd: root });
    allCommits.push({ sha, subject, bucket: info.batchAuditBucket, files: info.changedFiles });
    for (const f of [...info.trustCoreFiles, ...info.highFiles]) {
      buckets["trust-core-security"].files.add(f);
    }
    if (info.trustCoreFiles.length > 0 || info.highFiles.length > 0) {
      buckets["trust-core-security"].commits.push({ sha, subject });
    }
    const medUi = info.uiFiles.filter((f) => !info.trustCoreFiles.includes(f) && !info.highFiles.includes(f));
    if (medUi.length > 0) {
      buckets["ui-visual-sweep"].commits.push({ sha, subject });
      for (const f of medUi) buckets["ui-visual-sweep"].files.add(f);
    }
    const medArch = info.changedFiles.filter(
      (f) => !info.trustCoreFiles.includes(f) && !info.highFiles.includes(f) && !info.uiFiles.includes(f) && info.batchAuditBucket === "architecture-review",
    );
    if (medArch.length > 0) {
      buckets["architecture-review"].commits.push({ sha, subject });
      for (const f of medArch) buckets["architecture-review"].files.add(f);
    }
  }

  const formattedBuckets = {};
  for (const name of BUCKETS) {
    formattedBuckets[name] = {
      commits: buckets[name].commits,
      files: [...buckets[name].files].sort(),
    };
  }
  const trustCoreCommits = formattedBuckets["trust-core-security"].commits.length;
  const due = Boolean(
    force ||
      (allCommits.length > 0 &&
        (allCommits.length >= cfg.batchSizeCommits || trustCoreCommits >= cfg.trustCoreBatchMaxCommits)),
  );
  const waveId = `wave-${new Date().toISOString().replace(/[:.]/g, "-")}-${headSha.slice(0, 8)}`;
  return {
    waveId,
    sinceSha: effectiveSince || null,
    headSha,
    toRef,
    totalCommits: allCommits.length,
    trustCoreCommits,
    due,
    threshold: cfg,
    commits: allCommits,
    buckets: formattedBuckets,
  };
}

export function checkBatchAuditDue({ repoRoot, stateDir, toRef = "HEAD", env = process.env }) {
  const plan = collectWavePlan({ repoRoot, toRef, env });
  if (!plan.due) return { due: false, totalCommits: plan.totalCommits, trustCoreCommits: plan.trustCoreCommits };
  const targetDir = stateDir || resolveAuditStateDir(env);
  mkdirSync(targetDir, { recursive: true });
  const summary = {
    due: true,
    waveId: plan.waveId,
    headSha: plan.headSha,
    totalCommits: plan.totalCommits,
    trustCoreCommits: plan.trustCoreCommits,
    flaggedAt: new Date().toISOString(),
  };
  writeFileSync(join(targetDir, "batch-audit-due.json"), `${JSON.stringify(summary, null, 2)}\n`, "utf8");
  return summary;
}