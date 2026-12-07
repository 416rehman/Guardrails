// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Massively batched asynchronous wave auditor across merged commits by risk bucket.

import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { parseSimpleToml } from "../toml-parse.mjs";
import { classifyLane } from "./risk-lane.mjs";

const BUCKETS = ["trust-core-security", "architecture-review", "ui-visual-sweep"];
const DIFF_CHUNK_SIZE = 80;

export function resolveAuditStateDir(env = process.env) {
  if (env.GRDR_SHIP_STATE_DIR && env.GRDR_SHIP_STATE_DIR.trim()) return resolve(env.GRDR_SHIP_STATE_DIR.trim());
  return resolve(homedir(), ".cache", "guardrails-state");
}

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

export function writeWaveManifest(plan, { repoRoot, stateDir }) {
  const waveDir = join(stateDir, "batch-audit", plan.waveId);
  mkdirSync(waveDir, { recursive: true });
  writeFileSync(join(waveDir, "manifest.json"), `${JSON.stringify(plan, null, 2)}\n`, "utf8");

  for (const bucketName of BUCKETS) {
    const bucket = plan.buckets[bucketName];
    if (!bucket || bucket.files.length === 0) continue;
    const diffRange = plan.sinceSha ? `${plan.sinceSha}..${plan.headSha}` : `${plan.headSha}~${Math.max(1, plan.totalCommits)}..${plan.headSha}`;
    let diffText = "";
    try {
      const chunks = [];
      for (let i = 0; i < bucket.files.length; i += DIFF_CHUNK_SIZE) {
        const slice = bucket.files.slice(i, i + DIFF_CHUNK_SIZE);
        const part = execFileSync(
          "git",
          ["-C", resolve(repoRoot), "--no-replace-objects", "diff", "--no-renames", diffRange, "--", ...slice],
          { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 },
        );
        if (part) chunks.push(part);
      }
      diffText = chunks.join("");
    } catch {
      diffText = "";
    }
    writeFileSync(join(waveDir, `${bucketName}.diff`), diffText, "utf8");
    const prompt = [
      `Batched wave audit bucket: ${bucketName} (wave ${plan.waveId}).`,
      `Commits covered (${bucket.commits.length}):`,
      ...bucket.commits.slice(0, 30).map((c) => `- ${c.sha.slice(0, 10)} ${c.subject}`),
      `Files (${bucket.files.length}): ${bucket.files.join(", ")}`,
      `Diff file: ${join(waveDir, `${bucketName}.diff`)}`,
      `Rules: single-pass review ONLY, report blocker or major issues ONLY with exact file:line evidence.`,
      `Group similar bugs or pattern defects across the wave diff into one finding listing every matching file:line.`,
      `D-62: put any suspected security vulnerability ONLY in privateSecurity, never on GitHub.`,
      `Return valid JSON: {"verdict":"pass|fail","blockingIssues":[],"privateSecurity":[],"followUpIssues":[]}.`,
    ].join("\n");
    writeFileSync(join(waveDir, `${bucketName}.prompt.md`), `${prompt}\n`, "utf8");
  }
  return waveDir;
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

function findCodexBinary() {
  try {
    const cmd = process.platform === "win32" ? "where" : "which";
    const lines = execFileSync(cmd, ["codex"], { encoding: "utf8" })
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!lines.length) return null;
    if (process.platform === "win32") {
      const exe = lines.find((l) => /\.exe$/i.test(l));
      if (exe) return { bin: exe, prefixArgs: [] };
      for (const candidate of lines) {
        const codexJs = join(dirname(candidate), "node_modules", "@openai", "codex", "bin", "codex.js");
        if (existsSync(codexJs)) return { bin: process.execPath, prefixArgs: [codexJs] };
      }
      return null;
    }
    return { bin: lines[0], prefixArgs: [] };
  } catch {
    return null;
  }
}

function spawnCodexStdin(codex, args, promptText, cwd, env, timeoutMs = 900_000) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(codex.bin, [...codex.prefixArgs, ...args], {
      cwd,
      env,
      stdio: ["pipe", "pipe", "pipe"],
      shell: false,
    });
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill();
      rejectPromise(new Error("codex batch audit timed out"));
    }, timeoutMs);
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      rejectPromise(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (code === 0) resolvePromise();
      else rejectPromise(new Error(`codex exited ${code}: ${stderr.slice(0, 400)}`));
    });
    child.stdin.end(promptText);
  });
}

export async function runCodexWave({ repoRoot, sinceSha, toRef = "HEAD", force = false, env = process.env }) {
  const stateDir = resolveAuditStateDir(env);
  const plan = collectWavePlan({ repoRoot, sinceSha, toRef, force, env });
  if (!plan.due) return { skipped: true, reason: "below-threshold", plan };
  const waveDir = writeWaveManifest(plan, { repoRoot, stateDir });
  const codex = findCodexBinary();
  if (!codex) {
    return { skipped: true, reason: "codex-not-found", waveDir, plan };
  }

  const jobs = BUCKETS.filter((b) => plan.buckets[b].files.length > 0).map(async (bucketName) => {
    const promptText = readFileSync(join(waveDir, `${bucketName}.prompt.md`), "utf8");
    const outFile = join(waveDir, `${bucketName}.result.json`);
    const effort = bucketName === "trust-core-security" ? "high" : "medium";
    const args = [
      "exec",
      "-m", "gpt-6.2-sol",
      "--dangerously-bypass-approvals-and-sandbox",
      "--ephemeral",
      "-c", "features.hooks=false",
      "-c", "notify=[]",
      "-c", `model_reasoning_effort="${effort}"`,
      "-c", "mcp_servers.node_repl.enabled=false",
      "-c", "mcp_servers.unreal-mcp.enabled=false",
      "-c", "mcp_servers.monolith.enabled=false",
      "-c", "mcp_servers.blender.enabled=false",
      "-C", resolve(repoRoot),
      "-o", outFile,
      "-",
    ];
    await spawnCodexStdin(codex, args, promptText, resolve(repoRoot), { ...env, GH_PROMPT_DISABLED: "1", GRDR_CONTEXT_SUGGEST: "0" });
    const raw = existsSync(outFile) ? readFileSync(outFile, "utf8") : "{}";
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      const m = raw.match(/\{[\s\S]*\}/);
      parsed = m ? JSON.parse(m[0]) : { raw };
    }
    return [bucketName, parsed];
  });

  const entries = await Promise.all(jobs);
  const report = { waveId: plan.waveId, headSha: plan.headSha, buckets: Object.fromEntries(entries) };
  writeFileSync(join(waveDir, "report.json"), `${JSON.stringify(report, null, 2)}\n`, "utf8");
  markWatermark({ stateDir, sha: plan.headSha, waveId: plan.waveId, summary: `batched wave (${plan.totalCommits} commits)` });
  return { skipped: false, waveDir, report };
}

function getFlag(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < argv.length) return argv[idx + 1];
  const pref = argv.find((a) => a.startsWith(`${flag}=`));
  return pref ? pref.slice(flag.length + 1) : fallback;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const [sub, ...rest] = process.argv.slice(2);
  const repoRoot = resolve(getFlag(rest, "--cwd", process.cwd()));
  const stateDir = resolveAuditStateDir();
  if (sub === "plan") {
    const plan = collectWavePlan({
      repoRoot,
      sinceSha: getFlag(rest, "--since", ""),
      toRef: getFlag(rest, "--to", "HEAD"),
      force: rest.includes("--force"),
    });
    const waveDir = rest.includes("--write") ? writeWaveManifest(plan, { repoRoot, stateDir }) : undefined;
    console.log(JSON.stringify({ ...plan, waveDir }, null, 2));
  } else if (sub === "run-codex") {
    const res = await runCodexWave({
      repoRoot,
      sinceSha: getFlag(rest, "--since", ""),
      toRef: getFlag(rest, "--to", "HEAD"),
      force: rest.includes("--force"),
    });
    console.log(JSON.stringify(res, null, 2));
  } else if (sub === "mark") {
    const sha = getFlag(rest, "--sha", "");
    if (!sha) {
      console.error("Usage: batch-audit.mjs mark --sha <sha> [--wave <id>] [--summary <text>]");
      process.exit(2);
    }
    console.log(JSON.stringify(markWatermark({ stateDir, sha, waveId: getFlag(rest, "--wave", ""), summary: getFlag(rest, "--summary", "") }), null, 2));
  } else if (sub === "due") {
    console.log(JSON.stringify(checkBatchAuditDue({ repoRoot, stateDir }), null, 2));
  } else {
    console.error("Usage: batch-audit.mjs <plan|run-codex|mark|due> [options]");
    process.exit(2);
  }
}
