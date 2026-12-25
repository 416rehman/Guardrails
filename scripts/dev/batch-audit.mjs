// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Massively batched asynchronous wave auditor across merged commits by risk bucket.

import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { BUCKETS, checkBatchAuditDue, collectWavePlan, markWatermark } from "./audit-due.mjs";
import { resolveAuditStateDir } from "./dev-roots.mjs";

const DIFF_CHUNK_SIZE = 80;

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
