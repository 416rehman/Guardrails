// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Shared deterministic ban against staging or committing screenshots under web/screenshots/,
// desktop/screenshots/, or **/__screenshots__/.

import { readFileSync, realpathSync } from "node:fs";
import { relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { resolveCommandPlan } from "./command-cwd.mjs";
import { withCommitScope } from "./commit-scope.mjs";
import { printableText } from "./security-audit-git.mjs";

export const COMMITTED_SCREENSHOT_RE = /^(?:(?:web|desktop)\/screenshots\/|(?:.*\/)?__screenshots__\/)/i;

function normalizePath(filePath) {
  return String(filePath ?? "")
    .replace(/\\/g, "/")
    .replace(/^\.\//, "");
}

export function findCommittedScreenshots(paths) {
  const out = [];
  for (const raw of Array.isArray(paths) ? paths : []) {
    const norm = normalizePath(raw);
    if (norm && COMMITTED_SCREENSHOT_RE.test(norm)) {
      out.push(norm);
    }
  }
  return out;
}

export function formatCommittedScreenshotsError(badPaths) {
  return `visual-audit: screenshots must not be committed to the repository (${badPaths.join(", ")}). Keep them gitignored and attach them to PRs instead.`;
}

export function checkCommandPlanScreenshots(commandPlan) {
  const bad = [];
  const findings = [];
  for (const act of commandPlan?.actions ?? []) {
    if (act.type !== "commit") continue;
    withCommitScope(act, (scope) => {
      if (!scope.ok) {
        if (scope.inRepo !== false) {
          findings.push(`visual-audit: cannot inspect files for git ${scope.subcommand ?? "commit"} (${scope.error}).`);
        }
        return;
      }
      const candidates = scope.files.filter((f) => !scope.deleted.has(f));
      for (const entry of scope.chainedAddPaths ?? []) {
        const resolved = resolve(entry.targetCwd ?? scope.rootDir, entry.path);
        const rel = relative(scope.rootDir, resolved);
        candidates.push(rel && !rel.startsWith("..") ? normalizePath(rel) : normalizePath(entry.path));
      }
      bad.push(...findCommittedScreenshots([...new Set(candidates)]));
    });
  }
  if (bad.length > 0) {
    findings.push(formatCommittedScreenshotsError([...new Set(bad)]));
  }
  return findings;
}

export function checkNoCommittedScreenshots(command, cwd = process.cwd(), payload) {
  if (typeof command !== "string" || !command) return [];
  const plan = resolveCommandPlan(command, cwd, payload);
  return [...plan.errors, ...checkCommandPlanScreenshots(plan)];
}

export function evaluateScreenshotBanPayload(payload, cwd = process.cwd()) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return ["visual-audit: malformed PreToolUse payload; expected JSON object."];
  }
  const rawName = payload.tool_name ?? payload.toolCall?.name;
  const toolName = typeof rawName === "string" ? rawName.trim() : "";
  const command = payload?.tool_input?.command ?? payload?.toolCall?.args?.CommandLine;
  if (command === undefined) {
    if (!toolName || toolName === "Bash" || toolName === "PowerShell" || toolName === "run_command") {
      return ["visual-audit: missing command field in command-execution PreToolUse payload."];
    }
    return [];
  }
  if (typeof command !== "string") {
    return ["visual-audit: malformed command field in PreToolUse payload."];
  }
  if (!command) return [];
  return checkNoCommittedScreenshots(command, cwd, payload);
}

function realModulePath(targetPath) {
  let out;
  try {
    out = realpathSync(targetPath);
  } catch {
    out = resolve(targetPath);
  }
  return process.platform === "win32" ? out.toLowerCase() : out;
}

function isMainModule() {
  return Boolean(process.argv[1]) && realModulePath(process.argv[1]) === realModulePath(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  try {
    const payload = JSON.parse(readFileSync(0, "utf8"));
    const payloadCwd = typeof payload?.cwd === "string" && payload.cwd.trim() ? payload.cwd.trim() : process.cwd();
    const findings = evaluateScreenshotBanPayload(payload, payloadCwd);
    if (findings.length > 0) {
      process.stderr.write(`${findings.join("\n")}\n`);
      process.exit(2);
    }
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    process.stderr.write(`visual-audit failed closed: ${printableText(msg, 160)}\n`);
    process.exit(2);
  }
}
