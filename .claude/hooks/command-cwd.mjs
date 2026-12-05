// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Resolves target working directories and git/gh action plans for PreToolUse hooks.
import { resolve } from "node:path";
import { parseToolCommandPlan } from "./security-audit-scan.mjs";

const GIT_OR_GH_RE = /(?:^|[^\w.-])(?:git|gh)(?:\.exe)?(?:$|[^\w-])/i;

// Constructs that can spell git without the literal token: call operators on
// expressions, string joins, escapes inside words, ANSI-C quoting, evaluators
// and nested shells.
const DYNAMIC_PROGRAM_RE = new RegExp([
  /(?:^|[\s;|(])[&.]\s*[($"'{]/.source,
  /["']\s*\+\s*["']/.source,
  /["']["']/.source,
  /\w`\w/.source,
  /(?:^|[\s;&|])\w{1,3}\\\w/.source,
  /\$'/.source,
  /\b(?:ScriptBlock|Invoke-Expression|iex|Invoke-Command|icm)\b/.source,
  /\.Invoke\s*\(/.source,
  /\b(?:start|Start-Process|saps|eval|exec|source)\s+[$(]/.source,
  /\b(?:ba|da|z|k|fi)?sh(?:\.exe)?\s+-\w*c/.source,
  /\b(?:pwsh|powershell)(?:\.exe)?\b[^;|&]*\s-(?:c|Command|e|EncodedCommand)\b/.source,
  /\bcmd(?:\.exe)?\s+\/[ck]/.source,
].join("|"), "i");

export function actionGitContext(action) {
  if (!action?.gitDir) return undefined;
  return action.hasExplicitWorkTree
    ? { gitDir: action.gitDir, workTree: action.targetCwd }
    : { gitDir: action.gitDir };
}

export function inferHookDialect(payload) {
  const claudeName = payload?.tool_name;
  if (claudeName === "PowerShell") return "powershell";
  if (claudeName === "Bash") return "bash";
  if (payload?.toolCall?.name === "run_command") {
    return process.platform === "win32" ? "powershell" : "bash";
  }
  return undefined;
}

export function resolveCommandPlan(command, cwd = process.cwd(), payloadOrOpts) {
  if (typeof command !== "string" || !command.trim()) {
    return { actions: [], errors: [] };
  }
  const dialect = typeof payloadOrOpts?.dialect === "string"
    ? payloadOrOpts.dialect
    : inferHookDialect(payloadOrOpts);
  const plan = parseToolCommandPlan(command, cwd, {
    includePushMerge: true,
    ignoreMutationOnCwdOnly: true,
    dialect,
  });
  // A command that cannot reach git or gh needs no exact parse; the installed
  // git hooks still gate commits made any other way.
  if (plan.errors.length > 0 && !GIT_OR_GH_RE.test(command) && !DYNAMIC_PROGRAM_RE.test(command)) {
    return { ...plan, errors: [] };
  }
  return plan;
}

export function resolveCommandCwd(command, fallbackCwd = process.cwd(), opts) {
  const plan = resolveCommandPlan(command, fallbackCwd, opts);
  if (plan.errors.length > 0) return undefined;
  return plan.actions[0]?.targetCwd ?? resolve(fallbackCwd);
}
