// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Resolves target working directories and git/gh action plans for PreToolUse hooks.
import { resolve } from "node:path";
import { programPositions } from "./program-positions.mjs";
import { parseToolCommandPlan } from "./security-audit-scan.mjs";

const GIT_OR_GH_RE = /(?:^|[^\w.-])(?:git|gh)(?:\.exe)?(?:$|[^\w-])/i;

// Constructs that can spell git without the literal token: call operators on
// expressions, string joins, escapes inside words, ANSI-C quoting, evaluators,
// nested shells and brace expansion.
const DYNAMIC_PROGRAM_RE = new RegExp([
  /(?:^|[\s;|(])[&.]\s*[($"'{]/.source,
  /["']\s*\+\s*["']/.source,
  /["']["']/.source,
  /\w`\w/.source,
  /(?:^|[\s;&|])\w{1,3}\\\w/.source,
  /\$'/.source,
  /\b(?:ScriptBlock|Invoke-Expression|iex|Invoke-Command|icm)\b/.source,
  /\.Invoke\s*\(/.source,
  /\b(?:start|exec|source)\s+[$(]/.source,
  /\beval\b[^;|&\n]*[$(`]/.source,
  /\b(?:Start-Process|saps)\s+["']?[$(]/.source,
  /\b(?:start|Start-Process|saps)\b[^;|&\n]*\s-F\w*\s*:?\s*["']?[$(]/.source,
  /(?<!\$)\{(?![-\d.,]+\})[^{}\s]*(?:,|\.\.)[^{}\s]*\}/.source,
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
  const positions = programPositions(command);
  if (positions === "input") {
    return { ...plan, errors: [...plan.errors, "cannot verify the program a wrapper after xargs runs from xargs input"] };
  }
  // A parse error is dropped only when the command provably cannot reach git or
  // gh: no literal git/gh token, no run-time program construct, and a literal
  // program name in every command position.
  const cannotReachGit = !GIT_OR_GH_RE.test(command)
    && !DYNAMIC_PROGRAM_RE.test(command)
    && positions === "literal";
  if (plan.errors.length > 0 && cannotReachGit) {
    return { ...plan, errors: [] };
  }
  return plan;
}

export function resolveCommandCwd(command, fallbackCwd = process.cwd(), opts) {
  const plan = resolveCommandPlan(command, fallbackCwd, opts);
  if (plan.errors.length > 0) return undefined;
  return plan.actions[0]?.targetCwd ?? resolve(fallbackCwd);
}
