// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Resolves target working directories and git/gh action plans for PreToolUse hooks.
import { resolve } from "node:path";
import { parseToolCommandPlan } from "./security-audit-scan.mjs";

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
  return parseToolCommandPlan(command, cwd, {
    includePushMerge: true,
    ignoreMutationOnCwdOnly: true,
    dialect,
  });
}

export function resolveCommandCwd(command, fallbackCwd = process.cwd(), opts) {
  const plan = resolveCommandPlan(command, fallbackCwd, opts);
  if (plan.errors.length > 0) return undefined;
  return plan.actions[0]?.targetCwd ?? resolve(fallbackCwd);
}
