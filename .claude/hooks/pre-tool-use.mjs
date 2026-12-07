// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// One Claude Code PreToolUse process for shell commands: parses the command once and runs
// the branch and PR rules (docs-check), structure rules (structure-check), the screenshot
// ban (screenshot-ban), the unbounded wait-loop rule (wait-loop-check), and the 3-round
// review gate (review-check). Each check keeps its own failure mode: docs, structure,
// wait-loop and review-check fail open, the screenshot ban fails closed.
import { readFileSync, realpathSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { resolveCommandPlan } from "./command-cwd.mjs";
import { evaluateEngineeringPayload, evaluateHookCommand } from "./docs-check.mjs";
import { evaluateReviewCommand } from "./review-check.mjs";
import { checkCommandPlanScreenshots } from "./screenshot-ban.mjs";
import { printableText } from "./security-audit-git.mjs";
import { evaluateStructurePayload } from "./structure-check.mjs";
import { evaluateWaitLoop } from "./wait-loop-check.mjs";

function payloadCwd(payload) {
  return typeof payload?.cwd === "string" && payload.cwd.trim() ? payload.cwd.trim() : process.cwd();
}

function runCheck(name, failClosed, check, notes) {
  try {
    return check();
  } catch (error) {
    const msg = printableText(error instanceof Error ? error.message : String(error), 160);
    if (failClosed) return [`${name} failed closed: ${msg}`];
    notes.push(`${name} skipped: ${msg}`);
    return [];
  }
}

export function evaluateShellPayload(payload) {
  const command = payload?.tool_input?.command;
  if (command === undefined) return { findings: ["visual-audit: missing command field in command-execution PreToolUse payload."], notes: [] };
  if (typeof command !== "string") return { findings: ["visual-audit: malformed command field in PreToolUse payload."], notes: [] };
  if (!command) return { findings: [], notes: [] };
  const cwd = payloadCwd(payload);
  const notes = [];
  const plan = runCheck("command parse", true, () => resolveCommandPlan(command, cwd, payload), notes);
  if (!plan || Array.isArray(plan)) return { findings: plan ?? [], notes };
  const findings = [
    ...plan.errors,
    ...runCheck("docs-check", false, () => [
      ...evaluateHookCommand(command, cwd, { commandPlan: plan, payload }),
      ...evaluateEngineeringPayload(payload, cwd, { commandPlan: plan }),
    ], notes),
    ...runCheck("structure-check", false, () => evaluateStructurePayload(payload, cwd), notes),
    ...runCheck("visual-audit", true, () => checkCommandPlanScreenshots(plan), notes),
    ...runCheck("wait-loop", false, () => evaluateWaitLoop(command), notes),
    ...runCheck("review-check", false, () => evaluateReviewCommand(command, cwd, { commandPlan: plan }), notes),
  ];
  return { findings: [...new Set(findings)], notes };
}

function isMainModule() {
  if (!process.argv[1]) return false;
  const canonical = (p) => {
    let out;
    try {
      out = realpathSync(p);
    } catch {
      out = resolve(p);
    }
    return process.platform === "win32" ? out.toLowerCase() : out;
  };
  return canonical(process.argv[1]) === canonical(fileURLToPath(import.meta.url));
}

if (isMainModule()) {
  let payload;
  try {
    payload = JSON.parse(readFileSync(0, "utf8"));
  } catch (error) {
    process.stderr.write(`pre-tool-use failed closed: ${printableText(String(error?.message ?? error), 160)}\n`);
    process.exit(2);
  }
  const { findings, notes } = evaluateShellPayload(payload);
  if (notes.length > 0) process.stderr.write(`${notes.join("\n")}\n`);
  if (findings.length > 0) {
    process.stderr.write(`${findings.join("\n")}\n`);
    process.exit(2);
  }
}
