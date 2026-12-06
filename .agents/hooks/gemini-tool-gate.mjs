// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Gemini CLI BeforeTool and AfterTool hook. Maps the Gemini payload onto the Claude Code shape
// (gemini-tools.json) and runs the same checks Claude Code runs: the shell rules of
// pre-tool-use.mjs (fail closed), the structure and 3-round review rules on file writes, and
// the skill gate (fail open). Gemini has no additional-context reply, so a skill reminder refuses the first edit once.
import { readFileSync, realpathSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateShellPayload } from "../../.claude/hooks/pre-tool-use.mjs";
import { evaluateReviewEditPayload } from "../../.claude/hooks/review-check.mjs";
import { printableText } from "../../.claude/hooks/security-audit-git.mjs";
import { handleClaude, loadGates } from "../../.claude/hooks/skill-gate.mjs";
import { evaluateStructurePayload } from "../../.claude/hooks/structure-check.mjs";

const MAP_PATH = join(dirname(fileURLToPath(import.meta.url)), "gemini-tools.json");
const ALLOW = {};

export function loadToolMap(text = readFileSync(MAP_PATH, "utf8")) {
  return JSON.parse(text);
}

export function toClaudePayload(payload, map = loadToolMap()) {
  const tool = map.tools[payload?.tool_name];
  if (!tool) return undefined;
  const input = { ...(payload.tool_input ?? {}) };
  for (const [from, to] of Object.entries(tool.fields ?? {})) {
    if (from in input) input[to] = input[from];
  }
  const baseCwd = typeof payload.cwd === "string" && payload.cwd ? payload.cwd : process.cwd();
  const moved = tool.cwdField ? input[tool.cwdField] : undefined;
  return {
    session_id: payload.session_id,
    hook_event_name: map.events[payload.hook_event_name] ?? payload.hook_event_name,
    tool_name: tool.as,
    tool_input: input,
    cwd: typeof moved === "string" && moved ? resolve(baseCwd, moved) : baseCwd,
  };
}

function deny(lines) {
  return { decision: "deny", reason: lines.join("\n") };
}

function skillReply(claude) {
  try {
    const context = handleClaude(claude, loadGates()).hookSpecificOutput?.additionalContext;
    return context ? deny([context]) : ALLOW;
  } catch {
    return ALLOW;
  }
}

export function handleGeminiPayload(payload, map = loadToolMap()) {
  const claude = toClaudePayload(payload, map);
  if (!claude) return ALLOW;
  if (claude.hook_event_name === "PostToolUse") return skillReply(claude);
  if (claude.tool_name === "Bash") {
    const { findings } = evaluateShellPayload(claude);
    return findings.length > 0 ? deny(findings) : ALLOW;
  }
  if (claude.tool_name === "Write" || claude.tool_name === "Edit") {
    const findings = [];
    try {
      findings.push(...evaluateStructurePayload(claude, claude.cwd));
    } catch {
      // Structure check fails open in Gemini edit hooks.
    }
    try {
      findings.push(...evaluateReviewEditPayload(claude, claude.cwd));
    } catch {
      // Review reconsider gate fails open on unreadable state.
    }
    return findings.length > 0 ? deny(findings) : skillReply(claude);
  }
  return ALLOW;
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
  let reply;
  try {
    reply = handleGeminiPayload(JSON.parse(readFileSync(0, "utf8")));
  } catch (error) {
    reply = deny([`gemini-tool-gate failed closed: ${printableText(error instanceof Error ? error.message : String(error), 160)}`]);
  }
  process.stdout.write(JSON.stringify(reply));
}
