// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Skill gates from skill-gates.json: before the first edit of a matching path in a
// session, Claude Code is told to load the skill and Antigravity is refused until
// it has read the skill. Fails open: a broken gate must never block work.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const GATES_PATH = join(dirname(fileURLToPath(import.meta.url)), "skill-gates.json");
const SKILL_FILE_RE = /(?:^|[\\/])\.(?:claude|agents)[\\/]skills[\\/]([^\\/]+)[\\/]SKILL\.md$/i;
const ALLOW_AGY = JSON.stringify({ decision: "allow" });

// Patterns come from the repository's own skill-gates.json, never from tool input.
function compilePatterns(patterns = []) {
  return patterns.map((p) => new RegExp(p)); // nosemgrep
}

export function loadGates(text = readFileSync(GATES_PATH, "utf8")) {
  return JSON.parse(text).gates.map((gate) => ({
    skill: gate.skill,
    paths: compilePatterns(gate.paths),
    exclude: compilePatterns(gate.exclude),
  }));
}

export function repoRelativePath(filePath, cwd = process.cwd()) {
  let dir = dirname(resolve(cwd, filePath));
  while (!existsSync(join(dir, ".git"))) {
    const parent = dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
  return relative(dir, resolve(cwd, filePath)).replace(/\\/g, "/");
}

export function gatesFor(relPath, gates) {
  if (!relPath || relPath.startsWith("..")) return [];
  return gates.filter((g) => g.paths.some((re) => re.test(relPath)) && !g.exclude.some((re) => re.test(relPath)));
}

export function skillNameRead(filePath) {
  return SKILL_FILE_RE.exec(String(filePath ?? ""))?.[1]?.toLowerCase();
}

function markerFile(agent, sessionId, skill, kind) {
  const safe = `${agent}-${sessionId}-${skill}`.replace(/[^a-zA-Z0-9_-]/g, "_");
  return join(tmpdir(), `grdr-skill-gate-${safe}.${kind}`);
}

function mark(agent, sessionId, skill, kind) {
  try {
    writeFileSync(markerFile(agent, sessionId, skill, kind), "ok\n");
  } catch {
    // Session state is best effort.
  }
}

function has(agent, sessionId, skill, kind) {
  return existsSync(markerFile(agent, sessionId, skill, kind));
}

export function handleClaude(input, gates) {
  const sessionId = input.session_id;
  const toolInput = input.tool_input ?? {};
  if (!sessionId) return {};
  if (input.hook_event_name === "PostToolUse") {
    const invoked = String(toolInput.skill ?? "").toLowerCase().split(":").pop();
    const skill = input.tool_name === "Skill" ? invoked : skillNameRead(toolInput.file_path);
    if (skill) mark("claude", sessionId, skill, "ok");
    return {};
  }
  const relPath = repoRelativePath(String(toolInput.file_path ?? ""), input.cwd);
  const pending = gatesFor(relPath, gates)
    .map((g) => g.skill)
    .filter((skill) => !has("claude", sessionId, skill, "ok") && !has("claude", sessionId, skill, "reminded"));
  if (pending.length === 0) return {};
  for (const skill of pending) mark("claude", sessionId, skill, "reminded");
  const names = pending.join(" and ");
  const files = pending.map((s) => `.claude/skills/${s}/SKILL.md`).join(" and ");
  const context = [
    `${relPath} is covered by the ${names} skill${pending.length > 1 ? "s" : ""}.`,
    `Invoke ${names} (Skill tool, or read ${files}) before this edit and design the change by it;`,
    "skip only if it is already loaded in this session.",
  ].join(" ");
  return { hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: context } };
}

export function handleAntigravity(input, gates) {
  const sessionId = input.conversationId;
  const args = input.toolCall?.args ?? {};
  if (!sessionId) return { decision: "allow" };
  if (input.hookEventName === "PostToolUse") {
    const skill = skillNameRead(args.Path ?? args.AbsolutePath);
    if (skill) mark("agy", sessionId, skill, "ok");
    return {};
  }
  const target = String(args.TargetFile ?? args.Path ?? args.AbsolutePath ?? args.file_path ?? "");
  const relPath = target ? repoRelativePath(target, input.cwd) : undefined;
  const pending = gatesFor(relPath, gates).map((g) => g.skill).filter((skill) => !has("agy", sessionId, skill, "ok"));
  if (pending.length === 0) return { decision: "allow" };
  return {
    decision: "deny",
    reason: `SKILL GATE: ${relPath} is covered by ${pending.map((s) => `.claude/skills/${s}/SKILL.md`).join(" and ")}. Read it before this edit and design the change by it.`,
  };
}

function main() {
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    process.stdout.write(ALLOW_AGY);
    return;
  }
  const gates = loadGates();
  const isClaude = Boolean(input.hook_event_name || input.tool_name);
  process.stdout.write(JSON.stringify(isClaude ? handleClaude(input, gates) : handleAntigravity(input, gates)));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch {
    process.stdout.write(ALLOW_AGY);
  }
}
