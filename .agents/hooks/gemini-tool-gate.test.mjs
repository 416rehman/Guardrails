// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { handleGeminiPayload, toClaudePayload } from "./gemini-tool-gate.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "..", "..");
const HOOK = join(HERE, "gemini-tool-gate.mjs");

const gemini = (event, tool_name, tool_input, session_id = randomUUID()) => ({
  session_id,
  cwd: REPO_ROOT,
  hook_event_name: event,
  tool_name,
  tool_input,
});

test("maps Gemini tools and events onto the Claude Code payload", () => {
  const shell = toClaudePayload(gemini("BeforeTool", "run_shell_command", { command: "ls", dir_path: "crates" }));
  assert.equal(shell.tool_name, "Bash");
  assert.equal(shell.hook_event_name, "PreToolUse");
  assert.equal(shell.cwd, resolve(REPO_ROOT, "crates"));
  const skill = toClaudePayload(gemini("AfterTool", "activate_skill", { name: "ui-architect" }));
  assert.deepEqual([skill.tool_name, skill.hook_event_name, skill.tool_input.skill], ["Skill", "PostToolUse", "ui-architect"]);
  assert.equal(toClaudePayload(gemini("BeforeTool", "glob", { pattern: "*" })), undefined);
});

test("runs the shell rules Claude Code runs", () => {
  assert.deepEqual(handleGeminiPayload(gemini("BeforeTool", "run_shell_command", { command: "ls -la" })), {});
  const push = handleGeminiPayload(gemini("BeforeTool", "run_shell_command", { command: "git push origin HEAD:master" }));
  assert.equal(push.decision, "deny");
  assert.match(push.reason, /direct push to master is refused/);
});

test("runs the structure rules on file writes", () => {
  const content = Array.from({ length: 700 }, (_, i) => `pub const C${i}: u32 = ${i};`).join("\n");
  const write = handleGeminiPayload(gemini("BeforeTool", "write_file", { file_path: "crates/grdr-x/src/big.rs", content }));
  assert.equal(write.decision, "deny");
  assert.match(write.reason, /S1 \(crates\/grdr-x\/src\/big\.rs\)/);
});

test("reminds once to read the gating skill, and not after it was read", () => {
  const session = randomUUID();
  const edit = gemini("BeforeTool", "replace", { file_path: "web/apps/console/src/x.tsx", old_string: "a", new_string: "b" }, session);
  const first = handleGeminiPayload(edit);
  assert.equal(first.decision, "deny");
  assert.match(first.reason, /ui-architect/);
  assert.deepEqual(handleGeminiPayload(edit), {});

  const other = randomUUID();
  const read = gemini("AfterTool", "read_file", { file_path: join(REPO_ROOT, ".claude/skills/product-quality-engineering/SKILL.md") }, other);
  assert.deepEqual(handleGeminiPayload(read), {});
  const crate = gemini("BeforeTool", "write_file", { file_path: "crates/grdr-x/src/lib.rs", content: "" }, other);
  assert.deepEqual(handleGeminiPayload(crate), {});
});

test("the CLI fails closed on bad input", () => {
  const run = spawnSync(process.execPath, [HOOK], { input: "not json", encoding: "utf8" });
  assert.equal(run.status, 0);
  assert.equal(JSON.parse(run.stdout).decision, "deny");
});

test("Gemini CLI registers the gate before and after its tools", () => {
  const hooks = JSON.parse(readFileSync(join(REPO_ROOT, ".gemini/settings.json"), "utf8")).hooks;
  const registered = (event) => (hooks[event] ?? []).filter((g) => (g.hooks ?? []).some((h) => String(h.command).includes("gemini-tool-gate.mjs")));
  // Matchers come from the repository's own .gemini/settings.json.
  const matcher = (g) => new RegExp(`^(?:${g.matcher})$`); // nosemgrep
  const before = registered("BeforeTool").map(matcher);
  for (const tool of ["run_shell_command", "write_file", "replace"]) assert.ok(before.some((re) => re.test(tool)), tool);
  const after = registered("AfterTool").map(matcher);
  for (const tool of ["read_file", "activate_skill"]) assert.ok(after.some((re) => re.test(tool)), tool);
});
