// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { gatesFor, handleAntigravity, handleClaude, loadGates, repoRelativePath, skillNameRead } from "./skill-gate.mjs";

const gates = loadGates();
const repo = mkdtempSync(join(tmpdir(), "skill-gate-"));
mkdirSync(join(repo, ".git"));
const session = () => `t${process.hrtime.bigint()}`;

test("maps product and UI paths to their skills and skips tests", () => {
  assert.deepEqual(gatesFor("crates/grdr-core/src/lib.rs", gates).map((g) => g.skill), ["product-quality-engineering"]);
  assert.deepEqual(gatesFor("web/apps/console/src/Page.tsx", gates).map((g) => g.skill), ["product-quality-engineering", "ui-architect", "grdr-interface"]);
  assert.deepEqual(gatesFor("crates/grdr-core/tests/it.rs", gates), []);
  assert.deepEqual(gatesFor(".claude/hooks/x.mjs", gates), []);
  assert.deepEqual(gatesFor("../elsewhere/lib.rs", gates), []);
});

test("resolves paths against the enclosing checkout", () => {
  assert.equal(repoRelativePath(join(repo, "crates", "a", "src", "lib.rs")), "crates/a/src/lib.rs");
  assert.equal(skillNameRead("E:\\r\\.claude\\skills\\ui-architect\\SKILL.md"), "ui-architect");
  assert.equal(skillNameRead("/r/.agents/skills/grdr-interface/SKILL.md"), "grdr-interface");
  assert.equal(skillNameRead("/r/.agents/skills/grdr-interface/README.md"), undefined);
});

test("claude: reminds once per skill, stays quiet after the skill loads", () => {
  const id = session();
  const pre = { hook_event_name: "PreToolUse", session_id: id, tool_input: { file_path: join(repo, "crates/a/src/lib.rs") } };
  assert.match(handleClaude(pre, gates).hookSpecificOutput.additionalContext, /product-quality-engineering/);
  assert.deepEqual(handleClaude(pre, gates), {});
  const id2 = session();
  handleClaude({ hook_event_name: "PostToolUse", tool_name: "Skill", session_id: id2, tool_input: { skill: "product-quality-engineering" } }, gates);
  assert.deepEqual(handleClaude({ ...pre, session_id: id2 }, gates), {});
});

test("antigravity: denies until the skill file is read", () => {
  const id = session();
  const pre = { hookEventName: "PreToolUse", conversationId: id, toolCall: { args: { TargetFile: join(repo, "web/apps/a/Page.tsx") } } };
  assert.equal(handleAntigravity(pre, gates).decision, "deny");
  for (const s of ["product-quality-engineering", "ui-architect", "grdr-interface"]) {
    handleAntigravity({ hookEventName: "PostToolUse", conversationId: id, toolCall: { args: { Path: join(repo, ".claude/skills", s, "SKILL.md") } } }, gates);
  }
  assert.equal(handleAntigravity(pre, gates).decision, "allow");
});
