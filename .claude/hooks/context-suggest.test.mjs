// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { changedFiles, loadConfig, nearestAgentsFiles, replyFor, suggest } from "./context-suggest.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "../..");
const HOOK = join(HERE, "context-suggest.mjs");
const CONFIG = loadConfig();
const DEFAULT_ENV = {};

function repo(t) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-context-suggest-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const before = "2020-01-01T00:00:00Z";
  const env = { ...process.env, GIT_AUTHOR_DATE: before, GIT_COMMITTER_DATE: before };
  const git = (...args) => execFileSync("git", args, { cwd: dir, stdio: "ignore", env });
  git("init", "-q");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  mkdirSync(join(dir, "web/src"), { recursive: true });
  writeFileSync(join(dir, "AGENTS.md"), "# root\n");
  writeFileSync(join(dir, "web/AGENTS.md"), "# web\n");
  writeFileSync(join(dir, "web/src/old.ts"), "export {};\n");
  git("add", ".");
  git("commit", "-q", "-m", "init");
  return dir;
}

function claudeInput(dir, extra = {}) {
  return { session_id: randomUUID(), cwd: dir, hook_event_name: "Stop", stop_hook_active: false, ...extra };
}

test("each dialect gets the reply shape its agent continues on", () => {
  const { dialects } = CONFIG;
  assert.deepEqual(replyFor(dialects.claude, "m"), { hookSpecificOutput: { hookEventName: "Stop", additionalContext: "m" } });
  assert.deepEqual(replyFor(dialects.codex, "m"), { decision: "block", reason: "m" });
  assert.deepEqual(replyFor(dialects.gemini, "m"), { decision: "deny", reason: "m" });
  assert.deepEqual(replyFor(dialects.antigravity, "m"), { decision: "continue", reason: "m" });
});

test("asks at the first changed turn and names the nearest AGENTS.md", (t) => {
  const dir = repo(t);
  const input = claudeInput(dir);
  const first = suggest(input, "claude", { env: DEFAULT_ENV, files: ["web/src/new.ts", "scripts/x.mjs"] });
  const text = first.hookSpecificOutput.additionalContext;
  assert.match(text, /AGENTS\.md, web\/AGENTS\.md/);
  assert.match(text, /No context updates/);
  assert.deepEqual(suggest(input, "claude", { env: DEFAULT_ENV, files: ["web/src/new.ts"] }), {});
});

test("asks again only after enough new files changed, up to the session cap", (t) => {
  const dir = repo(t);
  const input = claudeInput(dir);
  const opts = (files) => ({ env: DEFAULT_ENV, files });
  const batch = (folder, n) => Array.from({ length: n }, (_, i) => `${folder}/f${i}.ts`);
  let files = ["web/src/a.ts"];
  assert.ok(suggest(input, "claude", opts(files)).hookSpecificOutput);
  files = [...files, ...batch("web/src", CONFIG.rearmAfterNewFiles - 1)];
  assert.deepEqual(suggest(input, "claude", opts(files)), {}, "too few new files to ask again");
  files = [...files, "crates/x/lib.rs"];
  const second = suggest(input, "claude", opts(files)).hookSpecificOutput.additionalContext;
  assert.match(second, /AGENTS\.md, web\/AGENTS\.md/, "names the folders of the new files");
  for (let ask = 2; ask < CONFIG.maxAsksPerSession; ask += 1) {
    files = [...files, ...batch(`more${ask}`, CONFIG.rearmAfterNewFiles)];
    assert.ok(suggest(input, "claude", opts(files)).hookSpecificOutput);
  }
  files = [...files, ...batch("last", CONFIG.rearmAfterNewFiles * 2)];
  assert.deepEqual(suggest(input, "claude", opts(files)), {}, "never past the per-session cap");
});

test("stays quiet in headless and SDK runs", (t) => {
  const dir = repo(t);
  for (const entrypoint of ["sdk-cli", "sdk-ts", "sdk-py"]) {
    assert.deepEqual(suggest(claudeInput(dir), "claude", { env: { CLAUDE_CODE_ENTRYPOINT: entrypoint }, files: ["a"] }), {});
  }
  assert.ok(suggest(claudeInput(dir), "claude", { env: { CLAUDE_CODE_ENTRYPOINT: "cli" }, files: ["a"] }).hookSpecificOutput);
});

test("never continues a turn that a stop hook already continued", (t) => {
  const dir = repo(t);
  assert.deepEqual(suggest(claudeInput(dir, { stop_hook_active: true }), "claude", { env: DEFAULT_ENV, files: ["a"] }), {});
  assert.deepEqual(suggest(claudeInput(dir, { stop_hook_active: true }), "codex", { env: DEFAULT_ENV, files: ["a"] }), {});
  assert.deepEqual(suggest(claudeInput(dir, { stop_hook_active: true }), "gemini", { env: DEFAULT_ENV, files: ["a"] }), {});
  const agy = { conversationId: randomUUID(), cwd: dir, continuationActive: true };
  assert.deepEqual(suggest(agy, "antigravity", { env: DEFAULT_ENV, files: ["a"] }), {});
  assert.equal(suggest({ ...agy, continuationActive: false }, "antigravity", { env: DEFAULT_ENV, files: ["a"] }).decision, "continue");
});

test("stays quiet without changes, without a session id, when opted out, or for an unknown dialect", (t) => {
  const dir = repo(t);
  const input = claudeInput(dir);
  assert.deepEqual(suggest(input, "claude", { env: DEFAULT_ENV, files: [] }), {});
  assert.ok(suggest(input, "claude", { env: DEFAULT_ENV, files: ["a"] }).hookSpecificOutput, "a quiet turn does not use up the session's one ask");
  assert.deepEqual(suggest({ cwd: dir }, "claude", { env: DEFAULT_ENV, files: ["a"] }), {});
  assert.deepEqual(suggest(claudeInput(dir), "claude", { env: { [CONFIG.optOutEnv]: "0" }, files: ["a"] }), {});
  assert.deepEqual(suggest(claudeInput(dir), "nobody", { env: DEFAULT_ENV, files: ["a"] }), {});
});

test("counts only files changed since the session started", (t) => {
  const dir = repo(t);
  writeFileSync(join(dir, "web/src/old.ts"), "export const dirty = 1;\n");
  const longAgo = new Date(Date.now() - 3_600_000);
  utimesSync(join(dir, "web/src/old.ts"), longAgo, longAgo);
  const sessionStart = Date.now() - 1000;
  assert.deepEqual(changedFiles(dir, "origin/main", sessionStart), []);
  writeFileSync(join(dir, "web/src/new.ts"), "export {};\n");
  assert.deepEqual(changedFiles(dir, "origin/main", sessionStart), ["web/src/new.ts"]);
  assert.deepEqual(changedFiles(dir, "origin/main", undefined), ["web/src/new.ts", "web/src/old.ts"]);
});

test("nearestAgentsFiles walks up to the closest AGENTS.md", (t) => {
  const dir = repo(t);
  assert.deepEqual(nearestAgentsFiles(["web/src/a/b.ts", "README.md", "crates/x/src/lib.rs"], dir), ["AGENTS.md", "web/AGENTS.md"]);
});

test("the CLI fails open on bad input", () => {
  const run = spawnSync(process.execPath, [HOOK, "--dialect", "codex"], { input: "not json", encoding: "utf8" });
  assert.equal(run.status, 0);
  assert.equal(run.stdout, "{}");
});

test("every agent registers the hook on its end-of-turn event", () => {
  const read = (rel) => JSON.parse(readFileSync(join(REPO_ROOT, rel), "utf8"));
  const commands = (groups) => (groups ?? []).flatMap((g) => g.hooks ?? []).map((h) => h.command ?? "");
  const claude = commands(read(".claude/settings.json").hooks.Stop);
  assert.ok(claude.some((c) => c.includes("context-suggest.mjs") && c.includes("--dialect claude")));
  const codex = commands(read(".codex/hooks.json").hooks.Stop);
  assert.ok(codex.some((c) => c.includes("rev-parse','--show-toplevel") && c.includes("context-suggest.mjs") && c.includes("main('codex')")));
  const gemini = commands(read(".gemini/settings.json").hooks.AfterAgent);
  assert.ok(gemini.some((c) => c.includes("context-suggest.mjs") && c.includes("--dialect gemini")));
  const agy = commands(read(".agents/hooks.json")["grdr-context-suggest"].Stop);
  assert.ok(agy.some((c) => c.includes("context-suggest.mjs") && c.includes("--dialect antigravity")));
});
