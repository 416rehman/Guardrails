// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { checkContext, contextFindings, IMPORT_ONLY, isFolderClaudeFile, isImportOnly, skillPaths, writeContext } from "./agent-context.mjs";

const REPO_ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));

function fakeRepo(t, files) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-agent-context-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  execFileSync("git", ["init", "-q"], { cwd: dir });
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(dir, rel, ".."), { recursive: true });
    writeFileSync(join(dir, rel), text, "utf8");
  }
  return dir;
}

test("skillPaths reads a YAML list, an inline list and a comma string", () => {
  assert.deepEqual(skillPaths('---\nname: a\npaths:\n  - "web/**"\n  - desktop/**\ndescription: x\n---\nbody'), ["web/**", "desktop/**"]);
  assert.deepEqual(skillPaths("---\npaths: [packs/**, contracts/cedar/**]\n---\n"), ["packs/**", "contracts/cedar/**"]);
  assert.deepEqual(skillPaths("---\npaths: bpf/**, platform/**\n---\n"), ["bpf/**", "platform/**"]);
  assert.deepEqual(skillPaths("---\nname: a\n---\npaths:\n  - web/**\n"), []);
});

test("contextFindings requires an import-only CLAUDE.md beside every folder AGENTS.md", () => {
  const texts = {
    "AGENTS.md": "# root",
    "CLAUDE.md": "@AGENTS.md\n\nroot notes",
    "web/AGENTS.md": "# web",
    "crates/x/AGENTS.md": "# x",
    "crates/x/CLAUDE.md": IMPORT_ONLY,
    "desktop/CLAUDE.md": "# desktop rules written in the wrong file",
  };
  const findings = contextFindings(Object.keys(texts), (rel) => texts[rel]);
  assert.equal(findings.length, 3, findings.join("\n"));
  assert.ok(findings.some((f) => f.startsWith("web/CLAUDE.md is missing")));
  assert.ok(findings.some((f) => f.startsWith("desktop/CLAUDE.md must hold only")));
  assert.ok(findings.some((f) => f.includes("desktop/AGENTS.md, which does not exist")));
});

test("contextFindings reports a skill paths glob that matches nothing", () => {
  const texts = {
    ".claude/skills/a/SKILL.md": "---\npaths:\n  - packs/**\n  - nowhere/**\n---\n",
    "packs/base/pack.toml": "",
  };
  const findings = contextFindings(Object.keys(texts), (rel) => texts[rel]);
  assert.deepEqual(findings, ['.claude/skills/a/SKILL.md: paths glob "nowhere/**" matches no file']);
});

test("writeContext adds missing imports and links .agents/skills to .claude/skills", (t) => {
  const dir = fakeRepo(t, {
    "AGENTS.md": "# root\n",
    "web/AGENTS.md": "# web\n",
    ".claude/skills/one/SKILL.md": "---\nname: one\n---\n",
  });
  assert.equal(checkContext(dir).length, 1);
  const { created, skills } = writeContext(dir);
  assert.deepEqual(created, ["web/CLAUDE.md"]);
  assert.equal(skills, "created");
  assert.equal(readFileSync(join(dir, "web/CLAUDE.md"), "utf8"), IMPORT_ONLY);
  assert.equal(realpathSync(join(dir, ".agents/skills")), realpathSync(join(dir, ".claude/skills")));
  assert.equal(writeContext(dir).skills, "linked");
  assert.deepEqual(checkContext(dir), []);
});

test("the repository's own context files are in step", () => {
  assert.deepEqual(checkContext(REPO_ROOT), []);
});

test("only a folder CLAUDE.md is held to the single import", () => {
  assert.equal(isFolderClaudeFile("web/CLAUDE.md"), true);
  assert.equal(isFolderClaudeFile("CLAUDE.md"), false);
  assert.equal(isFolderClaudeFile("web/AGENTS.md"), false);
  assert.equal(isImportOnly("@AGENTS.md\r\n"), true);
  assert.equal(isImportOnly("@AGENTS.md\n@../other.md\n"), false);
  assert.equal(isImportOnly(""), false);
});
