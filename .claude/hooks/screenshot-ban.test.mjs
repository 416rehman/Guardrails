// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Tests for .claude/hooks/screenshot-ban.mjs and .claude/settings.json PreToolUse enforcement.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  checkNoCommittedScreenshots,
  evaluateScreenshotBanPayload,
  findCommittedScreenshots,
} from "./screenshot-ban.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, "..", "..");
const HOOK_SCRIPT = join(HERE, "screenshot-ban.mjs");

function initTempRepo(t) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-shotban-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => spawnSync("git", args, { cwd: dir, encoding: "utf8" });
  git("init", "-b", "main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  writeFileSync(join(dir, "README.md"), "# Test\n", "utf8");
  git("add", "README.md");
  git("commit", "-m", "chore: init");
  git("switch", "-c", "fix/test-shot-ban");
  return { dir, git };
}

test(".claude/settings.json runs the screenshot ban on every Bash|PowerShell PreToolUse", () => {
  const settings = JSON.parse(readFileSync(join(REPO_ROOT, ".claude/settings.json"), "utf8"));
  const bashMatcher = settings.hooks?.PreToolUse?.find((entry) => entry.matcher === "Bash|PowerShell");
  assert.ok(bashMatcher, "expected Bash|PowerShell PreToolUse matcher");
  assert.ok(
    bashMatcher.hooks?.some((h) => h.type === "command" && h.command.includes("pre-tool-use.mjs")),
    "expected the combined pre-tool-use.mjs in Bash|PowerShell hooks",
  );
  const combined = readFileSync(join(HERE, "pre-tool-use.mjs"), "utf8");
  assert.match(combined, /from "\.\/screenshot-ban\.mjs"/, "expected pre-tool-use.mjs to run the screenshot ban");
});

test("findCommittedScreenshots matches web, desktop, root, and nested __screenshots__ paths", () => {
  assert.deepEqual(
    findCommittedScreenshots([
      "web/screenshots/home.png",
      "desktop\\screenshots\\tray.png",
      "./__screenshots__/root.png",
      "web/apps/console/__screenshots__/view.png",
      "web/apps/console/public/icon.png",
      "docs/design/diagram.png",
    ]),
    [
      "web/screenshots/home.png",
      "desktop/screenshots/tray.png",
      "__screenshots__/root.png",
      "web/apps/console/__screenshots__/view.png",
    ],
  );
});

test("Claude Code Bash and PowerShell PreToolUse CLI blocks direct git commit with staged screenshots", (t) => {
  const shotPaths = [
    "web/screenshots/shot.png",
    "desktop/screenshots/shot.png",
    "__screenshots__/shot.png",
    "web/apps/console/__screenshots__/shot.png",
  ];
  for (const relPath of shotPaths) {
    for (const toolName of ["Bash", "PowerShell"]) {
      const { dir, git } = initTempRepo(t);
      mkdirSync(dirname(join(dir, relPath)), { recursive: true });
      writeFileSync(join(dir, relPath), "png", "utf8");
      git("add", "-f", relPath);

      const payload = JSON.stringify({
        tool_name: toolName,
        tool_input: { command: 'git commit -m "chore(ui): add shot"' },
        cwd: dir,
      });
      const res = spawnSync(process.execPath, [HOOK_SCRIPT], { input: payload, encoding: "utf8" });
      assert.equal(res.status, 2, `${toolName} should block ${relPath}`);
      assert.match(res.stderr, /screenshots must not be committed/);
      assert.ok(res.stderr.includes(relPath), `stderr should cite ${relPath}`);
    }
  }
});

test("blocks git -C, cd && git commit, and chained git add with screenshot paths", (t) => {
  const { dir, git } = initTempRepo(t);
  mkdirSync(join(dir, "web/apps/console/__screenshots__"), { recursive: true });
  writeFileSync(join(dir, "web/apps/console/__screenshots__/panel.png"), "png", "utf8");
  git("add", "-f", "web/apps/console/__screenshots__/panel.png");

  const viaDashC = spawnSync(process.execPath, [HOOK_SCRIPT], {
    input: JSON.stringify({
      tool_name: "Bash",
      tool_input: { command: `git -C "${dir}" commit -m "chore(ui): test"` },
      cwd: tmpdir(),
    }),
    encoding: "utf8",
  });
  assert.equal(viaDashC.status, 2);
  assert.match(viaDashC.stderr, /screenshots must not be committed/);

  const viaCd = checkNoCommittedScreenshots(`cd "${dir}" && git commit -m "chore(ui): test"`, tmpdir());
  assert.equal(viaCd.length, 1);
  assert.match(viaCd[0], /screenshots must not be committed/);

  const cleanRepo = initTempRepo(t);
  const viaChainedAdd = checkNoCommittedScreenshots(
    'git add -f web/screenshots/chained.png && git commit -m "chore(ui): add"',
    cleanRepo.dir,
  );
  assert.equal(viaChainedAdd.length, 1);
  assert.match(viaChainedAdd[0], /web\/screenshots\/chained\.png/);
});

test("allows non-screenshot commits, non-commit commands, and non-command tools", (t) => {
  const { dir, git } = initTempRepo(t);
  mkdirSync(join(dir, "web/apps/console/public"), { recursive: true });
  writeFileSync(join(dir, "web/apps/console/public/icon.png"), "png", "utf8");
  git("add", "web/apps/console/public/icon.png");

  const okCommit = spawnSync(process.execPath, [HOOK_SCRIPT], {
    input: JSON.stringify({
      tool_name: "Bash",
      tool_input: { command: 'git commit -m "chore(ui): mention web/screenshots/ safely"' },
      cwd: dir,
    }),
    encoding: "utf8",
  });
  assert.equal(okCommit.status, 0, okCommit.stderr);

  const okCargo = spawnSync(process.execPath, [HOOK_SCRIPT], {
    input: JSON.stringify({
      tool_name: "Bash",
      tool_input: { command: "cargo test --workspace" },
      cwd: dir,
    }),
    encoding: "utf8",
  });
  assert.equal(okCargo.status, 0, okCargo.stderr);

  assert.deepEqual(evaluateScreenshotBanPayload({ tool_name: "Read", tool_input: { file_path: "README.md" } }, dir), []);
});

test("fails closed on malformed JSON or missing Bash command", () => {
  const badJson = spawnSync(process.execPath, [HOOK_SCRIPT], { input: "{bad", encoding: "utf8" });
  assert.equal(badJson.status, 2);
  assert.match(badJson.stderr, /failed closed/);

  const missingCmd = spawnSync(process.execPath, [HOOK_SCRIPT], {
    input: JSON.stringify({ tool_name: "Bash", tool_input: {} }),
    encoding: "utf8",
  });
  assert.equal(missingCmd.status, 2);
  assert.match(missingCmd.stderr, /missing command field/);
});
