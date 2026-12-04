// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  evaluateVisualAuditFiles,
  evaluateVisualAuditToolPayload,
  recordVisualAudit,
  resolveAuditRecordPath,
} from "./visual-audit-check.mjs";
import "./screenshot-ban.test.mjs";

function makeTempUiRepo(t) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-vaudit-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => spawnSync("git", args, { cwd: dir, encoding: "utf8" });
  git("init", "-b", "main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  mkdirSync(join(dir, "web/apps/console/src"), { recursive: true });
  mkdirSync(join(dir, "web/screenshots"), { recursive: true });
  mkdirSync(join(dir, "desktop/screenshots"), { recursive: true });
  writeFileSync(join(dir, "README.md"), "# Test\n", "utf8");
  git("add", "README.md");
  git("commit", "-m", "chore: init");
  return dir;
}

test("allows non-UI commits without requiring a visual audit record", (t) => {
  const dir = makeTempUiRepo(t);
  assert.deepEqual(evaluateVisualAuditFiles(["crates/grdr-core/src/lib.rs"], dir), []);
});

test("denies UI commit when visual audit record or mobile screenshot is missing, allows after matching stamp, and rejects stale PNG edits", (t) => {
  const dir = makeTempUiRepo(t);
  writeFileSync(join(dir, "web/screenshots/home.png"), "png-v1", "utf8");

  const missing = evaluateVisualAuditFiles(["web/apps/console/src/App.tsx"], dir);
  assert.ok(missing.some((m) => m.includes("visual-audit")));

  recordVisualAudit({ cwd: dir, verdict: "pass", summary: "Desktop only", unresolvedIssues: 0, unresolvedPolish: 0 });
  const missingMobile = evaluateVisualAuditFiles(["web/apps/console/src/App.tsx"], dir);
  assert.ok(missingMobile.some((m) => m.includes("*-mobile.png")));

  writeFileSync(join(dir, "web/screenshots/home-mobile.png"), "png-mobile-v1", "utf8");
  recordVisualAudit({ cwd: dir, verdict: "pass", summary: "Has polish", unresolvedIssues: 0, unresolvedPolish: 1 });
  const polishPending = evaluateVisualAuditFiles(["web/apps/console/src/App.tsx"], dir);
  assert.ok(polishPending.some((m) => m.includes("polish")));

  recordVisualAudit({ cwd: dir, verdict: "pass", summary: "Clean", unresolvedIssues: 0, unresolvedPolish: 0 });
  assert.deepEqual(evaluateVisualAuditFiles(["web/apps/console/src/App.tsx"], dir), []);

  writeFileSync(join(dir, "web/screenshots/home.png"), "png-v2-modified", "utf8");
  const stale = evaluateVisualAuditFiles(["web/apps/console/src/App.tsx"], dir);
  assert.ok(stale.some((m) => m.includes("unaudited")));

  const rejectedWebShot = evaluateVisualAuditFiles(["web/screenshots/home.png"], dir);
  assert.ok(rejectedWebShot.some((m) => m.includes("must not be committed")));

  const rejectedDesktopShot = evaluateVisualAuditFiles(["desktop/screenshots/home.png"], dir);
  assert.ok(rejectedDesktopShot.some((m) => m.includes("must not be committed")));
});

test("evaluates git commit payload with staged web UI file", (t) => {
  const dir = makeTempUiRepo(t);
  writeFileSync(join(dir, "web/apps/console/src/App.tsx"), "export const x = 1;\n", "utf8");
  spawnSync("git", ["add", "web/apps/console/src/App.tsx"], { cwd: dir });

  const denied = evaluateVisualAuditToolPayload(
    { toolCall: { name: "run_command", args: { CommandLine: 'git commit -m "feat(ui): change"' } } },
    dir,
  );
  assert.ok(denied.some((m) => m.includes("visual-audit")));
});

test("supports git worktree .git gitdir file without throwing EEXIST", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-vaudit-wt-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, ".worktree-gitdir"), { recursive: true });
  mkdirSync(join(dir, "web/screenshots"), { recursive: true });
  writeFileSync(join(dir, ".git"), "gitdir: .worktree-gitdir\n", "utf8");
  writeFileSync(join(dir, "web/screenshots/home.png"), "png-desktop", "utf8");
  writeFileSync(join(dir, "web/screenshots/home-mobile.png"), "png-mobile", "utf8");

  const resolved = resolveAuditRecordPath(dir);
  assert.equal(resolved, join(dir, ".worktree-gitdir", "grdr-visual-audit.json"));

  recordVisualAudit({ cwd: dir, verdict: "pass", summary: "Worktree clean", unresolvedIssues: 0, unresolvedPolish: 0 });
  assert.deepEqual(evaluateVisualAuditFiles(["web/apps/console/src/App.tsx"], dir), []);
});

test("treats Markdown-only changes under UI paths as documentation", (t) => {
  const dir = makeTempUiRepo(t);
  const docs = ["web/apps/console/README.md", "desktop/grdr-desktop/src/README.md", "contracts/interface/brand/README.md"];
  assert.deepEqual(evaluateVisualAuditFiles(docs, dir), []);
});

test("still requires screenshots when Markdown ships with rendered UI files", (t) => {
  const dir = makeTempUiRepo(t);
  const uiFiles = [
    "web/apps/console/src/App.tsx",
    "web/packages/ui/src/theme.css",
    "web/packages/ui/src/tokens.ts",
    "web/packages/ui/package.json",
    "web/apps/console/public/logo.svg",
    "web/apps/console/public/icon.png",
    "web/packages/i18n/locales/en.mf2.toml",
    "contracts/interface/brand/brand.toml",
    "crates/grdr-ui-model/src/lib.rs",
    "desktop/grdr-desktop/src/main.rs",
  ];
  for (const file of uiFiles) {
    const findings = evaluateVisualAuditFiles(["web/apps/console/README.md", file], dir);
    assert.ok(findings.some((m) => m.includes("UI changes detected")), `${file} must require a screenshot audit`);
  }
});

function makeMergeRepo(t, mainUi) {
  const dir = makeTempUiRepo(t);
  const git = (...args) => spawnSync("git", args, { cwd: dir, encoding: "utf8" });
  writeFileSync(join(dir, mainUi), "export const v = 0;\n", "utf8");
  git("add", mainUi);
  git("commit", "-m", "feat(web): base ui");
  git("switch", "-c", "feat/branch");
  writeFileSync(join(dir, "notes.txt"), "branch work\n", "utf8");
  git("add", "notes.txt");
  git("commit", "-m", "feat: branch work");
  git("switch", "main");
  writeFileSync(join(dir, mainUi), "export const v = 1;\n", "utf8");
  git("add", mainUi);
  git("commit", "-m", "feat(web): main ui change");
  git("switch", "feat/branch");
  return { dir, git };
}

const COMMIT_PAYLOAD = { tool_input: { command: 'git commit -m "chore: merge main"' } };

test("merge commit that only brings in main's UI changes needs no screenshots", (t) => {
  const { dir, git } = makeMergeRepo(t, "web/apps/console/src/App.tsx");
  git("merge", "--no-ff", "--no-commit", "main");
  assert.deepEqual(evaluateVisualAuditToolPayload(COMMIT_PAYLOAD, dir), []);
});

test("merge commit still requires screenshots for UI files the branch changes or resolves differently", (t) => {
  const ui = "web/apps/console/src/App.tsx";
  const own = makeMergeRepo(t, ui);
  own.git("merge", "--no-ff", "--no-commit", "main");
  writeFileSync(join(own.dir, "web/apps/console/src/Extra.tsx"), "export const e = 1;\n", "utf8");
  own.git("add", "web/apps/console/src/Extra.tsx");
  const ownFindings = evaluateVisualAuditToolPayload(COMMIT_PAYLOAD, own.dir);
  assert.ok(ownFindings.some((m) => m.includes("UI changes detected")));

  const conflict = makeMergeRepo(t, ui);
  writeFileSync(join(conflict.dir, ui), "export const v = 2;\n", "utf8");
  conflict.git("commit", "-am", "feat(web): branch ui change");
  conflict.git("merge", "--no-ff", "--no-commit", "main");
  writeFileSync(join(conflict.dir, ui), "export const v = 3;\n", "utf8");
  conflict.git("add", ui);
  const resolved = evaluateVisualAuditToolPayload(COMMIT_PAYLOAD, conflict.dir);
  assert.ok(resolved.some((m) => m.includes("UI changes detected")));
});

test("merge of a branch that is not on main keeps every staged UI file in scope", (t) => {
  const { dir, git } = makeMergeRepo(t, "web/apps/console/src/App.tsx");
  git("switch", "-c", "side", "main");
  writeFileSync(join(dir, "web/apps/console/src/Side.tsx"), "export const s = 1;\n", "utf8");
  git("add", "web/apps/console/src/Side.tsx");
  git("commit", "-m", "feat(web): side ui");
  git("switch", "feat/branch");
  git("merge", "--no-ff", "--no-commit", "side");
  const findings = evaluateVisualAuditToolPayload(COMMIT_PAYLOAD, dir);
  assert.ok(findings.some((m) => m.includes("UI changes detected")));
});

test("non-merge commit with a staged UI file still requires screenshots", (t) => {
  const { dir, git } = makeMergeRepo(t, "web/apps/console/src/App.tsx");
  writeFileSync(join(dir, "web/apps/console/src/App.tsx"), "export const v = 9;\n", "utf8");
  git("add", "web/apps/console/src/App.tsx");
  const findings = evaluateVisualAuditToolPayload(COMMIT_PAYLOAD, dir);
  assert.ok(findings.some((m) => m.includes("UI changes detected")));
});

test("evaluates staged UI commits via chained cd into subdirectory of another worktree", (t) => {
  const cleanDir = makeTempUiRepo(t);
  const uiDir = makeTempUiRepo(t);
  const subDir = join(uiDir, "web/apps/console/src");
  writeFileSync(join(subDir, "App.tsx"), "export const a = 1;\n", "utf8");
  spawnSync("git", ["add", "web/apps/console/src/App.tsx"], { cwd: uiDir });
  const findings = evaluateVisualAuditToolPayload(
    { tool_input: { command: `cd "${subDir}" && git commit -m "feat(ui): sub"` } },
    cleanDir,
  );
  assert.ok(findings.some((m) => m.includes("UI changes detected")));
});
