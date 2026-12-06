// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Tests for Antigravity PreToolUse hook (.agents/hooks/agy-pre-tool-use.mjs) and shared
// branch/PR rules in .claude/hooks/docs-check.mjs.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { checkEngineeringContent, evaluateHookCommand } from "../../.claude/hooks/docs-check.mjs";
import { resolveCommandCwd } from "../../.claude/hooks/command-cwd.mjs";
import { reconsiderReviewApproach, recordReviewRound } from "../../.claude/hooks/review-check.mjs";
import { handleHookPayload } from "./agy-pre-tool-use.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const HOOK_SCRIPT = join(HERE, "agy-pre-tool-use.mjs");

function initTempRepo(branch) {
  const dir = mkdtempSync(join(tmpdir(), "agy-hook-"));
  const git = (...args) => spawnSync("git", args, { cwd: dir, encoding: "utf8" });
  git("init", "-b", "main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  writeFileSync(join(dir, "README.md"), "# Test\n", "utf8");
  git("add", "README.md");
  git("commit", "-m", "chore: init");
  git("update-ref", "refs/remotes/origin/main", "HEAD");
  if (branch !== "main") {
    git("switch", "-c", branch);
  }
  return dir;
}

test("blocks direct git push to main via Antigravity PreToolUse JSON contract", (t) => {
  const dir = initTempRepo("main");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "crates.rs"), "pub fn prod() {}\n", "utf8");
  spawnSync("git", ["add", "crates.rs"], { cwd: dir });
  spawnSync("git", ["commit", "-m", "feat: prod"], { cwd: dir });
  const payload = JSON.stringify({
    toolCall: {
      name: "run_command",
      args: { CommandLine: "git push origin main" },
    },
    cwd: dir,
  });
  const out = handleHookPayload(payload);
  assert.equal(out.decision, "deny");
  assert.match(out.reason, /direct push to main is refused/);
});

test("allows a fast-forward push to main that only adds folder AGENTS.md and CLAUDE.md files", (t) => {
  const dir = initTempRepo("main");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, "web"), { recursive: true });
  writeFileSync(join(dir, "web/AGENTS.md"), "# web\n", "utf8");
  writeFileSync(join(dir, "web/CLAUDE.md"), "@AGENTS.md\n", "utf8");
  spawnSync("git", ["add", "web"], { cwd: dir });
  spawnSync("git", ["commit", "-m", "docs(agents): web rules"], { cwd: dir });
  const payload = JSON.stringify({
    toolCall: { name: "run_command", args: { CommandLine: "git push origin main" } },
    cwd: dir,
  });
  assert.equal(handleHookPayload(payload).decision, "allow");
});

test("blocks git push HEAD:refs/heads/main", (t) => {
  const dir = initTempRepo("main");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const out = evaluateHookCommand("git push origin HEAD:refs/heads/main", dir);
  assert.ok(out.some((msg) => msg.includes("direct push to main is refused")), out.join("\n"));
});

test("blocks git push from an unprefixed branch", (t) => {
  const dir = initTempRepo("misc-wip");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const out = evaluateHookCommand("git push -u origin misc-wip", dir);
  assert.ok(out.some((msg) => msg.includes("should follow feat/<slug>")), out.join("\n"));
});

test("allows git push from feat/, fix/, and issue/<n>-<slug> branches", (t) => {
  for (const branch of ["feat/platform-mvp", "fix/agent-timeout", "issue/42-add-auth-token"]) {
    const dir = initTempRepo(branch);
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const out = evaluateHookCommand(`git push -u origin ${branch}`, dir);
    assert.deepEqual(out, [], branch);
  }
});

test("allows git push --delete for branch cleanup", () => {
  const out = evaluateHookCommand("git push origin --delete issue/42", process.cwd());
  assert.deepEqual(out, []);
});

test("blocks gh pr create from main", (t) => {
  const dir = initTempRepo("main");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "pr.md"), "Summary only.\n", "utf8");
  const out = evaluateHookCommand(
    'gh pr create --base main --head main --title "chore: test" --body-file pr.md',
    dir,
  );
  assert.ok(out.some((msg) => msg.includes("must target a work branch")), out.join("\n"));
});

test("allows gh pr create from feat/ branch with an accompanying issue link and design ref", (t) => {
  const dir = initTempRepo("feat/web-console");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(
    join(dir, "pr.md"),
    "Closes #42\n\nGoverning design: D-42 (`docs/design/27-web-console-ux.md`). Implements initial Web Console.\n",
    "utf8",
  );
  const out = evaluateHookCommand(
    'gh pr create --base main --head feat/web-console --title "feat(web): implement console" --body-file pr.md',
    dir,
  );
  assert.deepEqual(out, []);
});

test("blocks gh pr create without an accompanying issue link", (t) => {
  const dir = initTempRepo("feat/web-console");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "pr.md"), "Implements initial Web Console per D-42.\n", "utf8");
  const out = evaluateHookCommand(
    'gh pr create --base main --head feat/web-console --title "feat(web): implement console" --body-file pr.md',
    dir,
  );
  assert.ok(out.some((msg) => msg.includes("accompanying GitHub issue")), out.join("\n"));
});

test("blocks gh pr create missing a governing docs/design/ or decision/principle ID", (t) => {
  const dir = initTempRepo("feat/web-console");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "pr.md"), "Closes #50\n\nImplements initial Web Console.\n", "utf8");
  const out = evaluateHookCommand(
    'gh pr create --base main --head feat/web-console --title "feat(web): implement console" --body-file pr.md',
    dir,
  );
  assert.ok(out.some((msg) => msg.includes("governing docs/design/")), out.join("\n"));
});

test("allows gh pr create citing Closes #50 and D-42 via inline --body", (t) => {
  const dir = initTempRepo("chore/issue-50-guard");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const out = evaluateHookCommand(
    'gh pr create --base main --head chore/issue-50-guard --title "chore(hooks): design alignment" --body "Closes #50 per D-42"',
    dir,
  );
  assert.deepEqual(out, []);
});

test("rejects banned web/server frameworks in web/**/package.json and allows Vite + React 19 stack", () => {
  for (const pkg of ["next", "express"]) {
    const denied = handleHookPayload(
      JSON.stringify({
        toolCall: {
          name: "write_file",
          args: {
            Path: "D:/repo/web/apps/console/package.json",
            Content: JSON.stringify({
              name: "@grdr/console",
              dependencies: {
                react: "^19.1.0",
                [pkg]: "^4.0.0",
              },
            }),
          },
        },
        cwd: "D:/repo",
      }),
    );
    assert.equal(denied.decision, "deny", pkg);
    assert.match(denied.reason, /stack alignment.*D-33\/D-42/);
  }

  const allowed = handleHookPayload(
    JSON.stringify({
      toolCall: {
        name: "write_file",
        args: {
          Path: "D:/repo/web/apps/console/package.json",
          Content: JSON.stringify({
            name: "@grdr/console",
            dependencies: {
              "@grdr/ui": "workspace:*",
              "@tanstack/react-router": "^1.120.0",
              react: "^19.1.0",
              "react-dom": "^19.1.0",
            },
            devDependencies: {
              vite: "^6.3.0",
              vitest: "^4.1.12",
            },
          }),
        },
      },
      cwd: "D:/repo",
    }),
  );
  assert.equal(allowed.decision, "allow", allowed.reason);
});

test("stdin/stdout CLI contract outputs valid JSON allow for non-git commands", () => {
  const payload = JSON.stringify({
    toolCall: { name: "run_command", args: { CommandLine: "cargo test --workspace" } },
    cwd: process.cwd(),
  });
  const res = spawnSync(process.execPath, [HOOK_SCRIPT], { input: payload, encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr);
  assert.deepEqual(JSON.parse(res.stdout), { decision: "allow" });
});

test("stdin/stdout CLI contract outputs JSON deny for pushing to main", (t) => {
  const dir = initTempRepo("main");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "crates.rs"), "pub fn prod() {}\n", "utf8");
  spawnSync("git", ["add", "crates.rs"], { cwd: dir });
  spawnSync("git", ["commit", "-m", "feat: prod"], { cwd: dir });
  const payload = JSON.stringify({
    toolCall: { name: "run_command", args: { CommandLine: "git push origin main" } },
    cwd: dir,
  });
  const res = spawnSync(process.execPath, [HOOK_SCRIPT], { input: payload, encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.decision, "deny");
  assert.match(parsed.reason, /direct push to main is refused/);
});

test("denies write_file introducing AI design tells into web UI", () => {
  const payload = JSON.stringify({
    toolCall: {
      name: "write_file",
      args: {
        Path: "D:/repo/web/apps/console/src/Demo.tsx",
        Content: 'export const Demo = () => <div style={{ color: "#6366F1" }}>Seamless UI</div>;',
      },
    },
    cwd: "D:/repo",
  });
  const out = handleHookPayload(payload);
  assert.equal(out.decision, "deny");
  assert.match(out.reason, /design-check/);
});

test("enforces beta no-backward-compat, no-stopgap, and no-speculative rules in non-test code", () => {
  const rustCompat = checkEngineeringContent(
    "crates/grdr-core/src/lib.rs",
    '#[deprecated(note = "old API")] pub fn legacy() {}\n// backward compatibility shim',
  );
  assert.ok(rustCompat.some((f) => f.includes("engineering rule 1")));

  const gaAllowed = checkEngineeringContent(
    "crates/grdr-core/src/lib.rs",
    '#[deprecated(note = "old API")] pub fn legacy() {}',
    { preReleaseBeta: false },
  );
  assert.deepEqual(gaAllowed, []);

  const stopgapAndSpeculative = checkEngineeringContent(
    "web/packages/api/src/client.ts",
    "// temporary workaround to make it work for now\n// config option just in case we need it later",
  );
  assert.ok(stopgapAndSpeculative.some((f) => f.includes("engineering rule 2")));
  assert.ok(stopgapAndSpeculative.some((f) => f.includes("engineering rule 7")));

  const agyDeny = handleHookPayload(
    JSON.stringify({
      toolCall: {
        name: "edit_file",
        args: {
          Path: "D:/repo/crates/grdr-core/src/eval.rs",
          Replacement: "// HACK: make it work for now",
        },
      },
      cwd: "D:/repo",
    }),
  );
  assert.equal(agyDeny.decision, "deny");
  assert.match(agyDeny.reason, /engineering rule 7/);

  assert.deepEqual(
    checkEngineeringContent("crates/grdr-core/tests/compat_test.rs", "// backward compatibility test"),
    [],
  );
});

test("enforces grdr-structure S1-S6, interface, commit, and pnpm-only rules via Antigravity PreToolUse", () => {
  const npmDeny = handleHookPayload(
    JSON.stringify({
      toolCall: { name: "run_command", args: { CommandLine: "npx vitest run" } },
      cwd: "D:/repo",
    }),
  );
  assert.equal(npmDeny.decision, "deny");
  assert.match(npmDeny.reason, /use pnpm instead of "npx"/);

  const commitDeny = handleHookPayload(
    JSON.stringify({
      toolCall: { name: "run_command", args: { CommandLine: 'git commit -m "bad msg"' } },
      cwd: process.cwd(),
    }),
  );
  assert.equal(commitDeny.decision, "deny");
  assert.match(commitDeny.reason, /Conventional Commits/);

  const rustDeny = handleHookPayload(
    JSON.stringify({
      toolCall: {
        name: "edit_file",
        args: {
          Path: "D:/repo/crates/grdr-core/src/lib.rs",
          Replacement: "pub fn bad(x: Option<u8>) -> u8 { x.unwrap() }",
        },
      },
      cwd: "D:/repo",
    }),
  );
  assert.equal(rustDeny.decision, "deny");
  assert.match(rustDeny.reason, /S6/);
});

test("allows deterministic commits without synchronous per-MR judge stamps while refusing committed screenshots", (t) => {
  const dir = initTempRepo("feat/issue-79-test");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, "crates/grdr-crypto/src"), { recursive: true });
  mkdirSync(join(dir, "security"), { recursive: true });
  mkdirSync(join(dir, "web/screenshots"), { recursive: true });
  writeFileSync(
    join(dir, "security/trust-core.paths"),
    readFileSync(join(HERE, "..", "..", "security/trust-core.paths"), "utf8"),
    "utf8",
  );
  writeFileSync(join(dir, "crates/grdr-crypto/src/lib.rs"), "pub fn seal() {}\n", "utf8");
  spawnSync("git", ["add", "security/trust-core.paths", "crates/grdr-crypto/src/lib.rs"], { cwd: dir });

  const allowedCommit = handleHookPayload(
    JSON.stringify({
      toolCall: { name: "run_command", args: { CommandLine: 'git commit -m "feat(crypto): seal"' } },
      cwd: dir,
    }),
  );
  assert.equal(allowedCommit.decision, "allow", allowedCommit.reason);

  const allowedPr = handleHookPayload(
    JSON.stringify({
      toolCall: {
        name: "run_command",
        args: {
          CommandLine:
            'gh pr create --base main --head feat/issue-79-test --title "feat(crypto): seal" --body "Closes #79 per D-62"',
        },
      },
      cwd: dir,
    }),
  );
  assert.equal(allowedPr.decision, "allow", allowedPr.reason);

  writeFileSync(join(dir, "web/screenshots/shot.png"), "png", "utf8");
  spawnSync("git", ["add", "-f", "web/screenshots/shot.png"], { cwd: dir });
  const deniedScreenshotCommit = handleHookPayload(
    JSON.stringify({
      toolCall: { name: "run_command", args: { CommandLine: 'git commit -m "chore(ui): add shot"' } },
      cwd: dir,
    }),
  );
  assert.equal(deniedScreenshotCommit.decision, "deny");
  assert.match(deniedScreenshotCommit.reason, /screenshots must not be committed/);

  mkdirSync(join(dir, "web/apps/console/__screenshots__"), { recursive: true });
  writeFileSync(join(dir, "web/apps/console/__screenshots__/snap.png"), "png", "utf8");
  spawnSync("git", ["add", "-f", "web/apps/console/__screenshots__/snap.png"], { cwd: dir });
  const deniedNestedShot = handleHookPayload(
    JSON.stringify({
      toolCall: { name: "run_command", args: { CommandLine: `git -C "${dir}" commit -m "chore(ui): add snap"` } },
      cwd: process.cwd(),
    }),
  );
  assert.equal(deniedNestedShot.decision, "deny");
  assert.match(deniedNestedShot.reason, /web\/apps\/console\/__screenshots__\/snap\.png/);

  const badCli = spawnSync(process.execPath, [HOOK_SCRIPT], { input: "{malformed", encoding: "utf8" });
  assert.equal(badCli.status, 0);
  const parsedErr = JSON.parse(badCli.stdout);
  assert.equal(parsedErr.decision, "deny");
  assert.match(parsedErr.reason, /failed closed/);

  const nonObj = handleHookPayload("[]");
  assert.equal(nonObj.decision, "deny");
  assert.match(nonObj.reason, /expected JSON object/);

  const nonStrCmd = handleHookPayload(
    JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: 123 } }, cwd: dir }),
  );
  assert.equal(nonStrCmd.decision, "deny");
  assert.match(nonStrCmd.reason, /CommandLine must be a string/);

  const emptyNameMissingCmd = handleHookPayload(
    JSON.stringify({ toolCall: { name: "", args: {} }, cwd: dir }),
  );
  assert.equal(emptyNameMissingCmd.decision, "deny");
  assert.match(emptyNameMissingCmd.reason, /toolCall\.name must be a non-empty string/);

  const missingName = handleHookPayload(
    JSON.stringify({ toolCall: { args: {} }, cwd: dir }),
  );
  assert.equal(missingName.decision, "deny");
  assert.match(missingName.reason, /toolCall\.name must be a non-empty string/);

  const emptyNameNonStrCmd = handleHookPayload(
    JSON.stringify({ toolCall: { name: "", args: { CommandLine: 123 } }, cwd: dir }),
  );
  assert.equal(emptyNameNonStrCmd.decision, "deny");
  assert.match(emptyNameNonStrCmd.reason, /failed closed/);
});

test("resolves worktree/subdirectory CWDs safely without double-shifting and blocks CWD-confusion bypasses", (t) => {
  const rootDir = initTempRepo("main");
  const wtDir = initTempRepo("feat/wt-sub");
  const subDir = join(wtDir, "web/apps/console");
  mkdirSync(join(wtDir, "crates/grdr-core/src"), { recursive: true });
  mkdirSync(subDir, { recursive: true });
  t.after(() => {
    rmSync(rootDir, { recursive: true, force: true });
    rmSync(wtDir, { recursive: true, force: true });
  });

  assert.equal(resolveCommandCwd(`Set-Location "${wtDir}"; git commit -m "feat: ok"`, rootDir, { dialect: "powershell" }), wtDir);
  assert.equal(resolveCommandCwd(`sl "${wtDir}"; gh pr create --base main --head feat/wt-sub --title t --body b`, rootDir, { dialect: "powershell" }), wtDir);
  assert.equal(resolveCommandCwd(`cd "${wtDir}" && gh pr create --base main`, rootDir), wtDir);
  assert.equal(resolveCommandCwd(`git -C "${wtDir}" commit -m "feat: ok"`, rootDir), wtDir);
  assert.equal(resolveCommandCwd('Set-Location $env:WT_DIR; gh pr create --base main', rootDir, { dialect: "powershell" }), undefined);

  writeFileSync(
    join(wtDir, "pr.md"),
    "Closes #99\n\nGoverning design: D-42 (`docs/design/00-decisions.md`).\n",
    "utf8",
  );
  const okPr = handleHookPayload(
    JSON.stringify({
      tool_name: "PowerShell",
      toolCall: {
        name: "run_command",
        args: {
          CommandLine: `Set-Location "${wtDir}"; gh pr create --base main --head feat/wt-sub --title "feat(sub): test" --body-file pr.md`,
        },
      },
      cwd: rootDir,
    }),
  );
  assert.equal(okPr.decision, "allow", okPr.reason);

  writeFileSync(join(subDir, "package.json"), JSON.stringify({ name: "@grdr/console", dependencies: { next: "^15.0.0" } }), "utf8");
  writeFileSync(join(subDir, "Bad.tsx"), 'export const Bad = () => <div style={{ color: "#123456" }}>ok</div>;\n', "utf8");
  spawnSync("git", ["add", "web/apps/console/package.json", "web/apps/console/Bad.tsx"], { cwd: wtDir });
  const subCommit = handleHookPayload(
    JSON.stringify({
      tool_name: "PowerShell",
      toolCall: {
        name: "run_command",
        args: { CommandLine: `Set-Location "${subDir}"; git commit -m "feat(web): bad"` },
      },
      cwd: rootDir,
    }),
  );
  assert.equal(subCommit.decision, "deny");
  assert.match(subCommit.reason, /stack alignment/);
  assert.match(subCommit.reason, /design-check/);
  spawnSync("git", ["reset", "HEAD"], { cwd: wtDir });

  writeFileSync(join(wtDir, "crates/grdr-core/src/lib.rs"), "// HACK: temporary workaround\npub fn x() {}\n", "utf8");
  spawnSync("git", ["add", "crates/grdr-core/src/lib.rs"], { cwd: wtDir });
  const relCdCommit = handleHookPayload(
    JSON.stringify({
      toolCall: { name: "run_command", args: { CommandLine: 'cd .. && git commit -m "fix(core): bad"' } },
      cwd: join(wtDir, "crates"),
    }),
  );
  assert.equal(relCdCommit.decision, "deny");
  assert.match(relCdCommit.reason, /engineering rule 7/);

  for (const [toolName, cmd] of [
    ["PowerShell", `pushd "${rootDir}"; git push`],
    ["Bash", `(cd "${wtDir}"; true) && git push`],
    ["PowerShell", `bash -c '(cd "${wtDir}"; true) && git push'`],
    ["PowerShell", `if ($false) { cd "${wtDir}" }; git push`],
    ["PowerShell", `false && cd "${wtDir}"; git push`],
    ["PowerShell", `<#\n Set-Location "${wtDir}"\n #>\n git push`],
    ["PowerShell", `git -C "${wtDir}" commit -m "chore: x"; git -C "${rootDir}" push`],
    ["PowerShell", "Set-Location $env:TARGET; git push"],
    ["Bash", "cd ~ && git push"],
  ]) {
    const blocked = handleHookPayload(
      JSON.stringify({
        tool_name: toolName,
        toolCall: { name: "run_command", args: { CommandLine: cmd } },
        cwd: rootDir,
      }),
    );
    assert.equal(blocked.decision, "deny", `expected deny (${toolName}) for: ${cmd}`);
  }

  mkdirSync(join(wtDir, "web/screenshots"), { recursive: true });
  writeFileSync(join(wtDir, "web/screenshots/shot.png"), "png", "utf8");
  spawnSync("git", ["add", "web/screenshots/shot.png"], { cwd: wtDir });
  const deniedCommit = handleHookPayload(
    JSON.stringify({
      tool_name: "PowerShell",
      toolCall: {
        name: "run_command",
        args: { CommandLine: `Set-Location "${wtDir}"; git commit -m "chore(ui): add shot"` },
      },
      cwd: rootDir,
    }),
  );
  assert.equal(deniedCommit.decision, "deny");
  assert.match(deniedCommit.reason, /screenshots must not be committed/);

  const benignPipe = handleHookPayload(
    JSON.stringify({
      tool_name: "PowerShell",
      toolCall: { name: "run_command", args: { CommandLine: "Get-ChildItem | ForEach-Object { $_.Name }" } },
      cwd: rootDir,
    }),
  );
  assert.equal(benignPipe.decision, "allow", benignPipe.reason);

  for (const [toolName, cmd] of [
    ["PowerShell", '&("gi" + "t") push'],
    ["PowerShell", '[ScriptBlock]::Create("g" + "it push").Invoke()'],
    ["PowerShell", '1..1 | ForEach-Object { $_.Invoke("ls") }'],
    ["PowerShell", "start $VAR"],
    ["PowerShell", "popd; g`it push"],
    ["Bash", 'popd && "g""it" push'],
    ["Bash", "popd && g\\it push"],
    ["Bash", "popd && $'\\x67it' push"],
    ["Bash", 'dash -c "$EVIL"'],
  ]) {
    const obfDeny = handleHookPayload(
      JSON.stringify({
        tool_name: toolName,
        toolCall: { name: "run_command", args: { CommandLine: cmd } },
        cwd: rootDir,
      }),
    );
    assert.equal(obfDeny.decision, "deny", `expected obfuscated deny (${toolName}): ${cmd}`);
  }

  const crossGitDirPush = handleHookPayload(
    JSON.stringify({
      tool_name: "PowerShell",
      toolCall: { name: "run_command", args: { CommandLine: `git --git-dir="${join(rootDir, ".git")}" push` } },
      cwd: wtDir,
    }),
  );
  assert.equal(crossGitDirPush.decision, "deny");
  assert.match(crossGitDirPush.reason, /direct push to main is refused/);

  const badGitDirCommit = handleHookPayload(
    JSON.stringify({
      tool_name: "PowerShell",
      toolCall: { name: "run_command", args: { CommandLine: `git --git-dir="${join(wtDir, "missing-git")}" commit -m "chore: x"` } },
      cwd: wtDir,
    }),
  );
  assert.equal(badGitDirCommit.decision, "deny");
});

test("enforces 3-round reconsider gate on Antigravity edit_file and git commit/push/gh pr ready", (t) => {
  const dir = initTempRepo("feat/agy-review-gate");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "crates.rs"), "pub fn v1() {}\n", "utf8");
  spawnSync("git", ["add", "crates.rs"], { cwd: dir });
  spawnSync("git", ["commit", "-m", "feat: v1"], { cwd: dir });

  recordReviewRound({ cwd: dir, verdict: "fail", blocking: 1 });
  recordReviewRound({ cwd: dir, verdict: "fail", blocking: 1 });
  recordReviewRound({ cwd: dir, verdict: "fail", blocking: 1 });

  const editBlocked = handleHookPayload(
    JSON.stringify({
      toolCall: { name: "edit_file", args: { Path: join(dir, "crates.rs"), Target: "v1", Replacement: "v2" } },
      cwd: dir,
    }),
  );
  assert.equal(editBlocked.decision, "deny");
  assert.match(editBlocked.reason, /--reconsider/);

  for (const cmd of ['git commit -m "fix: r4"', "git push origin feat/agy-review-gate", "gh pr ready 77"]) {
    const cmdBlocked = handleHookPayload(
      JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: cmd } }, cwd: dir }),
    );
    assert.equal(cmdBlocked.decision, "deny", cmd);
    assert.match(cmdBlocked.reason, /3\/3 failed review rounds/);
  }

  reconsiderReviewApproach({ cwd: dir, reason: "redesign state machine" });
  const editAllowed = handleHookPayload(
    JSON.stringify({
      toolCall: { name: "edit_file", args: { Path: join(dir, "crates.rs"), Target: "v1", Replacement: "v2" } },
      cwd: dir,
    }),
  );
  assert.equal(editAllowed.decision, "allow", editAllowed.reason);
});

test("denies unbounded sleeping loops and allows bounded loops in Antigravity run_command", () => {
  const denied = handleHookPayload(
    JSON.stringify({
      toolCall: { name: "run_command", args: { CommandLine: "while true; do sleep 5; done" } },
      cwd: process.cwd(),
    }),
  );
  assert.equal(denied.decision, "deny");
  assert.match(denied.reason, /wait-loop|bounded/i);

  const allowed = handleHookPayload(
    JSON.stringify({
      toolCall: { name: "run_command", args: { CommandLine: "for i in 1 2 3; do sleep 1; done" } },
      cwd: process.cwd(),
    }),
  );
  assert.equal(allowed.decision, "allow", allowed.reason);
});
