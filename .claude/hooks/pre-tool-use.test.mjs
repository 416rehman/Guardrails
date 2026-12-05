// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { evaluateShellPayload } from "./pre-tool-use.mjs";

const HOOK = join(dirname(fileURLToPath(import.meta.url)), "pre-tool-use.mjs");
const shell = (command) => ({ hook_event_name: "PreToolUse", tool_name: "Bash", cwd: process.cwd(), tool_input: { command } });

test("allows harmless commands", () => {
  assert.deepEqual(evaluateShellPayload(shell("ls -la")).findings, []);
  assert.deepEqual(evaluateShellPayload(shell("echo $HOME")).findings, []);
});

test("refuses git spelled at run time and long commit subjects", () => {
  assert.notEqual(evaluateShellPayload({ ...shell('&("gi" + "t") push'), tool_name: "PowerShell" }).findings.length, 0);
  const long = `git commit -m "fix(hooks): ${"x".repeat(80)}"`;
  assert.ok(evaluateShellPayload(shell(long)).findings.some((f) => /max 72/.test(f)));
});

test("refuses git or gh assembled from shell variables", () => {
  for (const command of [
    "a=gi; b=t; $a$b push origin HEAD:master",
    "a=gi; b=t; $a$b commit --no-verify -m x",
    "a=g; b=h; $a$b pr merge 5 --admin",
    'p=gi; "${p}t" push origin HEAD:master',
    "env X=1 $p push origin HEAD:master",
    "echo push | xargs -I% $p %",
    "$(printf gi)t push origin HEAD:master",
  ]) {
    assert.notEqual(evaluateShellPayload(shell(command)).findings.length, 0, command);
  }
});

test("allows variables in arguments of literal programs", () => {
  assert.deepEqual(evaluateShellPayload(shell("S=/tmp/x; ls $S; cat $S/log | tail -n 3")).findings, []);
});

test("fails closed on malformed payloads", () => {
  assert.equal(evaluateShellPayload({ tool_name: "Bash", tool_input: {} }).findings.length, 1);
  const r = spawnSync(process.execPath, [HOOK], { input: "not json", encoding: "utf8" });
  assert.equal(r.status, 2);
});

test("runs as one process with exit 2 on findings", () => {
  const r = spawnSync(process.execPath, [HOOK], { input: JSON.stringify(shell('"g""it" push origin HEAD:master')), encoding: "utf8" });
  assert.equal(r.status, 2);
  const ok = spawnSync(process.execPath, [HOOK], { input: JSON.stringify(shell("ls")), encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);
});
