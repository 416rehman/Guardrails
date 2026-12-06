// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import test from "node:test";
import { evaluateShellPayload } from "./pre-tool-use.mjs";
import { evaluateWaitLoop, WAIT_LOOP_FINDING } from "./wait-loop-check.mjs";

test("refuses a sleeping loop with no time limit", () => {
  for (const command of [
    'until grep -q "^exit" /tmp/task.output 2>/dev/null; do sleep 10; done; tail -40 /tmp/task.output',
    "while ! curl -sf localhost:8080/health; do sleep 1; done",
    "while (-not (Test-Path out.txt)) { Start-Sleep -Seconds 5 }",
  ]) {
    assert.deepEqual(evaluateWaitLoop(command), [WAIT_LOOP_FINDING], command);
  }
});

test("allows bounded loops and loops that do not sleep", () => {
  for (const command of [
    "timeout 590 bash -c 'until grep -q done /tmp/x; do sleep 15; done'",
    "timeout -k 5 300 bash -c 'while ! curl -sf localhost:8080; do sleep 1; done'",
    "$end = (Get-Date).AddMinutes(5); while ((Get-Date) -lt $end) { Start-Sleep 5 }",
    "while read -r f; do echo \"$f\"; done < list.txt",
    "for i in 1 2 3; do curl -s localhost; sleep 1; done",
    "sleep 5",
  ]) {
    assert.deepEqual(evaluateWaitLoop(command), [], command);
  }
});

test("runs inside the one PreToolUse process", () => {
  const payload = { hook_event_name: "PreToolUse", tool_name: "Bash", cwd: process.cwd(), tool_input: { command: "until test -f /tmp/x; do sleep 1; done" } };
  assert.ok(evaluateShellPayload(payload).findings.includes(WAIT_LOOP_FINDING));
});
