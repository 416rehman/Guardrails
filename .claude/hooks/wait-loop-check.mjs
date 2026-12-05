// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Refuses a shell loop that sleeps until a condition holds with no time limit. When
// the condition never comes true (a log line that is never printed, a job that already
// exited), the agent waits forever and its whole run stalls.

// A bash `until`/`while` loop, or a PowerShell `while`/`do ... until` loop, that sleeps.
const SLEEPING_LOOP_RE = /\b(?:until|while)\b[\s\S]*?\b(?:sleep|Start-Sleep)\b/i;
// A time limit on the whole command: coreutils `timeout <duration>`, or a PowerShell
// deadline compared against the clock inside the loop.
const BOUNDED_RE = /\btimeout\s+(?:-\S+\s+)*\d|\bGet-Date\b|\[DateTime\]::|Stopwatch/i;

export const WAIT_LOOP_FINDING =
  "wait-loop: a loop that sleeps until a condition holds needs a time limit. Wrap it in `timeout <seconds> bash -c '...'`, "
  + "or run the command in the foreground with a timeout, or start it in the background and wait for its completion notice.";

export function evaluateWaitLoop(command) {
  if (typeof command !== "string") return [];
  return SLEEPING_LOOP_RE.test(command) && !BOUNDED_RE.test(command) ? [WAIT_LOOP_FINDING] : [];
}
