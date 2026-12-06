// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Refuses a shell loop that sleeps until a condition holds with no time limit. When
// the condition never comes true (a log line that is never printed, a job that already
// exited), the agent waits forever and its whole run stalls.

// The command is read as words, so no pattern backtracks over the whole text.
const WORD_SPLIT_RE = /[\s;&|(){}'"]+/;
// A bash `until`/`while` loop, or a PowerShell `while`/`do ... until` loop.
const LOOP_WORDS = new Set(["until", "while"]);
const SLEEP_WORDS = new Set(["sleep", "start-sleep"]);
// A PowerShell deadline compared against the clock inside the loop.
const DEADLINE_WORDS = new Set(["get-date", "[datetime]::now", "[datetime]::utcnow", "stopwatch"]);
const DURATION_RE = /^\d/;

export const WAIT_LOOP_FINDING =
  "wait-loop: a loop that sleeps until a condition holds needs a time limit. Wrap it in `timeout <seconds> bash -c '...'`, "
  + "or run the command in the foreground with a timeout, or start it in the background and wait for its completion notice.";

// True when a coreutils `timeout` with a duration bounds the command.
function hasTimeout(words) {
  for (let i = 0; i < words.length; i += 1) {
    if (words[i] !== "timeout") continue;
    let j = i + 1;
    while (j < words.length && words[j].startsWith("-")) j += 1;
    if (DURATION_RE.test(words[j] ?? "")) return true;
  }
  return false;
}

export function evaluateWaitLoop(command) {
  if (typeof command !== "string") return [];
  const words = command.toLowerCase().split(WORD_SPLIT_RE).filter(Boolean);
  const loops = words.some((w) => LOOP_WORDS.has(w));
  const sleeps = words.some((w) => SLEEP_WORDS.has(w));
  if (!loops || !sleeps) return [];
  const bounded = hasTimeout(words) || words.some((w) => DEADLINE_WORDS.has(w) || w.includes("get-date"));
  return bounded ? [] : [WAIT_LOOP_FINDING];
}
