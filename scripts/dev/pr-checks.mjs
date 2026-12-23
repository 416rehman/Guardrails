// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Reads a pull request's status check rollup: the latest run of each check and its outcome.

const ACTIONS_RUN_PATH_RE = /\/actions\/runs\/([1-9]\d*)(?:\/attempts\/([1-9]\d*))?(?:\/|$)/;
const PENDING_CHECK_STATES = new Set(["QUEUED", "IN_PROGRESS", "PENDING", "WAITING", "EXPECTED", "REQUESTED"]);
const SKIPPED_CHECK_STATES = new Set(["SKIPPED", "NEUTRAL"]);

function checkTimestampMs(check) {
  const completedAt = typeof check?.completedAt === "string" ? check.completedAt.trim() : "";
  const raw = completedAt && !completedAt.startsWith("0001-01-01")
    ? completedAt
    : (typeof check?.startedAt === "string" ? check.startedAt.trim() : "");
  const ms = raw ? Date.parse(raw) : 0;
  return Number.isFinite(ms) ? ms : 0;
}

export function parseActionsRunUrl(detailsUrl) {
  const rawUrl = typeof detailsUrl === "string" ? detailsUrl.trim() : "";
  if (!rawUrl) return null;
  let pathname = "";
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    pathname = parsed.pathname;
  } catch {
    return null;
  }
  const match = ACTIONS_RUN_PATH_RE.exec(pathname);
  if (!match) return null;
  return {
    runId: BigInt(match[1]),
    // Actions omits /attempts/<n> on the initial attempt URL.
    attempt: match[2] ? BigInt(match[2]) : 1n,
  };
}

function isNewerCheck(candidate, prev) {
  if (candidate.run && prev.run) {
    if (candidate.run.runId !== prev.run.runId) {
      return candidate.run.runId > prev.run.runId;
    }
    if (candidate.run.attempt !== prev.run.attempt) {
      return candidate.run.attempt > prev.run.attempt;
    }
  }
  return candidate.ts >= prev.ts;
}

// A run cancelled before its matrix expanded leaves jobs such as `tools (${{ matrix.os }})`, whose names
// no later run reuses; once a newer run of the same workflow exists on the head, they are noise.
function isSupersededCancel(candidate, newestRunByWorkflow) {
  if (!candidate.run || checkOutcome(candidate.check) !== "cancelled") return false;
  const newest = newestRunByWorkflow.get(candidate.check.workflowName || "");
  return newest !== undefined && candidate.run.runId < newest;
}

export function latestChecksByKey(checks) {
  const candidates = checks.map((check) => ({ check, run: parseActionsRunUrl(check?.detailsUrl), ts: checkTimestampMs(check) }));
  const newestRunByWorkflow = new Map();
  for (const { check, run } of candidates) {
    if (!run) continue;
    const workflow = check.workflowName || "";
    const newest = newestRunByWorkflow.get(workflow);
    if (newest === undefined || run.runId > newest) newestRunByWorkflow.set(workflow, run.runId);
  }
  const byKey = new Map();
  for (const candidate of candidates) {
    if (isSupersededCancel(candidate, newestRunByWorkflow)) continue;
    const { check } = candidate;
    const key = JSON.stringify([check.workflowName || "", check.name || check.context || ""]);
    const prev = byKey.get(key);
    if (!prev || isNewerCheck(candidate, prev)) {
      byKey.set(key, candidate);
    }
  }
  return Array.from(byKey.values(), (entry) => entry.check);
}

export function checkName(check) {
  return check?.name || check?.context || "unknown";
}

// One of "pending", "passed", "skipped", "cancelled" or "failed"; status contexts report `state`.
export function checkOutcome(check) {
  const status = String(check?.status || "").toUpperCase();
  const conclusion = String(check?.conclusion || check?.state || "").toUpperCase();
  if (PENDING_CHECK_STATES.has(status) || PENDING_CHECK_STATES.has(conclusion) || (!conclusion && status !== "COMPLETED")) {
    return "pending";
  }
  if (conclusion === "SUCCESS") return "passed";
  if (SKIPPED_CHECK_STATES.has(conclusion)) return "skipped";
  if (conclusion === "CANCELLED") return "cancelled";
  return "failed";
}
