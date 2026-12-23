// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Reads the full verify run on main so the merge queue holds merges while main is red, and files
// one fix issue per red streak naming the run and the pull request that broke it (ADR-0060).

import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const MAIN_GATE_WORKFLOW = "verify.yml";
const MAIN_BRANCH = "main";
const MAIN_RUN_LIST_LIMIT = "20";
const MAIN_RUN_FIELDS = "databaseId,status,conclusion,headSha,url";
const INCIDENT_FILE = "main-red.json";
const RED_CONCLUSIONS = new Set(["failure", "timed_out", "startup_failure"]);
const DECIDED_CONCLUSIONS = new Set(["success", ...RED_CONCLUSIONS]);
const HEX_SHA_RE = /^[0-9a-f]{40}$/i;
const ISSUE_URL_RE = /\/issues\/([1-9]\d*)\s*$/;

export function buildMainRunsArgs() {
  return [
    "run", "list",
    "--workflow", MAIN_GATE_WORKFLOW,
    "--branch", MAIN_BRANCH,
    "--event", "push",
    "--limit", MAIN_RUN_LIST_LIMIT,
    "--json", MAIN_RUN_FIELDS,
  ];
}

const conclusionOf = (run) => String(run?.conclusion || "").toLowerCase();
const runRef = (run) => ({ runId: Number(run.databaseId), sha: String(run.headSha || ""), url: String(run.url || "") });

// `runs` is newest first, as `gh run list` prints them. In-progress, cancelled and skipped runs
// decide nothing, so the newest run that passed or failed sets the state.
export function classifyMainHealth(runs) {
  const decided = (Array.isArray(runs) ? runs : []).filter(
    (run) => String(run?.status || "").toLowerCase() === "completed" && DECIDED_CONCLUSIONS.has(conclusionOf(run)),
  );
  const [latest] = decided;
  if (!latest || !RED_CONCLUSIONS.has(conclusionOf(latest))) return { state: "green" };
  const firstGreen = decided.findIndex((run) => !RED_CONCLUSIONS.has(conclusionOf(run)));
  const streak = firstGreen === -1 ? decided : decided.slice(0, firstGreen);
  return { state: "red", latest: runRef(latest), firstFailing: runRef(streak[streak.length - 1]) };
}

export function linksIssue(body, issue) {
  if (!issue) return false;
  return [...String(body || "").matchAll(/(?:Closes|Fixes|Resolves)\s+#(\d+)/gi)].some((m) => Number(m[1]) === issue);
}

// The merge queue merges a green pull request only while main is green, or when the pull request
// closes the fix issue of the current red streak, so the fix itself can land.
export function mayMerge(mainHealth, body) {
  if (!mainHealth || mainHealth.state === "green") return true;
  return mainHealth.state === "red" && linksIssue(body, mainHealth.incident?.issue);
}

export function holdReason(mainHealth) {
  if (mainHealth.state === "unknown") return { action: "hold", reason: "main-unknown", detail: mainHealth.reason };
  const { firstFailing, incident } = mainHealth;
  return {
    action: "hold",
    reason: "main-red",
    run: firstFailing.url,
    causedBy: incident?.pr ?? null,
    fixIssue: incident?.issue ?? null,
  };
}

export function fixIssueText({ firstFailing, latest, pr }) {
  const cause = pr ? `#${pr}` : `commit ${firstFailing.sha.slice(0, 12)}`;
  const title = `ci: main is failing after ${cause}`;
  const body = [
    "Pull requests are not merging because the full CI run on `main` is failing. The merge queue holds every other pull request until `main` is green again.",
    "",
    `- First failing run: ${firstFailing.url} on ${firstFailing.sha}${pr ? `, the merge of #${pr}` : ""}`,
    `- Latest failing run: ${latest.url}`,
    "",
    "Fix or revert the change in a pull request whose body says `Closes #<this issue>`: the merge queue still merges that one.",
  ].join("\n");
  return { title, body };
}

export function readIncident(stateDir) {
  try {
    const incident = JSON.parse(readFileSync(join(stateDir, INCIDENT_FILE), "utf8"));
    return Number.isSafeInteger(incident?.runId) ? incident : null;
  } catch {
    return null;
  }
}

async function causingPr(ghRepo, sha, { runGh, env }) {
  if (!HEX_SHA_RE.test(sha)) return null;
  try {
    const out = await runGh(["api", `repos/${ghRepo}/commits/${sha}/pulls`, "--jq", ".[0].number // empty"], ghRepo, { env });
    const pr = Number.parseInt(out.trim(), 10);
    return Number.isSafeInteger(pr) && pr > 0 ? pr : null;
  } catch {
    return null;
  }
}

async function fileFixIssue(ghRepo, health, pr, { runGh, env }) {
  const { title, body } = fixIssueText({ ...health, pr });
  try {
    const out = await runGh(["issue", "create", "--title", title, "--body", body], ghRepo, { env });
    const match = ISSUE_URL_RE.exec(out.trim());
    return match ? Number(match[1]) : null;
  } catch {
    return null;
  }
}

// Returns { state: "green" }, { state: "unknown", reason } or { state: "red", latest, firstFailing,
// incident }. The incident file keeps one fix issue per red streak across passes.
export async function resolveMainHealth({ ghRepo, stateDir, runGh, env = process.env }) {
  let runs;
  try {
    runs = JSON.parse(await runGh(buildMainRunsArgs(), ghRepo, { env }));
  } catch (err) {
    return { state: "unknown", reason: `GRDR-DEV-0016 cannot read the ${MAIN_GATE_WORKFLOW} runs on main: ${err?.message || err}` };
  }
  const health = classifyMainHealth(runs);
  if (health.state === "green") {
    rmSync(join(stateDir, INCIDENT_FILE), { force: true });
    return health;
  }
  const known = readIncident(stateDir);
  if (known && known.runId === health.firstFailing.runId && known.issue) return { ...health, incident: known };
  const pr = known?.runId === health.firstFailing.runId ? known.pr : await causingPr(ghRepo, health.firstFailing.sha, { runGh, env });
  const issue = await fileFixIssue(ghRepo, health, pr, { runGh, env });
  const incident = { ...health.firstFailing, pr, issue };
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(join(stateDir, INCIDENT_FILE), `${JSON.stringify(incident, null, 2)}\n`, "utf8");
  return { ...health, incident };
}
