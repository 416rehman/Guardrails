// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Reads the main gate workflows of .github/ci-jobs.json on main so the merge queue holds merges
// while any of them is red or has no finished run, and files one open fix issue per red streak
// naming the run and the pull request that broke it (ADR-0060).

import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const JOBS_PATH = new URL("../../.github/ci-jobs.json", import.meta.url);
const MAIN_BRANCH = "main";
const MAIN_RUN_FIELDS = "databaseId,status,conclusion,headSha,url";
const INCIDENT_FILE = "main-red.json";
const RED_CONCLUSIONS = new Set(["failure", "timed_out", "startup_failure"]);
const DECIDED_CONCLUSIONS = new Set(["success", ...RED_CONCLUSIONS]);
const HEX_SHA_RE = /^[0-9a-f]{40}$/i;
const ISSUE_URL_RE = /\/issues\/([1-9]\d*)\s*$/;
const WORKFLOW_FILE_RE = /^[A-Za-z0-9_.-]+\.ya?ml$/;

export function loadMainGates(text = readFileSync(JOBS_PATH, "utf8")) {
  const { workflows, run_window: runWindow } = JSON.parse(text).main_health ?? {};
  const validWorkflows = Array.isArray(workflows) && workflows.length > 0 && workflows.every((name) => WORKFLOW_FILE_RE.test(String(name)));
  if (!validWorkflows || !Number.isSafeInteger(runWindow) || runWindow < 1) {
    throw new Error("GRDR-DEV-0017 ci-jobs.json main_health needs workflow file names and a positive run_window");
  }
  return { workflows, runWindow };
}

export function buildMainRunsArgs(workflow, runWindow) {
  return [
    "run", "list",
    "--workflow", workflow,
    "--branch", MAIN_BRANCH,
    "--event", "push",
    "--limit", String(runWindow),
    "--json", MAIN_RUN_FIELDS,
  ];
}

const conclusionOf = (run) => String(run?.conclusion || "").toLowerCase();
const isCompleted = (run) => String(run?.status || "").toLowerCase() === "completed";
const runRef = (run) => ({ runId: Number(run.databaseId), sha: String(run.headSha || ""), url: String(run.url || "") });

// `runs` is newest first, as `gh run list` prints them. Cancelled and skipped runs decide
// nothing, so the newest run that passed or failed sets the state. A window with runs but none
// decided is unknown, and a stalled one (nothing still running) names the run to re-run. A red
// state names a newer run that is still running, which may be the fix.
export function classifyMainHealth(runs) {
  if (!Array.isArray(runs)) return { state: "unknown", reason: "the run list is not a list" };
  if (runs.length === 0) return { state: "green" };
  const decided = runs.filter((run) => isCompleted(run) && DECIDED_CONCLUSIONS.has(conclusionOf(run)));
  const [latest] = decided;
  if (!latest) {
    const running = runs.find((run) => !isCompleted(run));
    if (running) return { state: "unknown", reason: `no finished run in the last ${runs.length}, waiting for ${running.url}` };
    return { state: "unknown", reason: `no passed or failed run in the last ${runs.length}`, stalled: runRef(runs[0]) };
  }
  if (!RED_CONCLUSIONS.has(conclusionOf(latest))) return { state: "green" };
  const firstGreen = decided.findIndex((run) => !RED_CONCLUSIONS.has(conclusionOf(run)));
  const streak = firstGreen === -1 ? decided : decided.slice(0, firstGreen);
  const running = runs.slice(0, runs.indexOf(latest)).find((run) => !isCompleted(run));
  return {
    state: "red",
    latest: runRef(latest),
    firstFailing: runRef(streak[streak.length - 1]),
    ...(running ? { running: runRef(running) } : {}),
  };
}

// `gates` is [{ workflow, health }] in ci-jobs.json order: the first red gate names the streak.
export function combineGates(gates) {
  const red = gates.find((gate) => gate.health.state === "red");
  if (red) return { ...red.health, workflow: red.workflow };
  const unknown = gates.filter((gate) => gate.health.state === "unknown");
  if (unknown.length === 0) return { state: "green" };
  return {
    state: "unknown",
    reason: unknown.map((gate) => `${gate.workflow}: ${gate.health.reason}`).join("; "),
    stalled: unknown.flatMap((gate) => (gate.health.stalled ? [gate.health.stalled] : [])),
  };
}

// `closingIssues` is GitHub's closingIssuesReferences, which can name issues of other repositories.
export function closingIssueNumbers(closingIssues, ghRepo) {
  if (!Array.isArray(closingIssues) || typeof ghRepo !== "string") return [];
  const repo = ghRepo.toLowerCase();
  const inRepo = (ref) => `${ref?.repository?.owner?.login}/${ref?.repository?.name}`.toLowerCase() === repo;
  return closingIssues.filter(inRepo).map((ref) => Number(ref.number)).filter((number) => Number.isSafeInteger(number) && number > 0);
}

// The merge queue merges a green pull request only while main is green, or when the pull request
// closes (GitHub's closing references, not free body text) the open fix issue of the current
// red streak, so the fix itself can land.
export function mayMerge(mainHealth, closingIssues) {
  if (mainHealth?.state === "green") return true;
  const { issue, repo } = mainHealth?.incident ?? {};
  return Boolean(issue) && closingIssueNumbers(closingIssues, repo).includes(issue);
}

export function holdReason(mainHealth) {
  if (mainHealth.state === "unknown") {
    return { action: "hold", reason: "main-unknown", detail: mainHealth.reason, fixIssue: mainHealth.incident?.issue ?? null };
  }
  const { workflow, firstFailing, incident } = mainHealth;
  return {
    action: "hold",
    reason: "main-red",
    workflow,
    run: firstFailing.url,
    causedBy: incident?.pr ?? null,
    fixIssue: incident?.issue ?? null,
  };
}

export function fixIssueText({ workflow, firstFailing, latest, pr, previousIssue = null }) {
  const cause = pr ? `#${pr}` : `commit ${firstFailing.sha.slice(0, 12)}`;
  const title = `ci: ${workflow} on main is failing after ${cause}`;
  const body = [
    `Pull requests are not merging because the \`${workflow}\` run on \`main\` is failing. The merge queue holds every other pull request until \`main\` is green again.`,
    "",
    `- First failing run: ${firstFailing.url} on ${firstFailing.sha}${pr ? `, the merge of #${pr}` : ""}`,
    `- Latest failing run: ${latest.url}`,
    ...(previousIssue ? [`- #${previousIssue} was closed, but \`main\` is still failing in the same run streak.`] : []),
    "",
    "Fix or revert the change in a pull request that closes this issue (`Closes #<this issue>`): the merge queue still merges that one.",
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

function writeIncident(stateDir, incident) {
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(join(stateDir, INCIDENT_FILE), `${JSON.stringify(incident, null, 2)}\n`, "utf8");
}

async function gateHealth(workflow, runWindow, ghRepo, { runGh, env }) {
  try {
    return classifyMainHealth(JSON.parse(await runGh(buildMainRunsArgs(workflow, runWindow), ghRepo, { env })));
  } catch (err) {
    return { state: "unknown", reason: `GRDR-DEV-0016 cannot read the runs on main: ${err?.message || err}` };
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

// Closed only when GitHub says so: an unreadable state keeps the issue, so a failed read files no
// second issue.
async function isIssueClosed(ghRepo, issue, { runGh, env }) {
  try {
    const out = await runGh(["issue", "view", String(issue), "--json", "state", "--jq", ".state"], ghRepo, { env });
    return out.trim().toUpperCase() === "CLOSED";
  } catch {
    return false;
  }
}

async function closeFixIssue(ghRepo, incident, { runGh, env }) {
  const comment = `\`${incident.workflow}\` and every other main gate pass on \`main\` again, so the merge queue merges again.`;
  try {
    await runGh(["issue", "close", String(incident.issue), "--comment", comment], ghRepo, { env });
    return true;
  } catch {
    return false;
  }
}

async function fileFixIssue(ghRepo, text, { runGh, env }) {
  try {
    const out = await runGh(["issue", "create", "--title", text.title, "--body", text.body], ghRepo, { env });
    const match = ISSUE_URL_RE.exec(out.trim());
    return match ? Number(match[1]) : null;
  } catch {
    return null;
  }
}

async function rerunStalled(ghRepo, stalled, { runGh, env }) {
  for (const run of stalled) {
    try {
      await runGh(["run", "rerun", String(run.runId)], ghRepo, { env });
    } catch {
      // The next pass sees the same stalled run and tries again.
    }
  }
}

// The incident stays until its issue is closed, so a failed close is retried on the next pass.
async function greenHealth(ghRepo, stateDir, health, gh) {
  const known = readIncident(stateDir);
  const open = known?.issue && !(await isIssueClosed(ghRepo, known.issue, gh));
  if (!open || (await closeFixIssue(ghRepo, known, gh))) rmSync(join(stateDir, INCIDENT_FILE), { force: true });
  return health;
}

async function unknownHealth(ghRepo, stateDir, health, gh) {
  const { stalled, ...rest } = health;
  await rerunStalled(ghRepo, stalled, gh);
  const known = readIncident(stateDir);
  if (!known?.issue || (await isIssueClosed(ghRepo, known.issue, gh))) return rest;
  return { ...rest, incident: known };
}

async function redHealth(ghRepo, stateDir, health, gh) {
  const known = readIncident(stateDir);
  const sameStreak = known?.runId === health.firstFailing.runId;
  if (sameStreak && known.issue) {
    if (!(await isIssueClosed(ghRepo, known.issue, gh))) return { ...health, incident: known };
    // The merged fix closes its issue before its own main run finishes.
    if (health.running) return { state: "unknown", reason: `#${known.issue} is closed and ${health.running.url} has not finished` };
  }
  const pr = sameStreak ? known.pr : await causingPr(ghRepo, health.firstFailing.sha, gh);
  const previousIssue = sameStreak ? known.issue : null;
  const issue = await fileFixIssue(ghRepo, fixIssueText({ ...health, pr, previousIssue }), gh);
  const incident = { ...health.firstFailing, workflow: health.workflow, pr, issue, repo: ghRepo };
  writeIncident(stateDir, incident);
  return { ...health, incident };
}

// Returns { state: "green" }, { state: "unknown", reason, incident? } or { state: "red", workflow,
// latest, firstFailing, running?, incident }. The incident file keeps one open fix issue per red
// streak across passes and closes it when main is green; a stalled gate is re-run so an unknown
// main does not hold merges for ever.
export async function resolveMainHealth({ ghRepo, stateDir, runGh, env = process.env, gates }) {
  let mainGates = gates;
  try {
    mainGates ??= loadMainGates();
  } catch (err) {
    return { state: "unknown", reason: err.message };
  }
  const gh = { runGh, env };
  const results = await Promise.all(
    mainGates.workflows.map(async (workflow) => ({ workflow, health: await gateHealth(workflow, mainGates.runWindow, ghRepo, gh) })),
  );
  const health = combineGates(results);
  if (health.state === "green") return greenHealth(ghRepo, stateDir, health, gh);
  if (health.state === "unknown") return unknownHealth(ghRepo, stateDir, health, gh);
  return redHealth(ghRepo, stateDir, health, gh);
}
