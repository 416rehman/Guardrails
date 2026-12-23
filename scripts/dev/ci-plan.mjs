// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Decides which CI jobs a pull request runs (ADR-0060): the full matrix for trust-core and
// high-tier changes, otherwise the scoped lane, whose Rust job tests the touched crates and their
// dependents with the same touched-crate logic as build-pool verify. Pull request runs start this
// file from the base commit (.github/actions/ci-plan), so its rules, ci-jobs.json and the risk
// tiers it reads are the base commit's, and --cwd is the pull request checkout it plans.

import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { globSpecToMatcher } from "../../.claude/hooks/security-audit-glob.mjs";
import { classifyLane, discoverTouchedCrates } from "./risk-lane.mjs";
import { loadAreas, planVerify } from "./verify-plan.mjs";

const JOBS_PATH = fileURLToPath(new URL("../../.github/ci-jobs.json", import.meta.url));
const PLANNER_ROOT = fileURLToPath(new URL("../..", import.meta.url));
const COMMIT_SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const CRATE_DIR_RE = /^(?:crates|programs)\/[^/]+\//i;
const GH_REPO_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const PR_NUMBER_RE = /^[1-9]\d*$/;
const FULL_RISK_LANES = new Set(["trust_core", "high"]);
const PULL_REQUEST_EVENT = "pull_request";
const CARGO_METADATA_MAX_BYTES = 64 * 1024 * 1024;
// The GraphQL API's largest page.
const GRAPHQL_PAGE = 100;
const LABELS_QUERY = `query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      labels(first: ${GRAPHQL_PAGE}) { nodes { name } }
      closingIssuesReferences(first: ${GRAPHQL_PAGE}) { nodes { number labels(first: ${GRAPHQL_PAGE}) { nodes { name } } } }
    }
  }
}`;

function matchers(globs, label) {
  if (!Array.isArray(globs) || globs.some((glob) => typeof glob !== "string")) {
    throw new Error(`GRDR-DEV-0012 ci-jobs.json ${label} must be a list of globs`);
  }
  return globs.map((glob) => globSpecToMatcher(glob)).filter(Boolean);
}

function filePackages(table = {}) {
  const entries = Object.entries(table);
  if (entries.some(([, dirs]) => !Array.isArray(dirs) || dirs.some((dir) => typeof dir !== "string"))) {
    throw new Error("GRDR-DEV-0012 ci-jobs.json rust.file_packages must map paths to lists of package directories");
  }
  return new Map(entries.map(([file, dirs]) => [file.toLowerCase(), dirs]));
}

export function loadCiJobs(text = readFileSync(JOBS_PATH, "utf8")) {
  const raw = JSON.parse(text);
  return {
    fullLabels: new Set(raw.full?.labels ?? []),
    fullCheck: typeof raw.full?.check === "string" ? raw.full.check : null,
    fullPaths: matchers(raw.full?.paths ?? [], "full.paths"),
    groups: Object.entries(raw.groups ?? {}).map(([name, globs]) => [name, matchers(globs, `groups.${name}`)]),
    filePackages: filePackages(raw.rust?.file_packages),
    rustUnaffected: matchers(raw.rust?.unaffected ?? [], "rust.unaffected"),
    lightAreas: new Set(raw.light_areas ?? []),
  };
}

const matchesAny = (list, file) => list.some((m) => m.test(file));
const oneLine = (text) => String(text).replace(/\s+/g, " ").trim();

export function changedFiles(cwd, base, head) {
  if (!COMMIT_SHA_RE.test(String(base)) || !COMMIT_SHA_RE.test(String(head))) {
    throw new Error("GRDR-DEV-0013 base and head must be full commit SHAs");
  }
  const out = execFileSync(
    "git",
    ["--no-replace-objects", "-c", "core.quotepath=false", "diff", "--name-only", "--no-renames", "--end-of-options", `${base}...${head}`, "--"],
    { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
  );
  const files = out.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (files.length === 0) throw new Error("GRDR-DEV-0013 the pull request diff is empty");
  return files;
}

// The labels of the pull request and of every issue it closes, since tier:* labels live on issues.
export function pullRequestLabels(response) {
  const pr = response?.data?.repository?.pullRequest;
  if (!pr) throw new Error("GRDR-DEV-0015 the pull request was not found");
  const names = (connection) => (connection?.nodes ?? []).map((node) => node?.name).filter((name) => typeof name === "string");
  const issueLabels = (pr.closingIssuesReferences?.nodes ?? []).flatMap((issue) => names(issue?.labels));
  return [...new Set([...names(pr.labels), ...issueLabels])];
}

// `policyRoot` is the tree whose .claude/risk-tiers.toml and security/trust-core.paths decide the
// risk lane: the base commit's copy in CI.
export function planLane({ event, files, labels = [], policyRoot = PLANNER_ROOT, jobs = loadCiJobs() }) {
  if (event !== PULL_REQUEST_EVENT) return { lane: "full", reason: `${event} event` };
  const label = labels.find((name) => jobs.fullLabels.has(name));
  if (label) return { lane: "full", reason: `label ${label}` };
  const gateFile = files.find((file) => matchesAny(jobs.fullPaths, file));
  if (gateFile) return { lane: "full", reason: `${gateFile} decides the lane` };
  const risk = classifyLane(files, { cwd: policyRoot });
  if (FULL_RISK_LANES.has(risk.lane)) {
    const [first] = risk.lane === "trust_core" ? risk.trustCoreFiles : risk.highFiles;
    return { lane: "full", reason: `${risk.lane} path ${first}` };
  }
  const groups = Object.fromEntries(jobs.groups.map(([name, globs]) => [name, files.some((file) => matchesAny(globs, file))]));
  return { lane: "scoped", reason: "no trust-core or high-tier path", groups };
}

export function formatLane(plan, jobs = loadCiJobs()) {
  const lines = [`lane=${plan.lane}`, `reason=${oneLine(plan.reason)}`];
  for (const [name] of jobs.groups) {
    lines.push(`${name}=${plan.lane === "full" || plan.groups[name] === true}`);
  }
  return lines;
}

export function dependentClosure(metadata, roots) {
  const members = new Set(metadata.packages.map((pkg) => pkg.name));
  const dependents = new Map();
  for (const pkg of metadata.packages) {
    for (const dep of pkg.dependencies ?? []) {
      if (!members.has(dep.name) || dep.name === pkg.name) continue;
      if (!dependents.has(dep.name)) dependents.set(dep.name, new Set());
      dependents.get(dep.name).add(pkg.name);
    }
  }
  const seen = new Set();
  const stack = roots.filter((name) => members.has(name));
  while (stack.length > 0) {
    const name = stack.pop();
    if (seen.has(name)) continue;
    seen.add(name);
    stack.push(...(dependents.get(name) ?? []));
  }
  return [...seen].sort();
}

// rust.file_packages comes first, so a file a package reads is tested even where
// rust.unaffected would drop it.
export function planRust({ files, cwd = process.cwd(), jobs = loadCiJobs(), metadata }) {
  const roots = new Set();
  const rest = [];
  for (const file of files) {
    const dirs = jobs.filePackages.get(file.toLowerCase());
    if (!dirs) {
      rest.push(file);
      continue;
    }
    for (const dir of dirs) {
      const [name] = discoverTouchedCrates([`${dir}/Cargo.toml`], cwd);
      if (!name) return { scope: "workspace", reason: `${file} is read by ${dir}, which is not a package` };
      roots.add(name);
    }
  }
  const relevant = rest.filter((file) => !matchesAny(jobs.rustUnaffected, file));
  const inCrate = (file) => CRATE_DIR_RE.test(file) && discoverTouchedCrates([file], cwd).length > 0;
  const unmapped = relevant.find((file) => !inCrate(file));
  if (unmapped) return { scope: "workspace", reason: `${unmapped} is outside any crate` };
  for (const name of discoverTouchedCrates(relevant, cwd)) roots.add(name);
  if (roots.size === 0) return { scope: "none", reason: "no Rust package changed" };
  return { scope: "packages", reason: `${roots.size} touched`, packages: dependentClosure(metadata, [...roots]) };
}

export function formatRust(plan) {
  const packages = plan.scope === "packages" ? plan.packages : [];
  const args = plan.scope === "workspace" ? "--workspace" : packages.map((name) => `-p ${name}`).join(" ");
  return [`scope=${plan.scope}`, `reason=${oneLine(plan.reason)}`, `args=${args}`, `packages=,${packages.join(",")},`];
}

export function planLight({ files, cwd = process.cwd(), jobs = loadCiJobs(), areas = loadAreas() }) {
  const wanted = areas.filter((area) => jobs.lightAreas.has(area.name));
  const lane = { changedFiles: files, changedRustFiles: [], touchedCrates: [], needsCargoDeny: false, needsArchCheck: false };
  return planVerify(cwd, lane, wanted);
}

function readCargoMetadata(cwd) {
  const out = execFileSync("cargo", ["metadata", "--format-version", "1", "--no-deps", "--locked"], {
    cwd,
    encoding: "utf8",
    maxBuffer: CARGO_METADATA_MAX_BYTES,
    stdio: ["ignore", "pipe", "inherit"],
  });
  return JSON.parse(out);
}

function readPullRequestLabels(repo, pr) {
  if (!GH_REPO_RE.test(String(repo)) || !PR_NUMBER_RE.test(String(pr))) {
    throw new Error("GRDR-DEV-0015 a pull request plan needs --repo <owner/name> and --pr <number>");
  }
  const [owner, name] = repo.split("/");
  const out = execFileSync(
    "gh",
    ["api", "graphql", "-f", `query=${LABELS_QUERY}`, "-f", `owner=${owner}`, "-f", `name=${name}`, "-F", `number=${pr}`],
    { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
  );
  return pullRequestLabels(JSON.parse(out));
}

function runSteps(cwd, steps) {
  const failed = [];
  for (const step of steps) {
    for (const [cmd, ...args] of step.commands) {
      console.log(`# ${step.area}: ${[cmd, ...args].join(" ")}`);
      const result = spawnSync(cmd, args, { cwd, stdio: "inherit", shell: false });
      if (result.status !== 0) failed.push(`${step.area}: ${[cmd, ...args].join(" ")}`);
    }
  }
  for (const line of failed) console.error(`GRDR-DEV-0014 light gate failed: ${line}`);
  return failed.length === 0 ? 0 : 1;
}

function getFlag(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < argv.length) return argv[idx + 1];
  const pref = argv.find((a) => a.startsWith(`${flag}=`));
  return pref ? pref.slice(flag.length + 1) : fallback;
}

function laneCommand(argv, cwd, jobs) {
  const event = getFlag(argv, "--event", PULL_REQUEST_EVENT);
  let plan;
  try {
    const isPullRequest = event === PULL_REQUEST_EVENT;
    const files = isPullRequest ? changedFiles(cwd, getFlag(argv, "--base", ""), getFlag(argv, "--head", "")) : [];
    const labels = isPullRequest ? readPullRequestLabels(getFlag(argv, "--repo", ""), getFlag(argv, "--pr", "")) : [];
    plan = planLane({ event, files, labels, jobs });
  } catch (err) {
    plan = { lane: "full", reason: `cannot scope the change, so running everything (${err.message})` };
  }
  console.log(formatLane(plan, jobs).join("\n"));
  return 0;
}

function rustCommand(argv, cwd, jobs) {
  let plan;
  try {
    const files = changedFiles(cwd, getFlag(argv, "--base", ""), getFlag(argv, "--head", ""));
    plan = planRust({ files, cwd, jobs, metadata: readCargoMetadata(cwd) });
  } catch (err) {
    plan = { scope: "workspace", reason: `cannot scope the change (${err.message})` };
  }
  console.log(formatRust(plan).join("\n"));
  return 0;
}

function lightCommand(argv, cwd, jobs) {
  const files = changedFiles(cwd, getFlag(argv, "--base", ""), getFlag(argv, "--head", ""));
  const steps = planLight({ files, cwd, jobs });
  if (!argv.includes("--run")) {
    for (const step of steps) console.log([`# ${step.area}`, ...step.commands.map((args) => args.join(" "))].join("\n"));
    return 0;
  }
  return runSteps(cwd, steps);
}

const COMMANDS = { lane: laneCommand, rust: rustCommand, light: lightCommand };

// A ci-jobs.json that does not load exits non-zero, which fails the CI step instead of leaving
// the job outputs empty.
function main(argv) {
  const [sub, ...rest] = argv;
  const command = COMMANDS[sub];
  if (!command) {
    console.error("Usage: ci-plan.mjs <lane|rust|light> --base <sha> --head <sha> [--event <name>] [--repo <owner/name> --pr <number>] [--cwd <dir>] [--jobs <ci-jobs.json>] [--run]");
    return 2;
  }
  let jobs;
  try {
    jobs = loadCiJobs(readFileSync(getFlag(rest, "--jobs", JOBS_PATH), "utf8"));
  } catch (err) {
    console.error(`GRDR-DEV-0012 cannot read ci-jobs.json: ${err.message}`);
    return 1;
  }
  return command(rest, resolve(getFlag(rest, "--cwd", process.cwd())), jobs);
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  process.exitCode = main(process.argv.slice(2));
}
