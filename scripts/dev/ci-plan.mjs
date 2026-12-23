// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Decides which CI jobs a pull request runs (ADR-0060): the full matrix for trust-core and
// high-tier changes, otherwise the scoped lane, whose Rust job tests the touched crates and their
// dependents with the same touched-crate logic as build-pool verify.

import { execFileSync, spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { globSpecToMatcher } from "../../.claude/hooks/security-audit-glob.mjs";
import { classifyLane, discoverTouchedCrates } from "./risk-lane.mjs";
import { loadAreas, planVerify } from "./verify-plan.mjs";

const JOBS_PATH = new URL("../../.github/ci-jobs.json", import.meta.url);
const COMMIT_SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const CRATE_DIR_RE = /^(?:crates|programs)\/[^/]+\//i;
const FULL_RISK_LANES = new Set(["trust_core", "high"]);
const PULL_REQUEST_EVENT = "pull_request";
const CARGO_METADATA_MAX_BYTES = 64 * 1024 * 1024;

function matchers(globs, label) {
  if (!Array.isArray(globs) || globs.some((glob) => typeof glob !== "string")) {
    throw new Error(`GRDR-DEV-0012 ci-jobs.json ${label} must be a list of globs`);
  }
  return globs.map((glob) => globSpecToMatcher(glob)).filter(Boolean);
}

export function loadCiJobs(text = readFileSync(JOBS_PATH, "utf8")) {
  const raw = JSON.parse(text);
  return {
    fullLabels: new Set(raw.full?.labels ?? []),
    fullPaths: matchers(raw.full?.paths ?? [], "full.paths"),
    groups: Object.entries(raw.groups ?? {}).map(([name, globs]) => [name, matchers(globs, `groups.${name}`)]),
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

export function planLane({ event, files, labels = [], cwd = process.cwd(), jobs = loadCiJobs() }) {
  if (event !== PULL_REQUEST_EVENT) return { lane: "full", reason: `${event} event` };
  const label = labels.find((name) => jobs.fullLabels.has(name));
  if (label) return { lane: "full", reason: `label ${label}` };
  const gateFile = files.find((file) => matchesAny(jobs.fullPaths, file));
  if (gateFile) return { lane: "full", reason: `${gateFile} decides the lane` };
  const risk = classifyLane(files, { cwd });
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

export function planRust({ files, cwd = process.cwd(), jobs = loadCiJobs(), metadata }) {
  const relevant = files.filter((file) => !matchesAny(jobs.rustUnaffected, file));
  const inCrate = (file) => CRATE_DIR_RE.test(file) && discoverTouchedCrates([file], cwd).length > 0;
  const unmapped = relevant.find((file) => !inCrate(file));
  if (unmapped) return { scope: "workspace", reason: `${unmapped} is outside any crate` };
  const touched = discoverTouchedCrates(relevant, cwd);
  if (touched.length === 0) return { scope: "none", reason: "no Rust package changed" };
  return { scope: "packages", reason: `${touched.length} touched`, packages: dependentClosure(metadata, touched) };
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

function parseLabels(text) {
  const labels = JSON.parse(text || "[]") ?? [];
  if (!Array.isArray(labels) || labels.some((name) => typeof name !== "string")) {
    throw new Error("GRDR-DEV-0015 --labels must be a JSON list of label names");
  }
  return labels;
}

function getFlag(argv, flag, fallback) {
  const idx = argv.indexOf(flag);
  if (idx !== -1 && idx + 1 < argv.length) return argv[idx + 1];
  const pref = argv.find((a) => a.startsWith(`${flag}=`));
  return pref ? pref.slice(flag.length + 1) : fallback;
}

function laneCommand(argv, cwd) {
  const event = getFlag(argv, "--event", PULL_REQUEST_EVENT);
  const jobs = loadCiJobs();
  let plan;
  try {
    const files = event === PULL_REQUEST_EVENT ? changedFiles(cwd, getFlag(argv, "--base", ""), getFlag(argv, "--head", "")) : [];
    plan = planLane({ event, files, labels: parseLabels(getFlag(argv, "--labels", "[]")), cwd, jobs });
  } catch (err) {
    plan = { lane: "full", reason: `cannot scope the change, so running everything (${err.message})` };
  }
  console.log(formatLane(plan, jobs).join("\n"));
  return 0;
}

function rustCommand(argv, cwd) {
  let plan;
  try {
    const files = changedFiles(cwd, getFlag(argv, "--base", ""), getFlag(argv, "--head", ""));
    plan = planRust({ files, cwd, metadata: readCargoMetadata(cwd) });
  } catch (err) {
    plan = { scope: "workspace", reason: `cannot scope the change (${err.message})` };
  }
  console.log(formatRust(plan).join("\n"));
  return 0;
}

function lightCommand(argv, cwd) {
  const files = changedFiles(cwd, getFlag(argv, "--base", ""), getFlag(argv, "--head", ""));
  const steps = planLight({ files, cwd });
  if (!argv.includes("--run")) {
    for (const step of steps) console.log([`# ${step.area}`, ...step.commands.map((args) => args.join(" "))].join("\n"));
    return 0;
  }
  return runSteps(cwd, steps);
}

const COMMANDS = { lane: laneCommand, rust: rustCommand, light: lightCommand };

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const [sub, ...rest] = process.argv.slice(2);
  const command = COMMANDS[sub];
  if (!command) {
    console.error("Usage: ci-plan.mjs <lane|rust|light> --base <sha> --head <sha> [--event <name>] [--labels <json>] [--cwd <dir>] [--run]");
    process.exitCode = 2;
  } else {
    process.exitCode = command(rest, resolve(getFlag(rest, "--cwd", process.cwd())));
  }
}
