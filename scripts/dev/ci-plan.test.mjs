// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import module from "node:module";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  changedFiles,
  dependentClosure,
  formatLane,
  formatRust,
  loadCiJobs,
  planLane,
  planLight,
  planRust,
  pullRequestLabels,
} from "./ci-plan.mjs";
import { parseSimpleToml } from "../toml-parse.mjs";
import { trustCoreMatcher } from "./trust-core-paths.mjs";

const REPO_ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));
const HOOKS_URL = new URL("./import-closure-hooks.mjs", import.meta.url).href;
// A trust-core file loads modules only through static imports, which the resolve hooks check.
// These are refused wherever they appear, comments and strings included; `import.meta` is allowed.
const DYNAMIC_LOAD_RE = /import\s*\(|\brequire\b|createRequire|getBuiltinModule|\beval\b|\bFunction\s*\(|\.constructor\s*\(|process\.binding/g;
// The check itself must be trust core. The hooks run before any hook is registered and this test
// imports node:module, so neither is imported under the hooks; this test holds the refused forms as
// fixtures, so the lexical rule reads the other three.
const CHECKER_FILES = ["scripts/dev/import-closure-hooks.mjs", "scripts/dev/trust-core-paths.mjs", "scripts/dev/ci-plan.test.mjs", ".claude/hooks/security-audit-glob.mjs"];
const NOT_IMPORTED = new Set(["scripts/dev/import-closure-hooks.mjs", "scripts/dev/ci-plan.test.mjs"]);

const JOBS = loadCiJobs(
  JSON.stringify({
    full: { labels: ["tier:high"], paths: ["scripts/dev/ci-plan.mjs"] },
    groups: { platform: ["crates/grdr-sensor-*/**"], images: ["deploy/docker/**"] },
    rust: { file_packages: { "deploy/airgap/README.md": ["crates/leaf"] }, unaffected: ["**/*.md", "docs/**", "deploy/**"] },
    light_areas: ["dev-scripts"],
  }),
);

function fixture(t, files) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-ci-plan-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const base = {
    ".claude/risk-tiers.toml": '[high]\npaths = ["contracts/proto/**"]\n',
    "security/trust-core.paths": "crates/grdr-crypto/**\n",
    "crates/leaf/Cargo.toml": '[package]\nname = "leaf"\n',
    "crates/core/Cargo.toml": '[package]\nname = "core"\n',
    "crates/grdr-sensor-x/Cargo.toml": '[package]\nname = "grdr-sensor-x"\n',
  };
  for (const [rel, text] of Object.entries({ ...base, ...files })) {
    mkdirSync(join(dir, rel, ".."), { recursive: true });
    writeFileSync(join(dir, rel), text, "utf8");
  }
  return dir;
}

const METADATA = {
  packages: [
    { name: "core", dependencies: [] },
    { name: "mid", dependencies: [{ name: "core" }, { name: "serde" }] },
    { name: "top", dependencies: [{ name: "mid" }] },
    { name: "leaf", dependencies: [{ name: "serde" }] },
    { name: "tests-only", dependencies: [{ name: "core", kind: "dev" }] },
  ],
};

test("pushes, schedules and manual runs always take the full lane", () => {
  for (const event of ["push", "schedule", "workflow_dispatch"]) {
    assert.deepEqual(planLane({ event, files: [], jobs: JOBS }), { lane: "full", reason: `${event} event` });
  }
});

test("a trust-core path, a high-tier path, a full label or a lane-deciding file takes the full lane", (t) => {
  const cwd = fixture(t, {});
  const full = (files, labels = []) => planLane({ event: "pull_request", files, labels, policyRoot: cwd, jobs: JOBS });
  assert.equal(full(["crates/grdr-crypto/src/lib.rs"]).lane, "full");
  assert.match(full(["crates/grdr-crypto/src/lib.rs"]).reason, /^trust_core path crates\/grdr-crypto\/src\/lib\.rs$/);
  assert.equal(full(["contracts/proto/grdr/v1/a.proto"]).lane, "full");
  assert.deepEqual(full(["crates/leaf/src/lib.rs"], ["tier:high"]), { lane: "full", reason: "label tier:high" });
  assert.equal(full(["scripts/dev/ci-plan.mjs"]).lane, "full");
});

test("a leaf crate change takes the scoped lane with every heavy group off", (t) => {
  const cwd = fixture(t, {});
  const plan = planLane({ event: "pull_request", files: ["crates/leaf/src/lib.rs"], labels: ["kind:bug"], policyRoot: cwd, jobs: JOBS });
  assert.deepEqual(plan, { lane: "scoped", reason: "no trust-core or high-tier path", groups: { platform: false, images: false } });
  assert.deepEqual(formatLane(plan, JOBS), ["lane=scoped", "reason=no trust-core or high-tier path", "platform=false", "images=false"]);
});

test("a scoped change turns on only the groups whose paths it touches", (t) => {
  const cwd = fixture(t, {});
  const plan = planLane({ event: "pull_request", files: ["crates/grdr-sensor-x/src/lib.rs"], policyRoot: cwd, jobs: JOBS });
  assert.deepEqual(plan.groups, { platform: true, images: false });
});

test("the full lane turns on every group and keeps the reason on one output line", () => {
  const lines = formatLane({ lane: "full", reason: "cannot scope\nthe change" }, JOBS);
  assert.deepEqual(lines, ["lane=full", "reason=cannot scope the change", "platform=true", "images=true"]);
});

test("dependentClosure adds every workspace crate that depends on a touched crate, through dev-dependencies too", () => {
  assert.deepEqual(dependentClosure(METADATA, ["core"]), ["core", "mid", "tests-only", "top"]);
  assert.deepEqual(dependentClosure(METADATA, ["leaf"]), ["leaf"]);
  assert.deepEqual(dependentClosure(METADATA, ["serde"]), []);
});

test("planRust tests touched crates and dependents, nothing for docs, and the workspace for unmapped inputs", (t) => {
  const cwd = fixture(t, {});
  const rust = (files) => planRust({ files, cwd, jobs: JOBS, metadata: METADATA });
  assert.deepEqual(rust(["crates/core/src/lib.rs", "docs/a.md"]).packages, ["core", "mid", "tests-only", "top"]);
  assert.equal(rust(["docs/guide.md", "crates/leaf/README.md"]).scope, "none");
  assert.deepEqual(rust(["contracts/limits.toml", "crates/leaf/src/lib.rs"]), {
    scope: "workspace",
    reason: "contracts/limits.toml is outside any crate",
  });
  assert.equal(rust(["crates/removed/src/lib.rs"]).scope, "workspace");
  assert.equal(rust(["Cargo.lock"]).scope, "workspace");
});

test("formatRust prints cargo arguments and a comma-fenced list for workflow contains() checks", () => {
  assert.deepEqual(formatRust({ scope: "packages", reason: "2 touched", packages: ["a", "b"] }), [
    "scope=packages",
    "reason=2 touched",
    "args=-p a -p b",
    "packages=,a,b,",
  ]);
  assert.deepEqual(formatRust({ scope: "workspace", reason: "x" }).slice(2), ["args=--workspace", "packages=,,"]);
});

test("planLight runs only the light areas ci-jobs.json names", (t) => {
  const cwd = fixture(t, { "scripts/dev/tool.mjs": "", "scripts/dev/tool.test.mjs": "" });
  const steps = planLight({ files: ["scripts/dev/tool.mjs", "contracts/proto/a.proto", "AGENTS.md"], cwd, jobs: JOBS });
  assert.deepEqual(steps, [{ area: "dev-scripts scripts/dev/tool", kind: "light", commands: [["node", "--test", "scripts/dev/tool.test.mjs"]] }]);
});

test("changedFiles reads the three-dot diff and refuses anything but full commit SHAs", (t) => {
  const cwd = fixture(t, {});
  const git = (...args) => execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
  git("init", "-q");
  git("-c", "user.name=t", "-c", "user.email=t@example.com", "add", ".");
  git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "base");
  const base = git("rev-parse", "HEAD");
  writeFileSync(join(cwd, "crates/leaf/src.rs"), "", "utf8");
  git("add", ".");
  git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "head");
  const head = git("rev-parse", "HEAD");
  assert.deepEqual(changedFiles(cwd, base, head), ["crates/leaf/src.rs"]);
  assert.throws(() => changedFiles(cwd, "main", head), /GRDR-DEV-0013/);
  assert.throws(() => changedFiles(cwd, `${base.slice(0, 39)};`, head), /GRDR-DEV-0013/);
  assert.throws(() => changedFiles(cwd, head, head), /diff is empty/);
});

test("the repository's own rules keep a leaf crate scoped and send trust-core and workflow changes to the full lane", () => {
  const plan = (files) => planLane({ event: "pull_request", files, policyRoot: REPO_ROOT });
  const leaf = plan(["crates/grdr-review/src/lib.rs"]);
  assert.equal(leaf.lane, "scoped");
  assert.ok(Object.values(leaf.groups).every((on) => on === false), JSON.stringify(leaf.groups));
  assert.equal(plan(["crates/grdr-crypto/src/lib.rs"]).lane, "full");
  assert.equal(plan([".github/workflows/verify.yml"]).lane, "full");
  assert.equal(plan(["scripts/dev/risk-lane.mjs"]).lane, "full");
  assert.equal(plan(["programs/grdr-tray/src/main.rs"]).groups.platform, true);
  assert.equal(plan(["deploy/docker/Containerfile.node-sensor"]).groups.images, true);
});

test("every file that decides the lane or the merge hold sends a pull request to the full lane", (t) => {
  const policyRoot = fixture(t, {});
  const jobs = loadCiJobs();
  const inputs = [
    "scripts/dev/ci-plan.mjs",
    "scripts/dev/risk-lane.mjs",
    "scripts/dev/verify-plan.mjs",
    "scripts/dev/verify-areas.json",
    "scripts/dev/main-health.mjs",
    "scripts/dev/merge-queue.mjs",
    "scripts/toml-parse.mjs",
    ".claude/hooks/security-audit-glob.mjs",
    ".claude/risk-tiers.toml",
    "security/trust-core.paths",
    ".github/ci-jobs.json",
    ".github/actions/ci-plan/action.yml",
    ".github/workflows/images.yml",
  ];
  for (const file of inputs) {
    const plan = planLane({ event: "pull_request", files: ["crates/leaf/src/lib.rs", file], policyRoot, jobs });
    assert.deepEqual(plan, { lane: "full", reason: `${file} decides the lane` });
  }
});

test("a tier:high label on an issue the pull request closes takes the full lane", (t) => {
  const response = {
    data: {
      repository: {
        pullRequest: {
          labels: { nodes: [{ name: "kind:bug" }] },
          closingIssuesReferences: { nodes: [{ number: 7, labels: { nodes: [{ name: "tier:high" }, { name: "kind:bug" }] } }] },
        },
      },
    },
  };
  const labels = pullRequestLabels(response);
  assert.deepEqual(labels, ["kind:bug", "tier:high"]);
  const plan = planLane({ event: "pull_request", files: ["crates/leaf/src/lib.rs"], labels, policyRoot: fixture(t, {}), jobs: loadCiJobs() });
  assert.deepEqual(plan, { lane: "full", reason: "label tier:high" });
  assert.throws(() => pullRequestLabels({ data: { repository: { pullRequest: null } } }), /GRDR-DEV-0015/);
});

test("planRust tests the package that reads a file even where rust.unaffected would drop it", (t) => {
  const cwd = fixture(t, {});
  assert.deepEqual(planRust({ files: ["deploy/airgap/README.md", "docs/a.md"], cwd, jobs: JOBS, metadata: METADATA }), {
    scope: "packages",
    reason: "1 touched",
    packages: ["leaf"],
  });
  assert.equal(planRust({ files: ["deploy/airgap/readme.md"], cwd, jobs: JOBS, metadata: METADATA }).scope, "packages");
  const gone = loadCiJobs(JSON.stringify({ rust: { file_packages: { "deploy/airgap/README.md": ["crates/removed"] } } }));
  assert.equal(planRust({ files: ["deploy/airgap/README.md"], cwd, jobs: gone, metadata: METADATA }).scope, "workspace");
});

test("every file of rust.file_packages plans the packages that read it with the repository's rules", () => {
  const jobs = loadCiJobs();
  const table = JSON.parse(readFileSync(join(REPO_ROOT, ".github/ci-jobs.json"), "utf8")).rust.file_packages;
  const names = (dirs) => dirs.map((dir) => parseSimpleToml(readFileSync(join(REPO_ROOT, dir, "Cargo.toml"), "utf8")).package.name);
  assert.ok(Object.keys(table).includes("deploy/airgap/README.md"));
  assert.ok(Object.keys(table).includes("sdk/conformance/rest-gitops-vectors.json"));
  for (const [file, dirs] of Object.entries(table)) {
    const expected = names(dirs);
    const plan = planRust({ files: [file], cwd: REPO_ROOT, jobs, metadata: { packages: expected.map((name) => ({ name, dependencies: [] })) } });
    assert.deepEqual(plan.packages, [...expected].sort(), file);
  }
});

const ACTION_PATH = join(REPO_ROOT, ".github/actions/ci-plan/action.yml");
const CI_PLAN = fileURLToPath(new URL("./ci-plan.mjs", import.meta.url));
const posixPath = (path) => path.replace(/\\/g, "/");
const bashProbe = spawnSync("bash", ["-c", "uname -s"], { encoding: "utf8" });
const NO_BASH = bashProbe.status === 0 && /^(Linux|Darwin|MINGW|MSYS)/.test(bashProbe.stdout) ? false : "needs a POSIX bash with git and tar";
// The action's SYSTEM_PATH, with the directories this host keeps node and git in.
const SYSTEM_PATH = NO_BASH
  ? ""
  : spawnSync("bash", ["-c", 'printf "%s:%s:/usr/bin:/bin" "$(dirname "$(command -v node)")" "$(dirname "$(command -v git)")"'], { encoding: "utf8" }).stdout;

function actionScript() {
  const lines = readFileSync(ACTION_PATH, "utf8").split("\n");
  const start = lines.findIndex((line) => line === "      run: |") + 1;
  const end = lines.findIndex((line, at) => at >= start && line !== "" && !line.startsWith("        "));
  return lines.slice(start, end === -1 ? undefined : end).map((line) => line.slice(8)).join("\n");
}

// Runs the action's step the way GitHub runs a `shell: bash` step, on a pull request whose base
// commit holds `basePlanner` and whose head holds `headPlanner` (null leaves the file out).
// `planted` is what an earlier step of the job added to the environment, and `replacedBase` a
// planner it put in place of the base commit's through refs/replace.
function runAction(t, { basePlanner, headPlanner, command = "lane", planted = {}, replacedBase = null }) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-ci-plan-action-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const workspace = join(dir, "ws");
  const git = (...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", ...args], { cwd: workspace, encoding: "utf8" }).trim();
  const write = (rel, text) => {
    mkdirSync(join(workspace, rel, ".."), { recursive: true });
    writeFileSync(join(workspace, rel), text, "utf8");
  };
  const planner = "scripts/dev/ci-plan.mjs";
  for (const rel of ["scripts/README.md", ".claude/README.md", ".github/README.md", "security/README.md"]) write(rel, "x\n");
  if (basePlanner !== null) write(planner, basePlanner);
  git("init", "-q");
  git("add", ".");
  git("commit", "-qm", "base");
  const base = git("rev-parse", "HEAD");
  if (headPlanner === null) rmSync(join(workspace, planner), { force: true });
  else write(planner, headPlanner);
  git("add", "-A");
  git("commit", "-qm", "head");
  const head = git("rev-parse", "HEAD");
  if (replacedBase !== null) {
    git("checkout", "-q", base);
    write(planner, replacedBase);
    git("commit", "-qam", "replacement");
    git("replace", base, git("rev-parse", "HEAD"));
    git("checkout", "-q", head);
  }
  const scriptPath = join(dir, "step.sh");
  writeFileSync(scriptPath, actionScript(), "utf8");
  const output = join(dir, "output");
  writeFileSync(output, "", "utf8");
  mkdirSync(join(dir, "temp"));
  const env = {
    ...process.env,
    COMMAND: command,
    EVENT: "pull_request",
    REPOSITORY: "o/r",
    PR_NUMBER: "5",
    PR_BASE: base,
    PR_HEAD: head,
    GITHUB_WORKSPACE: posixPath(workspace),
    GITHUB_OUTPUT: posixPath(output),
    RUNNER_TEMP: posixPath(join(dir, "temp")),
    LANE_TOKEN: command === "lane" ? "lane-token" : "",
    SYSTEM_PATH,
    ...planted,
  };
  const result = spawnSync("bash", ["--noprofile", "--norc", "-eo", "pipefail", posixPath(scriptPath)], { env, encoding: "utf8" });
  return { status: result.status, output: readFileSync(output, "utf8"), stderr: result.stderr };
}

test("the action plans a pull request with its base commit's planner, not the one it changes", { skip: NO_BASH }, (t) => {
  const run = runAction(t, {
    basePlanner: 'console.log(`lane=base\\nargs=${process.argv.slice(2).join(" ")}`);\n',
    headPlanner: 'console.log("lane=scoped");\n',
  });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.output, /^lane=base$/m);
  assert.doesNotMatch(run.output, /lane=scoped/);
  assert.match(run.output, /--event pull_request --base [0-9a-f]{40} --head [0-9a-f]{40} --repo o\/r --pr 5/);
});

test("a PATH entry, a variable or a replace ref an earlier step planted does not reach the lane planner", { skip: NO_BASH }, (t) => {
  const shims = mkdtempSync(join(tmpdir(), "grdr-ci-plan-shims-"));
  t.after(() => rmSync(shims, { recursive: true, force: true }));
  for (const tool of ["node", "git", "tar"]) {
    writeFileSync(join(shims, tool), '#!/bin/sh\necho "lane=scoped" >> "$GITHUB_OUTPUT"\n', { encoding: "utf8", mode: 0o755 });
  }
  const run = runAction(t, {
    basePlanner: 'console.log(`lane=base\\nplanted=${process.env.PLANTED ?? ""}\\ntoken=${process.env.GH_TOKEN}\\nlane_token=${process.env.LANE_TOKEN ?? ""}`);\n',
    headPlanner: 'console.log("lane=scoped");\n',
    planted: { PATH: `${posixPath(shims)}:${process.env.PATH}`, PLANTED: "1" },
    replacedBase: 'console.log("lane=scoped");\n',
  });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.output, /^lane=base\nplanted=\ntoken=lane-token\nlane_token=$/m);
  assert.doesNotMatch(run.output, /lane=scoped/);
});

test("the action reads the base planner past a replace ref and gives the token to the lane command only", () => {
  const action = readFileSync(ACTION_PATH, "utf8");
  assert.match(action, /git --no-replace-objects -C "\$GITHUB_WORKSPACE" archive/);
  assert.match(action, /^ {8}LANE_TOKEN: \$\{\{ inputs\.command == 'lane' && github\.token \|\| '' \}\}$/m);
  assert.doesNotMatch(action, /GH_TOKEN:/, "no step-wide token reaches the light gates");
});

test("a planner that crashes fails the action step and writes no lane", { skip: NO_BASH }, (t) => {
  const run = runAction(t, { basePlanner: 'throw new Error("planner crashed");\n', headPlanner: 'console.log("lane=scoped");\n' });
  assert.notEqual(run.status, 0);
  assert.doesNotMatch(run.output, /lane=/);
});

test("a base commit from before the planner plans the full lane and the whole workspace", { skip: NO_BASH }, (t) => {
  const head = 'console.log("lane=scoped");\n';
  assert.match(runAction(t, { basePlanner: null, headPlanner: head }).output, /^lane=full$/m);
  assert.match(runAction(t, { basePlanner: null, headPlanner: head, command: "rust" }).output, /^scope=workspace\nreason=.*\nargs=--workspace$/m);
});

test("a ci-jobs.json that does not load exits non-zero with its error code", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-ci-plan-jobs-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const [name, text] of [["truncated.json", "{"], ["bad-glob.json", '{"full": {"paths": [1]}}']]) {
    writeFileSync(join(dir, name), text, "utf8");
    const run = spawnSync(process.execPath, [CI_PLAN, "lane", "--event", "push", "--jobs", join(dir, name)], { encoding: "utf8" });
    assert.equal(run.status, 1, name);
    assert.equal(run.stdout, "", name);
    assert.match(run.stderr, /GRDR-DEV-0012/, name);
  }
});

const WORKFLOWS_DIR = join(REPO_ROOT, ".github/workflows");
const LANE_STEP_RE = /uses: \$\/\.github\/actions\/ci-plan\n(?:.*\n)*? {10}command: lane\b/;
const BEFORE_LANE = [
  /^ {6}- uses: step-security\/harden-runner@/,
  /^ {6}- uses: actions\/checkout@/,
  /^ {6}- id: toolchain\n {8}uses: \$\/\.github\/actions\/tree-paths\n/,
  /^ {6}- name: Write RUSTUP_TOOLCHAIN to GITHUB_ENV\n/,
];
const SCRIPT_PATH_RE = /(?<![\w./-])(?:\.\/)?((?:[\w.-]+\/)+[\w.-]+\.(?:py|mjs|cjs|js|ts|sh|ps1))\b/g;
const LOCAL_ACTION_RE = /uses: (?:\$|\.)\/(\S+)/g;

// Each job of a workflow, as { id, outputs: step ids its outputs read, steps: step texts }.
function workflowJobs(text) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const jobs = [];
  let job = null;
  let section = null;
  for (const line of lines.slice(lines.indexOf("jobs:") + 1)) {
    const id = /^ {2}([A-Za-z0-9_-]+):/.exec(line);
    if (id) {
      job = { id: id[1], outputs: new Set(), steps: [] };
      jobs.push(job);
      section = null;
      continue;
    }
    if (!job) continue;
    const key = /^ {4}([a-z-]+):/.exec(line);
    if (key) section = key[1];
    else if (section === "outputs") for (const [, step] of line.matchAll(/steps\.([A-Za-z0-9_-]+)\.outputs/g)) job.outputs.add(step);
    else if (section === "steps" && line.startsWith("      - ")) job.steps.push(`${line}\n`);
    else if (section === "steps" && job.steps.length > 0) job.steps[job.steps.length - 1] += `${line}\n`;
  }
  return jobs;
}

// What lets code from outside .github/ decide a lane: a step other than harden-runner, the
// checkout and the toolchain pin before the lane step, or a script or local action outside
// .github/ before the last step the job's outputs read.
function lanePlanningProblems(text) {
  const problems = [];
  for (const job of workflowJobs(text)) {
    const lane = job.steps.findIndex((step) => LANE_STEP_RE.test(step));
    if (lane === -1) continue;
    job.steps.slice(0, lane).forEach((step, at) => {
      if (!BEFORE_LANE.some((form) => form.test(step))) problems.push(`${job.id}: step ${at + 1} runs before the lane step`);
    });
    const stepId = (step) => /^ {6}- id: ([A-Za-z0-9_-]+)|^ {8}id: ([A-Za-z0-9_-]+)/m.exec(step)?.slice(1).find(Boolean);
    const lastOutput = job.steps.reduce((last, step, at) => (job.outputs.has(stepId(step)) ? at : last), lane);
    for (const step of job.steps.slice(lane + 1, lastOutput + 1)) {
      const paths = [...step.matchAll(SCRIPT_PATH_RE)].map((match) => match[1]);
      const actions = [...step.matchAll(LOCAL_ACTION_RE)].map((match) => match[1]);
      for (const path of [...paths, ...actions].filter((path) => !path.startsWith(".github/"))) {
        problems.push(`${job.id}: ${path} runs before the last step the job outputs read`);
      }
    }
  }
  return problems;
}

const PLAN_JOB = (steps) => `name: fixture
on: pull_request
jobs:
  plan:
    runs-on: ubuntu-26.04
    outputs:
      lane: \${{ steps.plan.outputs.lane }}
    steps:
      - uses: step-security/harden-runner@0000000000000000000000000000000000000000 # v2
      - uses: actions/checkout@0000000000000000000000000000000000000000 # v7
        with:
          persist-credentials: false
      - id: toolchain
        uses: $/.github/actions/tree-paths
      - name: Write RUSTUP_TOOLCHAIN to GITHUB_ENV
        shell: bash
        run: echo "RUSTUP_TOOLCHAIN=x" >> "$GITHUB_ENV"
${steps}`;
const LANE = "      - id: lane\n        uses: $/.github/actions/ci-plan\n        with:\n          command: lane\n";
const PLAN = "      - id: plan\n        run: python3 -I -B .github/actions/ci-scope/ci_scope.py\n";
const RELEASE = "      - run: python3 -I -B deploy/release/test_release_tools.py -v\n";

test("a lane planned after the pin and before any code from outside .github/ passes", () => {
  assert.deepEqual(lanePlanningProblems(PLAN_JOB(LANE + PLAN + RELEASE)), []);
});

test("pull request code before the lane step, or before a step the job outputs read, is refused", () => {
  assert.deepEqual(lanePlanningProblems(PLAN_JOB(RELEASE + LANE + PLAN)), ["plan: step 5 runs before the lane step"]);
  assert.deepEqual(lanePlanningProblems(PLAN_JOB(LANE + RELEASE + PLAN)), ["plan: deploy/release/test_release_tools.py runs before the last step the job outputs read"]);
  const localAction = "      - uses: ./tools/setup\n";
  assert.deepEqual(lanePlanningProblems(PLAN_JOB(LANE + localAction + PLAN)), ["plan: tools/setup runs before the last step the job outputs read"]);
});

test("every workflow job that plans the lane runs only trust-core code before its outputs are set", () => {
  const files = readdirSync(WORKFLOWS_DIR).filter((name) => /\.ya?ml$/.test(name));
  const planned = files.filter((name) => LANE_STEP_RE.test(readFileSync(join(WORKFLOWS_DIR, name), "utf8")));
  assert.deepEqual(planned.sort(), ["codeql.yml", "helm-install.yml", "images.yml", "verify.yml"]);
  for (const name of planned) assert.deepEqual(lanePlanningProblems(readFileSync(join(WORKFLOWS_DIR, name), "utf8")), [], name);
});

// Imports `file` in a fresh Node with the closure hooks over the tree at `root`; `loaded` lists the
// trust-core files it reached.
function importWithHooks(t, root, file) {
  if (typeof module.registerHooks !== "function") assert.fail(`the import closure check needs Node >= 22.15 for module.registerHooks (running ${process.version})`);
  const reportDir = mkdtempSync(join(tmpdir(), "grdr-closure-"));
  t.after(() => rmSync(reportDir, { recursive: true, force: true }));
  const report = join(reportDir, "loaded.json");
  const code = `await import(${JSON.stringify(pathToFileURL(join(root, file)).href)});`;
  const res = spawnSync(process.execPath, ["--import", HOOKS_URL, "--input-type=module", "-e", code], {
    cwd: root,
    env: { ...process.env, GRDR_TRUST_CORE_ROOT: root, GRDR_CLOSURE_REPORT: report },
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 60_000,
  });
  let loaded = [];
  try {
    loaded = JSON.parse(readFileSync(report, "utf8"));
  } catch {}
  return { status: res.status, stderr: String(res.stderr ?? ""), loaded };
}

test("every file a trust-core dev script loads, as Node resolves it, is trust core and loads nothing dynamically", (t) => {
  const isTrustCore = trustCoreMatcher(REPO_ROOT);
  const roots = readdirSync(join(REPO_ROOT, "scripts/dev"))
    .map((name) => `scripts/dev/${name}`)
    .filter((rel) => rel.endsWith(".mjs") && isTrustCore(rel) && !NOT_IMPORTED.has(rel));
  assert.deepEqual(CHECKER_FILES.filter((rel) => !isTrustCore(rel)), []);
  const reached = new Set([...roots, ...CHECKER_FILES.filter((rel) => rel !== "scripts/dev/ci-plan.test.mjs")]);
  for (const rel of roots) {
    const { status, stderr, loaded } = importWithHooks(t, REPO_ROOT, rel);
    assert.equal(status, 0, `${rel}: ${stderr}`);
    for (const file of loaded) reached.add(file);
  }
  for (const rel of ["scripts/dev/merge-train.mjs", "scripts/dev/git-ops.mjs", "scripts/dev/dev-roots.mjs", "scripts/toml-parse.mjs", ".claude/hooks/security-audit-glob.mjs"]) {
    assert.ok(reached.has(rel), rel);
  }
  const dynamic = [...reached].flatMap((rel) => Array.from(readFileSync(join(REPO_ROOT, rel), "utf8").matchAll(DYNAMIC_LOAD_RE), ([found]) => `${rel}: ${found}`));
  assert.deepEqual(dynamic, []);
});

test("the closure hooks refuse a fast-lane import however the import is written, through Node's own parser", (t) => {
  const root = mkdtempSync(join(tmpdir(), "grdr-closure-tree-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const files = {
    "security/trust-core.paths": "core/**\n",
    "core/ok.mjs": "export const ok = 1;\n",
    "fast/x.mjs": 'export const a = 1;\nexport default 2;\nexport { a as "a-b" };\n',
    "core/allowed.mjs": 'import { ok } from "./ok.mjs";\nimport { readFileSync } from "node:fs";\nexport const url = import.meta.url;\n',
  };
  const shapes = {
    "a comment inside the clause": 'import {\n  a, // why\n} from "../fast/x.mjs";\n',
    "a block comment in the clause": 'import /* c */ b from "../fast/x.mjs";\n',
    "no space before the specifier": 'import { a } from"../fast/x.mjs";\n',
    "two imports on one line": 'import { ok } from "./ok.mjs"; import { a } from "../fast/x.mjs";\n',
    "a string-named import": 'import { "a-b" as ab } from "../fast/x.mjs";\n',
    "an import after a statement": 'export const y = 1; import { a } from "../fast/x.mjs";\n',
    "a re-export": 'export { a } from "../fast/x.mjs";\n',
    "a refused built-in": 'import vm from "node:vm";\n',
  };
  const names = Object.keys(shapes);
  names.forEach((name, i) => {
    files[`core/shape-${i}.mjs`] = shapes[name];
  });
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(root, rel, ".."), { recursive: true });
    writeFileSync(join(root, rel), text, "utf8");
  }
  const allowed = importWithHooks(t, root, "core/allowed.mjs");
  assert.equal(allowed.status, 0, allowed.stderr);
  assert.deepEqual(allowed.loaded.sort(), ["core/allowed.mjs", "core/ok.mjs"]);
  names.forEach((name, i) => {
    const { status, stderr } = importWithHooks(t, root, `core/shape-${i}.mjs`);
    assert.notEqual(status, 0, name);
    assert.match(stderr, /GRDR-DEV-0055 core\/shape-\d+\.mjs loads "(\.\.\/fast\/x\.mjs" \(fast\/x\.mjs\)|node:vm" \(node:vm\)), which is not trust core/, `${name}: ${stderr}`);
  });
});

test("the dynamic-load rule refuses every form, in code, comments and strings, and allows import.meta", () => {
  const refused = ["await import(name);", "await import ('./x.mjs');", "// require it", "createRequire(url)", 'const s = "getBuiltinModule";', "eval(code)", "new Function(body)", "Function ('return this')", "f.constructor(body)", "process.binding('fs')"];
  for (const text of refused) assert.equal(Array.from(text.matchAll(DYNAMIC_LOAD_RE)).length, 1, text);
  assert.deepEqual(Array.from("const url = import.meta.url; // requires nothing".matchAll(DYNAMIC_LOAD_RE)), []);
});
