// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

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

const REPO_ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));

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

function actionScript() {
  const lines = readFileSync(ACTION_PATH, "utf8").split("\n");
  const start = lines.findIndex((line) => line === "      run: |") + 1;
  const end = lines.findIndex((line, at) => at >= start && line !== "" && !line.startsWith("        "));
  return lines.slice(start, end === -1 ? undefined : end).map((line) => line.slice(8)).join("\n");
}

// Runs the action's step the way GitHub runs a `shell: bash` step, on a pull request whose base
// commit holds `basePlanner` and whose head holds `headPlanner` (null leaves the file out).
function runAction(t, { basePlanner, headPlanner, command = "lane" }) {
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
