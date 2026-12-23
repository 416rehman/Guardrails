// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { changedFiles, dependentClosure, formatLane, formatRust, loadCiJobs, planLane, planLight, planRust } from "./ci-plan.mjs";

const REPO_ROOT = resolve(fileURLToPath(new URL("../..", import.meta.url)));

const JOBS = loadCiJobs(
  JSON.stringify({
    full: { labels: ["tier:high"], paths: ["scripts/dev/ci-plan.mjs"] },
    groups: { platform: ["crates/grdr-sensor-*/**"], images: ["deploy/docker/**"] },
    rust: { unaffected: ["**/*.md", "docs/**"] },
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
  const full = (files, labels = []) => planLane({ event: "pull_request", files, labels, cwd, jobs: JOBS });
  assert.equal(full(["crates/grdr-crypto/src/lib.rs"]).lane, "full");
  assert.match(full(["crates/grdr-crypto/src/lib.rs"]).reason, /^trust_core path crates\/grdr-crypto\/src\/lib\.rs$/);
  assert.equal(full(["contracts/proto/grdr/v1/a.proto"]).lane, "full");
  assert.deepEqual(full(["crates/leaf/src/lib.rs"], ["tier:high"]), { lane: "full", reason: "label tier:high" });
  assert.equal(full(["scripts/dev/ci-plan.mjs"]).lane, "full");
});

test("a leaf crate change takes the scoped lane with every heavy group off", (t) => {
  const cwd = fixture(t, {});
  const plan = planLane({ event: "pull_request", files: ["crates/leaf/src/lib.rs"], labels: ["kind:bug"], cwd, jobs: JOBS });
  assert.deepEqual(plan, { lane: "scoped", reason: "no trust-core or high-tier path", groups: { platform: false, images: false } });
  assert.deepEqual(formatLane(plan, JOBS), ["lane=scoped", "reason=no trust-core or high-tier path", "platform=false", "images=false"]);
});

test("a scoped change turns on only the groups whose paths it touches", (t) => {
  const cwd = fixture(t, {});
  const plan = planLane({ event: "pull_request", files: ["crates/grdr-sensor-x/src/lib.rs"], cwd, jobs: JOBS });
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
  const plan = (files) => planLane({ event: "pull_request", files, cwd: REPO_ROOT });
  const leaf = plan(["crates/grdr-review/src/lib.rs"]);
  assert.equal(leaf.lane, "scoped");
  assert.ok(Object.values(leaf.groups).every((on) => on === false), JSON.stringify(leaf.groups));
  assert.equal(plan(["crates/grdr-crypto/src/lib.rs"]).lane, "full");
  assert.equal(plan([".github/workflows/verify.yml"]).lane, "full");
  assert.equal(plan(["scripts/dev/risk-lane.mjs"]).lane, "full");
  assert.equal(plan(["programs/grdr-tray/src/main.rs"]).groups.platform, true);
  assert.equal(plan(["deploy/docker/Containerfile.node-sensor"]).groups.images, true);
});
