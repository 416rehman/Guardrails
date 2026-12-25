// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for scripts/dev/batch-audit.mjs covering wave bucketing and thresholds.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { checkBatchAuditDue, collectWavePlan, markWatermark } from "./audit-due.mjs";
import { writeWaveManifest } from "./batch-audit.mjs";

const REPO_ROOT = resolve(import.meta.dirname, "../..");

function makeWaveRepo(t) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-wave-repo-"));
  const stateDir = mkdtempSync(join(tmpdir(), "grdr-wave-state-"));
  t.after(() => {
    rmSync(dir, { recursive: true, force: true });
    rmSync(stateDir, { recursive: true, force: true });
  });
  const git = (...args) => execFileSync("git", args, { cwd: dir, encoding: "utf8" });
  git("init", "-b", "main");
  git("config", "user.name", "Test");
  git("config", "user.email", "test@example.com");
  mkdirSync(join(dir, ".claude"), { recursive: true });
  mkdirSync(join(dir, "security"), { recursive: true });
  mkdirSync(join(dir, "crates/grdr-crypto/src"), { recursive: true });
  mkdirSync(join(dir, "web/apps/console/src"), { recursive: true });
  mkdirSync(join(dir, "scripts"), { recursive: true });
  writeFileSync(join(dir, ".claude/risk-tiers.toml"), readFileSync(join(REPO_ROOT, ".claude/risk-tiers.toml"), "utf8"));
  writeFileSync(join(dir, "security/trust-core.paths"), readFileSync(join(REPO_ROOT, "security/trust-core.paths"), "utf8"));
  git("add", ".");
  git("commit", "-m", "chore: base");
  const baseSha = git("rev-parse", "HEAD").trim();
  return { dir, stateDir, git, baseSha };
}

test("buckets mixed wave commits into trust-core-security, architecture-review, and ui-visual-sweep", (t) => {
  const { dir, stateDir, git, baseSha } = makeWaveRepo(t);
  for (let i = 0; i < 10; i += 1) {
    writeFileSync(join(dir, "crates/grdr-crypto/src/lib.rs"), `pub fn f${i}() {}\n`, "utf8");
    git("add", ".");
    git("commit", "-m", `feat(crypto): commit ${i}`);
  }
  writeFileSync(join(dir, "web/apps/console/src/View.tsx"), "export const V = 1;\n", "utf8");
  git("add", ".");
  git("commit", "-m", "feat(web): view");

  writeFileSync(join(dir, "scripts/helper.mjs"), "export const h = 1;\n", "utf8");
  git("add", ".");
  git("commit", "-m", "chore(scripts): helper");

  const env = { ...process.env, GRDR_SHIP_STATE_DIR: stateDir };
  const plan = collectWavePlan({ repoRoot: dir, sinceSha: baseSha, env });
  assert.equal(plan.totalCommits, 12);
  assert.equal(plan.trustCoreCommits, 10);
  assert.equal(plan.due, true);
  assert.deepEqual(plan.buckets["trust-core-security"].files, ["crates/grdr-crypto/src/lib.rs"]);
  assert.deepEqual(plan.buckets["ui-visual-sweep"].files, ["web/apps/console/src/View.tsx"]);
  assert.deepEqual(plan.buckets["architecture-review"].files, ["scripts/helper.mjs"]);

  const waveDir = writeWaveManifest(plan, { repoRoot: dir, stateDir });
  assert.equal(existsSync(join(waveDir, "manifest.json")), true);
  assert.equal(existsSync(join(waveDir, "trust-core-security.prompt.md")), true);
  const promptText = readFileSync(join(waveDir, "trust-core-security.prompt.md"), "utf8");
  assert.match(promptText, /Group similar bugs or pattern defects/);

  const dueRes = checkBatchAuditDue({ repoRoot: dir, stateDir, env });
  assert.equal(dueRes.due, true);
  assert.equal(existsSync(join(stateDir, "batch-audit-due.json")), true);

  markWatermark({ stateDir, sha: plan.headSha, waveId: plan.waveId, summary: "wave passed" });
  assert.equal(existsSync(join(stateDir, "batch-audit-due.json")), false);
  const nextPlan = collectWavePlan({ repoRoot: dir, env });
  assert.equal(nextPlan.totalCommits, 0);
  assert.equal(nextPlan.due, false);
});

test("chunks bucket diff generation past 120 files without silently truncating", (t) => {
  const { dir, stateDir, git, baseSha } = makeWaveRepo(t);
  for (let i = 0; i < 130; i += 1) {
    const pad = String(i).padStart(3, "0");
    writeFileSync(join(dir, `crates/grdr-crypto/src/f${pad}.rs`), `pub fn f${pad}() -> usize { ${i} }\n`, "utf8");
  }
  git("add", ".");
  git("commit", "-m", "feat(crypto): touch 130 files");

  const env = { ...process.env, GRDR_SHIP_STATE_DIR: stateDir };
  const plan = collectWavePlan({ repoRoot: dir, sinceSha: baseSha, env });
  const waveDir = writeWaveManifest(plan, { repoRoot: dir, stateDir });
  const diffText = readFileSync(join(waveDir, "trust-core-security.diff"), "utf8");
  assert.match(diffText, /crates\/grdr-crypto\/src\/f000\.rs/);
  assert.match(diffText, /crates\/grdr-crypto\/src\/f129\.rs/);
});
