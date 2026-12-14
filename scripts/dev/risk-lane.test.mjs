// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for scripts/dev/risk-lane.mjs covering batched-wave bucket routing.

import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { classifyLane, isTestOnlyPath } from "./risk-lane.mjs";

const REPO_ROOT = resolve(import.meta.dirname, "../..");

function makeFixtureRepo(t) {
  const dir = mkdtempSync(join(tmpdir(), "grdr-lane-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  mkdirSync(join(dir, ".claude"), { recursive: true });
  mkdirSync(join(dir, "security"), { recursive: true });
  mkdirSync(join(dir, "crates/grdr-export/src"), { recursive: true });
  mkdirSync(join(dir, "crates/grdr-crypto/src"), { recursive: true });
  writeFileSync(join(dir, ".claude/risk-tiers.toml"), readFileSync(join(REPO_ROOT, ".claude/risk-tiers.toml"), "utf8"));
  writeFileSync(join(dir, "security/trust-core.paths"), readFileSync(join(REPO_ROOT, "security/trust-core.paths"), "utf8"));
  writeFileSync(join(dir, "crates/grdr-export/Cargo.toml"), '[package]\nname = "grdr-export"\nversion = "0.1.0"\n', "utf8");
  writeFileSync(join(dir, "crates/grdr-crypto/Cargo.toml"), '[package]\nname = "grdr-crypto"\nversion = "0.1.0"\n', "utf8");
  return dir;
}

test("routes trust_core and high files into trust-core-security wave bucket with 0 per-MR judges", (t) => {
  const dir = makeFixtureRepo(t);
  const cryptoRes = classifyLane(["crates/grdr-crypto/src/lib.rs"], { cwd: dir, diffLines: 12 });
  assert.equal(cryptoRes.lane, "trust_core");
  assert.equal(cryptoRes.batchAuditBucket, "trust-core-security");
  assert.deepEqual(cryptoRes.perMrEvaluators, []);
  assert.equal(cryptoRes.requiresPerMrJudge, false);
  assert.deepEqual(cryptoRes.touchedCrates, ["grdr-crypto"]);

  const protoRes = classifyLane(["contracts/proto/grdr/v1/event.proto"], { cwd: dir, diffLines: 18 });
  assert.equal(protoRes.lane, "trust_core");
  assert.equal(protoRes.batchAuditBucket, "trust-core-security");

  const specRes = classifyLane(["docs/spec/wire.md"], { cwd: dir, diffLines: 10 });
  assert.equal(specRes.lane, "high");
  assert.equal(specRes.batchAuditBucket, "trust-core-security");
});

test("routes docs, lockfiles, and non-trust-core test files to none batch bucket", (t) => {
  const dir = makeFixtureRepo(t);
  for (const path of ["Cargo.lock", "pnpm-lock.yaml", "docs/product/guide.md", "scripts/dev/risk-lane.test.mjs"]) {
    const res = classifyLane([path], { cwd: dir, diffLines: 80 });
    assert.equal(res.lane, "fast_track", `expected fast_track for ${path}`);
    assert.equal(res.batchAuditBucket, "none");
    assert.equal(res.requiresPerMrJudge, false);
  }
  assert.equal(isTestOnlyPath("crates/grdr-agents/tests/smoke.rs"), true);
  assert.equal(isTestOnlyPath("crates/grdr-agents/src/lib.rs"), false);
});

test("keeps trust-core test files inside trust-core-security wave bucket", (t) => {
  const dir = makeFixtureRepo(t);
  const res = classifyLane(["crates/grdr-crypto/tests/kdf.rs"], { cwd: dir, diffLines: 25 });
  assert.equal(res.lane, "trust_core");
  assert.equal(res.batchAuditBucket, "trust-core-security");
});

test("routes UI changes to ui-visual-sweep and normal code to architecture-review", (t) => {
  const dir = makeFixtureRepo(t);
  const ui = classifyLane(["web/apps/console/src/App.tsx"], { cwd: dir, diffLines: 140 });
  assert.equal(ui.lane, "medium");
  assert.equal(ui.batchAuditBucket, "ui-visual-sweep");

  const script = classifyLane(["scripts/dev/ship.mjs"], { cwd: dir, diffLines: 140 });
  assert.equal(script.lane, "medium");
  assert.equal(script.batchAuditBucket, "architecture-review");
});

test("a markdown-only change inside a crate touches no crate and needs no architecture check", (t) => {
  const dir = makeFixtureRepo(t);
  const res = classifyLane(["crates/grdr-export/AGENTS.md", "crates/grdr-export/CLAUDE.md"], { cwd: dir, diffLines: 4 });
  assert.deepEqual(res.touchedCrates, []);
  assert.equal(res.needsArchCheck, false);
  assert.deepEqual(classifyLane(["crates/grdr-export/src/lib.rs"], { cwd: dir }).touchedCrates, ["grdr-export"]);
});

test("deleted crate directories are omitted from touchedCrates", (t) => {
  const dir = makeFixtureRepo(t);
  const res = classifyLane(["crates/grdr-removed/Cargo.toml", "crates/grdr-removed/src/lib.rs", "crates/grdr-export/src/lib.rs"], { cwd: dir });
  assert.deepEqual(res.touchedCrates, ["grdr-export"]);
});
