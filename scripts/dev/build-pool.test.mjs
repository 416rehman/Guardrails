// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// Unit tests for scripts/dev/build-pool.mjs covering slots, env isolation, and free space guards.

import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import {
  acquireSlot,
  buildSlotEnv,
  classifyCommandKind,
  isTurnInQueue,
  normalizeSubprocessStatus,
  cargoManifestPaths,
  pathPackageNames,
  recordSlotWorktree,
  releaseSlot,
  resolveKachePath,
  resolveRustSlotCount,
  resolveSlotOrder,
  slotNeedsClean,
  slotSwitchesWorktree,
  withNoKacheCargoArgs,
} from "./build-pool.mjs";
import { resolveBuildRoot } from "./dev-roots.mjs";
import { buildRustVerifyBatches } from "./verify-plan.mjs";

test("resolveBuildRoot prefers GRDR_BUILD_ROOT and never points at D:", () => {
  const custom = mkdtempSync(join(tmpdir(), "grdr-broot-"));
  try {
    assert.equal(resolveBuildRoot({ GRDR_BUILD_ROOT: custom }), resolve(custom));
    const def = resolveBuildRoot({});
    assert.equal(def.toLowerCase().startsWith("d:"), false);
  } finally {
    rmSync(custom, { recursive: true, force: true });
  }
});

test("acquireSlot reclaims dead-PID stale lockfiles and releases cleanly", () => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-slots-"));
  try {
    const lock0 = join(dir, "slot-0.lock");
    writeFileSync(lock0, "999999\n0\n", "utf8");
    const past = new Date(Date.now() - 20_000);
    utimesSync(lock0, past, past);

    const acquired = acquireSlot(dir, "slot", 2);
    assert.equal(acquired.index, 0);
    assert.equal(existsSync(acquired.lockPath), true);
    releaseSlot(acquired.lockPath);
    assert.equal(existsSync(acquired.lockPath), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("buildSlotEnv configures pool target dir and job limits", () => {
  const root = mkdtempSync(join(tmpdir(), "grdr-env-"));
  try {
    const env = buildSlotEnv({ buildRoot: root, slotName: "pool-p0", prio: true, env: { PATH: process.env.PATH } });
    assert.equal(env.CARGO_TARGET_DIR, resolve(root, "pool-p0"));
    assert.equal(env.CARGO_INCREMENTAL, "0");
    assert.equal(env.CARGO_PROFILE_DEV_DEBUG, "0");
    assert.equal(env.CARGO_BUILD_JOBS, "6");
    assert.equal(classifyCommandKind(["cargo", "fmt", "--check"]), "light");
    assert.equal(classifyCommandKind(["cargo", "clippy", "--locked"]), "rust");
    assert.equal(classifyCommandKind(["pnpm", "run", "test"]), "pnpm");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("buildRustVerifyBatches runs clippy and test without a clean and rejects unsafe inputs", () => {
  assert.deepEqual(buildRustVerifyBatches(["grdr-schema", "grdr-server"]), [
    ["cargo", "clippy", "--locked", "-p", "grdr-schema", "-p", "grdr-server", "--all-targets", "--", "-D", "warnings"],
    ["cargo", "test", "--locked", "-p", "grdr-schema", "-p", "grdr-server"],
  ]);
  assert.throws(() => buildRustVerifyBatches([]), /GRDR-DEV-0003/);
  assert.throws(() => buildRustVerifyBatches(null), /GRDR-DEV-0003/);
  assert.throws(() => buildRustVerifyBatches(["--manifest-path"]), /GRDR-DEV-0004/);
  assert.throws(() => buildRustVerifyBatches(["grdr-core && echo pwn"]), /GRDR-DEV-0004/);

  assert.equal(normalizeSubprocessStatus({ status: 0, error: undefined, signal: null }), 0);
  assert.equal(normalizeSubprocessStatus({ status: null, error: undefined, signal: "SIGTERM" }), 1);
  assert.equal(normalizeSubprocessStatus({ status: null, error: new Error("ENOENT"), signal: null }), 1);
});

test("resolveRustSlotCount scales on 16+ thread hosts and clamps GRDR_RUST_SLOTS", () => {
  assert.equal(resolveRustSlotCount({}, 32), 5);
  assert.equal(resolveRustSlotCount({}, 16), 5);
  assert.equal(resolveRustSlotCount({}, 8), 3);
  assert.equal(resolveRustSlotCount({ GRDR_RUST_SLOTS: "6" }, 8), 6);
  assert.equal(resolveRustSlotCount({ GRDR_RUST_SLOTS: "99" }, 32), 8);
  assert.equal(resolveRustSlotCount({ GRDR_RUST_SLOTS: "invalid" }, 32), 5);
});

test("GRDR_NO_KACHE=1 clears wrapper env and disables rustc-wrapper on cargo build subcommands", () => {
  const root = mkdtempSync(join(tmpdir(), "grdr-nokache-"));
  try {
    assert.equal(resolveKachePath({ GRDR_NO_KACHE: "1", RUSTC_WRAPPER: "kache" }), "");
    const env = buildSlotEnv({
      buildRoot: root,
      slotName: "pool-0",
      env: { PATH: process.env.PATH, RUSTC_WRAPPER: "kache", CARGO_BUILD_RUSTC_WRAPPER: "kache", GRDR_NO_KACHE: "1" },
    });
    assert.equal("RUSTC_WRAPPER" in env, false);
    assert.equal("CARGO_BUILD_RUSTC_WRAPPER" in env, false);
    assert.deepEqual(withNoKacheCargoArgs(["cargo", "test", "-p", "grdr-server", "--", "--nocapture"], env), [
      "cargo",
      "test",
      "--config",
      'build.rustc-wrapper=""',
      "-p",
      "grdr-server",
      "--",
      "--nocapture",
    ]);
    assert.deepEqual(withNoKacheCargoArgs(["cargo", "fmt", "--check"], env), ["cargo", "fmt", "--check"]);
    assert.deepEqual(withNoKacheCargoArgs(["node", "--version"], env), ["node", "--version"]);
    assert.deepEqual(withNoKacheCargoArgs(["cargo", "test", "-p", "grdr-server"], {}), [
      "cargo",
      "test",
      "-p",
      "grdr-server",
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("FIFO waiter queue gates younger tickets, reclaims stale dead-PID tickets, and cleans up after acquireSlot", () => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-fifo-"));
  try {
    const queueDir = join(dir, "slot.queue");
    mkdirSync(queueDir, { recursive: true });
    const t1 = join(queueDir, "000000000000100-00000001-aaaa.wait");
    const t2 = join(queueDir, "000000000000200-00000002-bbbb.wait");
    const tDead = join(queueDir, "000000000000050-00999999-dead.wait");
    const tMine = "000000000000300-00000003-cccc.wait";

    writeFileSync(t1, `${process.pid}\n`, "utf8");
    writeFileSync(t2, `${process.pid}\n`, "utf8");
    writeFileSync(tDead, "999999\n", "utf8");
    const staleTime = new Date(Date.now() - 20_000);
    utimesSync(tDead, staleTime, staleTime);
    writeFileSync(join(queueDir, tMine), `${process.pid}\n`, "utf8");

    assert.equal(isTurnInQueue(queueDir, tMine, 2), false);
    assert.equal(existsSync(tDead), false);

    rmSync(t1);
    assert.equal(isTurnInQueue(queueDir, tMine, 2), true);

    rmSync(queueDir, { recursive: true, force: true });
    const slot = acquireSlot(dir, "slot", 2);
    assert.equal(readdirSync(queueDir).length, 0);
    releaseSlot(slot.lockPath);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("resolveSlotOrder prefers matching worktree slot and a slot is wiped only past its worktree limit", () => {
  const root = mkdtempSync(join(tmpdir(), "grdr-affinity-"));
  try {
    const wtA = join(root, "wt-a");
    const wtB = join(root, "wt-b");
    const slot0 = join(root, "pool-0");
    const slot1 = join(root, "pool-1");
    mkdirSync(slot0, { recursive: true });
    mkdirSync(slot1, { recursive: true });
    writeFileSync(join(slot1, ".last-worktree"), `${process.platform === "win32" ? resolve(wtB).toLowerCase() : resolve(wtB)}\n`, "utf8");

    assert.deepEqual(resolveSlotOrder(root, "slot", 2, wtB), [1, 0]);
    assert.deepEqual(resolveSlotOrder(root, "slot", 2, wtA), [0, 1]);

    const limit = 2;
    assert.equal(slotNeedsClean(slot0, wtA, limit), false);
    recordSlotWorktree(slot0, wtA);
    recordSlotWorktree(slot0, wtA);
    recordSlotWorktree(slot0, wtB);
    assert.equal(slotNeedsClean(slot0, wtA, limit), false);
    assert.equal(slotNeedsClean(slot0, wtB, limit), false);
    assert.equal(slotNeedsClean(slot0, join(root, "wt-c"), limit), true);
    assert.deepEqual(resolveSlotOrder(root, "slot", 2, wtB), [0, 1]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("a slot that last built another worktree cleans that worktree's path crates first", () => {
  const root = mkdtempSync(join(tmpdir(), "grdr-switch-"));
  try {
    const wtA = join(root, "wt-a");
    const wtB = join(root, "wt-b");
    const slot = join(root, "pool-0");
    mkdirSync(slot, { recursive: true });
    assert.equal(slotSwitchesWorktree(slot, wtA), true);
    recordSlotWorktree(slot, wtA);
    assert.equal(slotSwitchesWorktree(slot, wtA), false);
    assert.equal(slotSwitchesWorktree(slot, wtB), true);
    recordSlotWorktree(slot, wtB);
    assert.equal(slotSwitchesWorktree(slot, wtA), true);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }

  assert.deepEqual(
    cargoManifestPaths([
      ["cargo", "clippy", "-p", "grdr-core"],
      ["cargo", "fmt", "--manifest-path", "desktop/grdr-desktop/Cargo.toml"],
      ["cargo.exe", "test", "--manifest-path", "desktop/grdr-desktop/Cargo.toml"],
      ["node", "scripts/x.mjs", "--manifest-path", "ignored/Cargo.toml"],
    ]),
    ["", "desktop/grdr-desktop/Cargo.toml"],
  );
  assert.deepEqual(
    pathPackageNames({
      packages: [
        { name: "grdr-core", source: null },
        { name: "serde", source: "registry+https://github.com/rust-lang/crates.io-index" },
        { name: "grdr-model", source: null },
        { name: "grdr-core", source: null },
      ],
    }),
    ["grdr-core", "grdr-model"],
  );
});
