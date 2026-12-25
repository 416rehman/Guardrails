// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { isPidAlive, takePidLock } from "./dev-roots.mjs";

const throwing = (code) => () => {
  throw Object.assign(new Error(code), { code });
};

test("isPidAlive calls a pid dead only when the kernel reports no such process", () => {
  for (const pid of [0, -1, 1.5, Number.NaN, "42", null]) assert.equal(isPidAlive(pid, () => true), false, String(pid));
  assert.equal(isPidAlive(42, () => true), true);
  assert.equal(isPidAlive(42, throwing("ESRCH")), false);
  for (const code of ["EPERM", "EINVAL", undefined]) assert.equal(isPidAlive(42, throwing(code)), true, String(code));
  assert.equal(isPidAlive(process.pid), true);
});

test("takePidLock holds one owner, takes over only a dead owner's lock and releases its own", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-pid-lock-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const lockFile = join(dir, "train.lock");
  const release = takePidLock(lockFile, process.pid);
  assert.equal(readFileSync(lockFile, "utf8"), `${process.pid}\n`);
  assert.throws(() => takePidLock(lockFile, process.pid + 1), new RegExp(`GRDR-DEV-0054 .*held by pid ${process.pid}`));
  release();
  assert.equal(existsSync(lockFile), false);

  const dead = spawnSync(process.execPath, ["-e", ""]).pid;
  writeFileSync(lockFile, `${dead}\n`);
  takePidLock(lockFile, process.pid)();
  assert.equal(existsSync(lockFile), false, "a dead owner's lock was taken over and released");

  writeFileSync(lockFile, "");
  assert.throws(() => takePidLock(lockFile, process.pid), /GRDR-DEV-0054 .*held by an unknown process/);
  rmSync(lockFile);
  const staleRelease = takePidLock(lockFile, process.pid);
  writeFileSync(lockFile, "4242\n");
  staleRelease();
  assert.equal(readFileSync(lockFile, "utf8"), "4242\n", "a release leaves a lock another owner holds now");
});

test("two takeovers of one dead owner's lock never both hold it", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "grdr-pid-lock-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const lockFile = join(dir, "train.lock");
  writeFileSync(lockFile, `${spawnSync(process.execPath, ["-e", ""]).pid}\n`);
  let releaseRival = () => {};
  const takeAfterRival = () =>
    takePidLock(lockFile, process.pid + 1, {
      beforeTakeover: () => {
        releaseRival = takePidLock(lockFile, process.pid);
      },
    });
  assert.throws(takeAfterRival, new RegExp(`GRDR-DEV-0054 .*held by pid ${process.pid}`));
  assert.equal(readFileSync(lockFile, "utf8"), `${process.pid}\n`, "the rival that took over first keeps the lock");
  releaseRival();
  assert.equal(existsSync(lockFile), false);
});
