// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// The folders the dev scripts write to (the build pool and the ship state, each set by environment)
// and the liveness check for the pids their lock files record.

import { closeSync, openSync, readFileSync, rmSync, writeSync } from "node:fs";
import { homedir } from "node:os";
import { resolve } from "node:path";

export function resolveBuildRoot(env = process.env) {
  if (env.GRDR_BUILD_ROOT && env.GRDR_BUILD_ROOT.trim()) return resolve(env.GRDR_BUILD_ROOT.trim());
  return resolve(homedir(), ".cache", "guardrails-build");
}

export function resolveAuditStateDir(env = process.env) {
  if (env.GRDR_SHIP_STATE_DIR && env.GRDR_SHIP_STATE_DIR.trim()) return resolve(env.GRDR_SHIP_STATE_DIR.trim());
  return resolve(homedir(), ".cache", "guardrails-state");
}

// Dead only when the kernel says no such process (ESRCH): a lock whose owner cannot be proved gone
// is never taken over. A pid that is not a positive integer names no process.
export function isPidAlive(pid, kill = process.kill) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code !== "ESRCH";
  }
}

function readLockOwner(lockFile) {
  try {
    return Number.parseInt(readFileSync(lockFile, "utf8"), 10);
  } catch {
    return Number.NaN;
  }
}

function createLock(lockFile, pid) {
  const fd = openSync(lockFile, "wx");
  try {
    writeSync(fd, `${pid}\n`);
  } finally {
    closeSync(fd);
  }
}

// Takes `lockFile` for `pid` and returns the function that releases it. A lock whose recorded owner
// is dead is taken over; a live owner, or a lock that names no pid, refuses with GRDR-DEV-0054.
export function takePidLock(lockFile, pid = process.pid) {
  try {
    createLock(lockFile, pid);
  } catch (err) {
    if (err?.code !== "EEXIST") throw err;
    const owner = readLockOwner(lockFile);
    if (!Number.isSafeInteger(owner) || owner <= 0 || isPidAlive(owner)) {
      const who = Number.isSafeInteger(owner) ? `pid ${owner}` : "an unknown process";
      throw new Error(`GRDR-DEV-0054 ${lockFile} is held by ${who}; stop that process, or delete the file if it no longer runs`);
    }
    rmSync(lockFile, { force: true });
    createLock(lockFile, pid);
  }
  return () => {
    if (readLockOwner(lockFile) === pid) rmSync(lockFile, { force: true });
  };
}
