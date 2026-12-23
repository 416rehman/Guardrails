// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// The folders the dev scripts write to (the build pool and the ship state, each set by environment)
// and the liveness check for the pids their lock files record.

import { closeSync, lstatSync, openSync, readFileSync, rmSync, writeSync } from "node:fs";
import { homedir } from "node:os";
import { resolve } from "node:path";

import { isUnchangedRegularLock } from "./git-ops.mjs";

const LOCK_ATTEMPTS = 2;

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

// The owner pid and the file's identity, read together so a takeover can tell whether the file it
// judged stale is still the one it removes; null once the file is gone.
function readLock(lockFile) {
  try {
    const st = lstatSync(lockFile);
    return { owner: Number.parseInt(readFileSync(lockFile, "utf8"), 10), st };
  } catch {
    return null;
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

function heldError(lockFile, owner) {
  const who = Number.isSafeInteger(owner) ? `pid ${owner}` : "an unknown process";
  return new Error(`GRDR-DEV-0054 ${lockFile} is held by ${who}; stop that process, or delete the file if it no longer runs`);
}

// Takes `lockFile` for `pid` and returns the function that releases it. A lock whose recorded owner
// is dead is taken over; a live owner, or a lock that names no pid, refuses with GRDR-DEV-0054.
// `beforeTakeover` runs between judging a lock stale and removing it, where a rival may take it.
export function takePidLock(lockFile, pid = process.pid, { beforeTakeover = () => {} } = {}) {
  for (let attempt = 0; attempt < LOCK_ATTEMPTS; attempt += 1) {
    try {
      createLock(lockFile, pid);
      return () => {
        if (readLock(lockFile)?.owner === pid) rmSync(lockFile, { force: true });
      };
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
    }
    const stale = readLock(lockFile);
    if (!stale) continue;
    if (!Number.isSafeInteger(stale.owner) || stale.owner <= 0 || isPidAlive(stale.owner)) throw heldError(lockFile, stale.owner);
    beforeTakeover();
    // A rival that took the dead owner's lock meanwhile wrote a new file: remove only the one judged.
    if (isUnchangedRegularLock(lockFile, stale.st) && readLock(lockFile)?.owner === stale.owner) rmSync(lockFile, { force: true });
  }
  throw heldError(lockFile, readLock(lockFile)?.owner);
}
