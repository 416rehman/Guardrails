// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// The folders the dev scripts write to: the build pool and the ship state, each set by environment.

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
