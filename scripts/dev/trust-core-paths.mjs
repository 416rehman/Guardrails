// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// The trust core as security/trust-core.paths lists it, matched with the security audit's globs.
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { globSpecToMatcher } from "../../.claude/hooks/security-audit-glob.mjs";

// Whether a repository-relative path, with forward slashes, is trust core in the tree at `root`.
export function trustCoreMatcher(root) {
  const matchers = readFileSync(join(root, "security/trust-core.paths"), "utf8")
    .split(/\r?\n/)
    .filter((line) => line.trim() && !line.trim().startsWith("#"))
    .map(globSpecToMatcher)
    .filter(Boolean);
  return (rel) => matchers.some((matcher) => matcher.test(rel));
}
