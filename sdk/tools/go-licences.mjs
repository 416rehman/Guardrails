// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

// Licence gate for the Go modules in sdk/: every third-party module that contributes a package to
// the build must carry a licence text from the same allow-list as security/deny.toml. A licence
// that is missing or not recognised fails the gate; nothing is guessed.
//
//   node sdk/tools/go-licences.mjs <module dir> [<module dir> ...]

import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// This repository's own Go modules are covered by the root LICENSE, not by a file of their own.
const OWN_MODULE_PREFIX = "github.com/416rehman/Guardrails/";
const LICENCE_FILE = /^(licen[cs]e|copying|notice)(\.(md|txt))?$/i;

/** Ordered: the first matching rule names the licence. MPL goes first because its text cites the GPL. */
const RULES = [
  ["MPL-2.0", (t) => /mozilla public license,? version 2\.0/.test(t)],
  ["Apache-2.0", (t) => t.includes("apache license") && t.includes("version 2.0")],
  [
    "ISC",
    (t) => t.includes("permission to use, copy, modify, and/or distribute this software for any purpose"),
  ],
  [
    "MIT",
    (t) =>
      t.includes("permission is hereby granted, free of charge") &&
      t.includes("the above copyright notice and this permission notice"),
  ],
  [
    "BSD-3-Clause",
    (t) =>
      t.includes("redistribution and use in source and binary forms") &&
      /neither the name of .{0,120}nor the names of its contributors|neither the name of .{0,200}may be used to endorse/s.test(t),
  ],
  [
    "BSD-2-Clause",
    (t) =>
      t.includes("redistribution and use in source and binary forms") &&
      t.includes("redistributions in binary form must reproduce"),
  ],
];

export const ALLOWED = new Set(["MPL-2.0", "Apache-2.0", "ISC", "MIT", "BSD-3-Clause", "BSD-2-Clause"]);

/** Names the licence of one licence file, or `null` when no allowed licence matches. */
export function classifyLicence(text) {
  const lower = text.toLowerCase().replace(/\s+/g, " ");
  const found = RULES.find(([, matches]) => matches(lower));
  return found ? found[0] : null;
}

/** The licences named by the licence files of one module directory. */
export function licencesOfDirectory(dir) {
  return readdirSync(dir)
    .filter((name) => LICENCE_FILE.test(name))
    .map((name) => classifyLicence(readFileSync(join(dir, name), "utf8")))
    .filter((id) => id !== null);
}

function linkedModules(moduleDir) {
  const run = spawnSync(
    "go",
    ["list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Dir}}{{end}}{{end}}", "./..."],
    { cwd: moduleDir, encoding: "utf8" },
  );
  if (run.status !== 0) {
    throw new Error(`go list failed in ${moduleDir}: ${run.stderr}`);
  }
  const modules = new Map();
  for (const line of run.stdout.split("\n")) {
    const [path, dir] = line.split("\t");
    if (path && dir && !path.startsWith(OWN_MODULE_PREFIX)) modules.set(path, dir);
  }
  return modules;
}

/** Problems found in the modules one Go module links, one string each. */
export function checkModule(moduleDir) {
  const problems = [];
  for (const [path, dir] of linkedModules(moduleDir)) {
    const found = existsSync(dir) ? licencesOfDirectory(dir) : [];
    if (!found.some((id) => ALLOWED.has(id))) {
      problems.push(`${path}: no allowed licence found (allowed: ${[...ALLOWED].join(", ")})`);
    }
  }
  return problems;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const dirs = process.argv.slice(2);
  if (dirs.length === 0) {
    process.stderr.write("usage: go-licences.mjs <module dir> [...]\n");
    process.exit(2);
  }
  let failed = false;
  for (const dir of dirs) {
    const problems = checkModule(resolve(dir));
    for (const problem of problems) process.stderr.write(`${dir}: ${problem}\n`);
    failed ||= problems.length > 0;
  }
  process.exit(failed ? 1 : 0);
}
