// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

// Generates the operation tables and typed call surface of every SDK from the one OpenAPI
// document the server emits (sdk/openapi/grdr-v1.openapi.json). `--check` fails when a generated
// file is stale instead of writing it.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { operationsFromSpec } from "./model.mjs";
import { renderGo } from "./render-go.mjs";
import { renderPython } from "./render-python.mjs";
import { renderTypeScript } from "./render-typescript.mjs";

const SDK_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SPEC_PATH = join(SDK_ROOT, "openapi", "grdr-v1.openapi.json");

const checkOnly = process.argv.includes("--check");
const spec = JSON.parse(readFileSync(SPEC_PATH, "utf8"));
const model = operationsFromSpec(spec);

const outputs = [
  ...renderTypeScript(model),
  ...renderPython(model),
  ...renderGo(model),
].map(({ path, content }) => ({ path: join(SDK_ROOT, path), content }));

const stale = [];
for (const { path, content } of outputs) {
  let current = null;
  try {
    current = readFileSync(path, "utf8");
  } catch {
    current = null;
  }
  if (current === content) {
    continue;
  }
  stale.push(relative(SDK_ROOT, path));
  if (!checkOnly) {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content, "utf8");
  }
}

if (checkOnly && stale.length > 0) {
  console.error(`generated SDK files are stale: ${stale.join(", ")}`);
  console.error("run: node sdk/tools/generate.mjs");
  process.exit(1);
}
console.log(
  checkOnly
    ? `sdk generation up to date (${model.operations.length} operations)`
    : `sdk generation wrote ${stale.length} files (${model.operations.length} operations)`,
);
