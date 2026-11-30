// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { operationsFromSpec } from "./model.mjs";

const TOOLS_DIR = dirname(fileURLToPath(import.meta.url));
const SPEC = JSON.parse(readFileSync(join(TOOLS_DIR, "..", "openapi", "grdr-v1.openapi.json"), "utf8"));

test("generated SDK sources match the OpenAPI document", () => {
  const run = spawnSync(process.execPath, [join(TOOLS_DIR, "generate.mjs"), "--check"], {
    encoding: "utf8",
  });
  assert.equal(run.status, 0, run.stderr);
});

test("every operation has a unique id, a path and path parameter names", () => {
  const { operations } = operationsFromSpec(SPEC);
  assert.ok(operations.length > 50);
  const ids = new Set(operations.map((op) => op.id));
  assert.equal(ids.size, operations.length);
  for (const op of operations) {
    assert.match(op.id, /^[a-z][a-z0-9_]*$/);
    const placeholders = (op.path.match(/\{[^}]+\}/g) ?? []).length;
    assert.equal(op.pathParams.length, placeholders, op.id);
  }
});

test("collection operations declare the field that holds their items", () => {
  const { operations } = operationsFromSpec(SPEC);
  for (const op of operations.filter((o) => o.paginated)) {
    assert.ok(op.itemsField, `${op.id} paginates without an items field`);
  }
});

test("agent runtime operations are limited to guard and ingest", () => {
  const { operations } = operationsFromSpec(SPEC);
  const runtime = operations.filter((o) => o.agentRuntime).map((o) => o.id);
  assert.deepEqual(runtime, ["guard", "ingest"]);
});
