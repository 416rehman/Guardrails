// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { test } from "node:test";
import { classifyConflicts } from "./resolve-generated.mjs";

test("generated-only conflicts are owned by their generators", () => {
  const out = classifyConflicts([
    "resources/docs/content/reference/_generated/error-codes.md",
    "crates/grdr-proto/descriptors/proto.binpb",
  ]);
  assert.deepEqual(out.generators.sort(), ["docs", "proto"]);
  assert.deepEqual(out.unowned, []);
});

test("a source conflict is reported as unowned", () => {
  const out = classifyConflicts(["resources/docs/content/reference/_generated/error-codes.md", "crates/grdr-core/src/lib.rs"]);
  assert.deepEqual(out.generators, ["docs"]);
  assert.deepEqual(out.unowned, ["crates/grdr-core/src/lib.rs"]);
});
