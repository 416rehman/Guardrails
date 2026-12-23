// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import assert from "node:assert/strict";
import { test } from "node:test";
import { classifyConflicts } from "./resolve-generated.mjs";

test("conflicts in files that are no longer committed are dropped", () => {
  const out = classifyConflicts([
    "docs/product/reference/_generated/error-codes.md",
    "crates/grdr-proto/descriptors/proto.binpb",
  ]);
  assert.deepEqual(out.dropped.sort(), [
    "crates/grdr-proto/descriptors/proto.binpb",
    "docs/product/reference/_generated/error-codes.md",
  ]);
  assert.deepEqual(out.unowned, []);
});

test("a source conflict is reported as unowned", () => {
  const out = classifyConflicts(["docs/product/reference/_generated/error-codes.md", "crates/grdr-core/src/lib.rs"]);
  assert.deepEqual(out.dropped, ["docs/product/reference/_generated/error-codes.md"]);
  assert.deepEqual(out.unowned, ["crates/grdr-core/src/lib.rs"]);
});
