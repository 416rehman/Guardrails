// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { brandTitlePlugin, escapeHtml } from "./brand-title-plugin.ts";

test("escapeHtml escapes quotes and angle brackets", () => {
  assert.equal(escapeHtml(`A & <B> "C" 'D'`), "A &amp; &lt;B&gt; &quot;C&quot; &#39;D&#39;");
});

test("brandTitlePlugin uses pre-order callback replacement without dollar expansion", () => {
  const root = mkdtempSync(join(tmpdir(), "grdr-title-"));
  try {
    const genDir = join(root, "contracts/interface/generated");
    const webRoot = join(root, "web");
    mkdirSync(genDir, { recursive: true });
    mkdirSync(webRoot, { recursive: true });
    writeFileSync(
      join(genDir, "brand-literals.json"),
      JSON.stringify({ product_name: `Acme $$ $& $' <"Co">` }),
    );
    const plugin = brandTitlePlugin(webRoot);
    const hook = plugin.transformIndexHtml;
    assert.equal(typeof hook, "object");
    assert.equal(hook.order, "pre");
    assert.equal(
      hook.handler("<title>%BRAND_NAME% - Console</title>"),
      "<title>Acme $$ $&amp; $&#39; &lt;&quot;Co&quot;&gt; - Console</title>",
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
