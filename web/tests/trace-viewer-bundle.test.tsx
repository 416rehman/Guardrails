// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
// @vitest-environment node

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "vite";
import { expect, it } from "vitest";

const webDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const BUNDLE_TIMEOUT_MS = 180_000;

it("builds the embed page without any console code", async () => {
  const output = await build({
    configFile: resolve(webDir, "vite.config.ts"),
    root: resolve(webDir, "tests/embed"),
    logLevel: "silent",
    build: { write: false, minify: false, rollupOptions: { input: resolve(webDir, "tests/embed/index.html") } },
  });
  const outputs = Array.isArray(output) ? output : "output" in output ? [output] : [];
  const modules = outputs.flatMap((o) =>
    o.output.flatMap((chunk) => (chunk.type === "chunk" ? Object.keys(chunk.modules) : [])),
  );
  expect(modules.some((id) => id.includes("packages/kit/src/TraceViewer"))).toBe(true);
  const forbidden = modules.filter(
    (id) => id.includes("apps/console") || id.includes("apps/operator") || id.includes("@tanstack"),
  );
  expect(forbidden).toEqual([]);
}, BUNDLE_TIMEOUT_MS);
