// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

const docsRoot = dirname(fileURLToPath(import.meta.url));
const webDir = resolve(docsRoot, "../../web");

export default defineConfig({
  root: docsRoot,
  resolve: {
    tsconfigPaths: true,
    dedupe: ["react", "react-dom"],
    alias: {
      "@grdr/tokens/tokens.css": resolve(webDir, "packages/tokens/src/tokens.css"),
      "@grdr/tokens": resolve(webDir, "packages/tokens/src/index.ts"),
      "@grdr/i18n": resolve(webDir, "packages/i18n/src/index.ts"),
      "@grdr/ui": resolve(webDir, "packages/ui/src/index.ts"),
      "@grdr/kit": resolve(webDir, "packages/kit/src/index.ts"),
    },
  },
  test: {
    environment: "node",
    include: ["tests/**/*.test.ts"],
    testTimeout: 120000,
  },
});
