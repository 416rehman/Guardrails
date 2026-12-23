// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { brandTitlePlugin } from "./brand-title-plugin";

const rootDir = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  plugins: [react(), brandTitlePlugin(rootDir)],
  resolve: {
    dedupe: ["react", "react-dom"],
    alias: {
      "@grdr/tokens/tokens.css": resolve(rootDir, "packages/tokens/src/tokens.css"),
      "@grdr/i18n": resolve(rootDir, "packages/i18n/src/index.ts"),
      "@grdr/api": resolve(rootDir, "packages/api/src/index.ts"),
      "@grdr/ui": resolve(rootDir, "packages/ui/src/index.ts"),
      "@grdr/kit": resolve(rootDir, "packages/kit/src/index.ts"),
      "@grdr/console": resolve(rootDir, "apps/console/src/App.tsx"),
      "@grdr/operator": resolve(rootDir, "apps/operator/src/OperatorApp.tsx"),
    },
  },
  server: {
    // The brand logo is imported from the brand manifest's folder, outside the web workspace.
    fs: { allow: [rootDir, resolve(rootDir, "../contracts/interface/brand")] },
    port: 5173,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8787",
        changeOrigin: true,
      },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    globalSetup: "./tests/global-setup.ts",
    setupFiles: "./tests/test-setup.ts",
    include: ["tests/**/*.test.tsx"],
  },
});
