// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { existsSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import tailwindcss from "@tailwindcss/vite";
import { tanstackStart } from "@tanstack/react-start/plugin/vite";
import react from "@vitejs/plugin-react";
import fumadocsMdx from "fumadocs-mdx/vite";
import { defineConfig, type Plugin } from "vite";
import * as mdxConfig from "./source.config.ts";
import {
  loadRepoLicenceHeader,
  resolveDocsRuntimeConfig,
  resolveRepoRoot,
  type ResolvedDocsRuntimeConfig,
} from "./src/lib/repo-contracts.server.mjs";

const VIRTUAL_CONFIG_ID = "virtual:grdr-docs-config";
const RESOLVED_VIRTUAL_CONFIG_ID = `\0${VIRTUAL_CONFIG_ID}`;

function docsVirtualConfigPlugin(config: ResolvedDocsRuntimeConfig): Plugin {
  return {
    name: "grdr-docs:virtual-config",
    resolveId(id) {
      if (id === VIRTUAL_CONFIG_ID) {
        return RESOLVED_VIRTUAL_CONFIG_ID;
      }
      return undefined;
    },
    load(id) {
      if (id === RESOLVED_VIRTUAL_CONFIG_ID) {
        return `export default ${JSON.stringify(config)};`;
      }
      return undefined;
    },
  };
}

/** Enumerates all clean URL paths for static prerendering from `resources/docs/content/`. */
function collectPrerenderPages(
  docsRoot: string,
  config: ResolvedDocsRuntimeConfig,
): { path: string }[] {
  const contentDir = resolve(docsRoot, "content");
  const slugSet = new Set<string>();
  const walk = (dir: string, prefix: string[]) => {
    if (!existsSync(dir)) return;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        walk(resolve(dir, entry.name), [...prefix, entry.name]);
        continue;
      }
      if (!entry.name.endsWith(".mdx") && !entry.name.endsWith(".md")) continue;
      const base = entry.name.replace(/(?:\.[A-Za-z0-9-]+)?\.mdx?$/, "");
      const slugs = base === "index" ? prefix : [...prefix, base];
      if (slugs.length > 0) {
        slugSet.add(slugs.join("/"));
      }
    }
  };
  walk(contentDir, []);

  const pages: { path: string }[] = [{ path: "/" }];
  for (const locale of config.locales) {
    const prefix = locale.tag === config.defaultLocale ? "" : `/${locale.tag}`;
    if (prefix) {
      pages.push({ path: prefix });
    }
    for (const slugPath of Array.from(slugSet).sort()) {
      pages.push({ path: `${prefix}/${slugPath}` });
    }
  }
  return pages;
}

const docsRoot = resolve(import.meta.dirname);
const repoRoot = resolveRepoRoot(docsRoot);
const runtimeConfig = resolveDocsRuntimeConfig({ repoRoot });
const spdxHeader = loadRepoLicenceHeader(repoRoot);
const outDir =
  process.env.GRDR_DOCS_STAGE_DIR ??
  resolve(docsRoot, ".tanstack", `build-${runtimeConfig.version}`);

export default defineConfig({
  base: `${runtimeConfig.basePath}/`,
  build: {
    outDir,
    emptyOutDir: true,
  },
  resolve: {
    tsconfigPaths: true,
    dedupe: ["react", "react-dom"],
  },
  plugins: [
    docsVirtualConfigPlugin(runtimeConfig),
    fumadocsMdx(mdxConfig),
    tailwindcss(),
    tanstackStart({
      router: {
        basepath: runtimeConfig.basePath || "/",
        routeTreeFileHeader: [
          spdxHeader.join("\n"),
          "/* eslint-disable */",
          "// @ts-nocheck",
          "// noinspection JSUnusedGlobalSymbols",
        ],
      },
      spa: {
        enabled: false,
      },
      prerender: {
        enabled: true,
        crawlLinks: true,
        autoSubfolderIndex: true,
        autoStaticPathsDiscovery: false,
        failOnError: true,
        filter: (page) =>
          !page.path.endsWith(".md") &&
          !page.path.endsWith(".txt") &&
          !page.path.endsWith(".json"),
      },
      pages: collectPrerenderPages(docsRoot, runtimeConfig),
    }),
    react(),
  ],
});
