// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import toml from "toml";
import {
  assertSafeVersionId,
  deriveVersionsFromParsed,
  selectDocsLocales,
  versionBaseUrl,
} from "./contracts.mjs";

/** Resolves the repository root starting from `resources/docs/src/lib`. */
export function resolveRepoRoot(fromDir = dirname(fileURLToPath(import.meta.url))) {
  let cursor = resolve(fromDir);
  for (let depth = 0; depth < 8; depth++) {
    if (existsSync(resolve(cursor, "contracts", "limits.toml"))) {
      return cursor;
    }
    const parent = dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
  throw new Error(`Unable to locate repository root from ${fromDir}`);
}

/** Discovers locale suffixes present under `resources/docs/content/` (for example `.ar.mdx`). */
export function discoverContentLocaleTags(contentDir, defaultLocale) {
  const found = new Set([defaultLocale]);
  if (!existsSync(contentDir)) return found;

  const stack = [contentDir];
  while (stack.length > 0) {
    const dir = stack.pop();
    if (!dir) continue;
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        stack.push(join(dir, entry.name));
        continue;
      }
      const match = entry.name.match(/\.([A-Za-z0-9-]+)\.mdx?$/);
      if (match?.[1]) {
        found.add(match[1]);
      }
    }
  }
  return found;
}

/** Loads enabled documentation locales from `contracts/interface/strings/locales.toml`. */
export function loadRepoLocales(repoRoot = resolveRepoRoot(), includePseudo = false) {
  const localesPath = resolve(repoRoot, "contracts", "interface", "strings", "locales.toml");
  const parsed = toml.parse(readFileSync(localesPath, "utf8"));
  const allShipped = selectDocsLocales(parsed, { includePseudo: false });
  const defaultLocale = allShipped[0]?.tag;
  if (!defaultLocale) {
    throw new Error("locales.toml must define at least one shipped locale");
  }

  const contentDir = resolve(repoRoot, "resources", "docs", "content");
  const activeShippedTags = discoverContentLocaleTags(contentDir, defaultLocale);
  const locales = selectDocsLocales(parsed, {
    includePseudo,
    shippedTags: Array.from(activeShippedTags),
  });
  return { defaultLocale, locales };
}

/** Loads supported documentation versions from `lifecycle.toml` (or `contracts/lifecycle.toml`) and `contracts/limits.toml`. */
export function loadRepoVersions(repoRoot = resolveRepoRoot(), nowDateIso) {
  const rootLifecycle = resolve(repoRoot, "lifecycle.toml");
  const contractsLifecycle = resolve(repoRoot, "contracts", "lifecycle.toml");
  const lifecyclePath = existsSync(rootLifecycle) ? rootLifecycle : contractsLifecycle;
  const limitsPath = resolve(repoRoot, "contracts", "limits.toml");
  const lifecycleParsed = toml.parse(readFileSync(lifecyclePath, "utf8"));
  const limitsParsed = toml.parse(readFileSync(limitsPath, "utf8"));
  return deriveVersionsFromParsed(lifecycleParsed, limitsParsed, nowDateIso);
}

/** Reads SPDX licence header lines from `contracts/interface/brand/brand.toml`. */
export function loadRepoLicenceHeader(repoRoot = resolveRepoRoot()) {
  const brandPath = resolve(repoRoot, "contracts", "interface", "brand", "brand.toml");
  const parsed = toml.parse(readFileSync(brandPath, "utf8"));
  const legal = parsed?.legal ?? {};
  const licence = String(legal.licence ?? "").trim();
  const holder = String(legal.copyright_holder ?? "").trim();
  if (!licence || !holder) {
    throw new Error(`Missing legal.licence or legal.copyright_holder in ${brandPath}`);
  }
  const spdxKey = ["SPDX", "License", "Identifier"].join("-");
  const holderKey = ["SPDX", "FileCopyrightText"].join("-");
  return [`// ${spdxKey}: ${licence}`, `// ${holderKey}: ${holder}`];
}

function normalizeBasePathOverride(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed || trimmed === "/") return "";
  if (trimmed.includes("://") || trimmed.includes("..") || trimmed.includes("\\")) {
    throw new Error(`Invalid docs base path: ${raw}`);
  }
  const withLeading = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  return withLeading.replace(/\/+$/, "");
}

/** Resolves the active documentation build configuration for the requested version and pseudo flag. */
export function resolveDocsRuntimeConfig(options = {}) {
  const repoRoot = options.repoRoot ?? resolveRepoRoot();
  const rawVersion = options.version ?? process.env.GRDR_DOCS_VERSION ?? "next";
  const version = assertSafeVersionId(rawVersion);
  const includePseudoLocales =
    options.includePseudoLocales ?? process.env.GRDR_DOCS_PSEUDO_LOCALES === "1";

  const versionsManifest = loadRepoVersions(repoRoot);
  if (!versionsManifest.versions.some((entry) => entry.id === version)) {
    const available = versionsManifest.versions.map((entry) => entry.id).join(", ");
    throw new Error(
      `Requested documentation version "${version}" is not in active supported versions (${available})`,
    );
  }

  const { defaultLocale, locales } = loadRepoLocales(repoRoot, includePseudoLocales);
  const rawBasePath =
    options.basePath !== undefined ? options.basePath : process.env.GRDR_DOCS_BASE_PATH;
  const basePath =
    rawBasePath !== undefined
      ? normalizeBasePathOverride(rawBasePath)
      : versionBaseUrl(version).replace(/\/$/, "");
  return {
    version,
    basePath,
    includePseudoLocales,
    defaultLocale,
    locales,
    versionsManifest,
  };
}
