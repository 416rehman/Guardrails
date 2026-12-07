// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { loader } from "fumadocs-core/source";
import type * as PageTree from "fumadocs-core/page-tree";
import { BRAND_SOURCE_URL } from "@grdr/i18n";
import docsConfig from "virtual:grdr-docs-config";
import { docs } from "./docs-collection";
import { docsI18n } from "./i18n";

export const source = loader({
  baseUrl: "/",
  i18n: docsI18n,
  source: docs.toFumadocsSource(),
});

export interface ParsedRouteLocation {
  locale: string;
  slugs: string[];
}

export interface SectionCardSummary {
  id: string;
  title: string;
  href: string;
  description?: string;
}

/** Resolves locale prefix and document slugs from a splat URL path. */
export function resolveLocaleAndSlugs(splat?: string): ParsedRouteLocation {
  const segments = (splat ?? "")
    .split("/")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);

  const nonDefaultLocales = new Set(
    docsConfig.locales
      .filter((item) => item.tag !== docsConfig.defaultLocale)
      .map((item) => item.tag),
  );

  const first = segments[0];
  if (first && nonDefaultLocales.has(first)) {
    return { locale: first, slugs: segments.slice(1) };
  }
  return { locale: docsConfig.defaultLocale, slugs: segments };
}

/** Builds a clean route URL relative to TanStack Router's configured basepath. */
export function buildRouterPath(locale: string, slugs: readonly string[] = []): string {
  const parts: string[] = [];
  const matchedLocale = docsConfig.locales.find((item) => item.tag === locale);
  if (matchedLocale && matchedLocale.tag !== docsConfig.defaultLocale) {
    parts.push(matchedLocale.tag);
  }
  for (const slug of slugs) {
    const clean = slug.trim();
    if (clean && clean !== "." && clean !== ".." && !clean.includes("/")) {
      parts.push(encodeURIComponent(clean));
    }
  }
  return parts.length === 0 ? "/" : `/${parts.join("/")}`;
}

/** Builds a public browser href including `/docs/<version>`. */
export function buildDocsHref(locale: string, slugs: readonly string[] = []): string {
  const rel = buildRouterPath(locale, slugs);
  return rel === "/" ? `${docsConfig.basePath}/` : `${docsConfig.basePath}${rel}`;
}

/** Builds the `.md` twin href inside `/docs/<version>` for a route. */
export function buildMarkdownHref(locale: string, slugs: readonly string[]): string {
  const base = docsConfig.basePath;
  const rel = buildRouterPath(locale, slugs);
  if (rel === "/") return `${base}/index.md`;
  return `${base}${rel}.md`;
}

/** Checks whether the resolved source page came from a native file for `requestedLocale`. */
export function isTranslatedInLocale(filePath: string, requestedLocale: string): boolean {
  if (requestedLocale === docsConfig.defaultLocale) return true;
  const normalized = filePath.replace(/\\/g, "/");
  return (
    normalized.endsWith(`.${requestedLocale}.mdx`) ||
    normalized.endsWith(`.${requestedLocale}.md`)
  );
}

/** Extracts top-level non-empty sections from the folder-generated Fumadocs page tree. */
export function getRealSections(locale: string): SectionCardSummary[] {
  const tree = source.getPageTree(locale);
  const out: SectionCardSummary[] = [];
  for (const node of tree.children) {
    if (node.type === "folder") {
      const target = findFirstFolderUrl(node);
      if (!target) continue;
      out.push({
        id: typeof node.name === "string" ? node.name : target,
        title: typeof node.name === "string" ? node.name : target,
        href: target,
        description:
          typeof node.description === "string" ? node.description : undefined,
      });
    } else if (node.type === "page") {
      out.push({
        id: node.url,
        title: typeof node.name === "string" ? node.name : node.url,
        href: node.url,
      });
    }
  }
  return out;
}

/** Builds a pre-filled external issue link without transmitting client telemetry. */
export function buildReportProblemUrl(pageTitle: string, pagePath: string): string {
  const base = BRAND_SOURCE_URL.replace(/\/$/, "");
  const params = new URLSearchParams({
    title: `docs(${docsConfig.version}): issue on ${pageTitle}`,
    body: `Page: ${docsConfig.basePath}${pagePath}\nVersion: ${docsConfig.version}\n\nWhat was unclear or incorrect?\n`,
  });
  return `${base}/issues/new?${params.toString()}`;
}

function findFirstFolderUrl(folder: PageTree.Folder): string | undefined {
  if (folder.index?.url) return folder.index.url;
  for (const child of folder.children) {
    if (child.type === "page") return child.url;
    if (child.type === "folder") {
      const nested = findFirstFolderUrl(child);
      if (nested) return nested;
    }
  }
  return undefined;
}
