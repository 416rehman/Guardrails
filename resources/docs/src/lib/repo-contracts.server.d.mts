// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { DocsVersionsManifest, LocaleDescriptor } from "./contracts.mjs";

export interface ResolvedDocsRuntimeConfig {
  version: string;
  basePath: string;
  includePseudoLocales: boolean;
  defaultLocale: string;
  locales: LocaleDescriptor[];
  versionsManifest: DocsVersionsManifest;
}

export function resolveRepoRoot(fromDir?: string): string;
export function discoverContentLocaleTags(contentDir: string, defaultLocale: string): Set<string>;
export function loadRepoLocales(
  repoRoot?: string,
  includePseudo?: boolean,
): { defaultLocale: string; locales: LocaleDescriptor[] };
export function loadRepoVersions(repoRoot?: string, nowDateIso?: string): DocsVersionsManifest;
export function loadRepoLicenceHeader(repoRoot?: string): [string, string];
export function resolveDocsRuntimeConfig(options?: {
  version?: string;
  includePseudoLocales?: boolean;
  repoRoot?: string;
  basePath?: string;
}): ResolvedDocsRuntimeConfig;
