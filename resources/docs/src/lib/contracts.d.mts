// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

export interface LocaleDescriptor {
  tag: string;
  nativeName: string;
  tier: "shipped" | "pseudo";
  script: string;
  direction: "ltr" | "rtl";
}

export interface SiteVersionEntry {
  id: string;
  label: string;
  url: string;
  latestPatch: string | null;
  channel: string;
  current: boolean;
  releasedAt: string | null;
  eolAt: string | null;
}

export interface DocsVersionsManifest {
  defaultVersion: string;
  maxSiteVersions: number;
  versions: SiteVersionEntry[];
}

export const NEXT_VERSION_ID: string;
export const DOCS_DEFAULT_LOCALE: string;

export function assertSafeVersionId(version: string): string;
export function selectDocsLocales(
  parsedLocalesToml: Record<string, unknown>,
  options?: { includePseudo?: boolean; shippedTags?: readonly string[] },
): LocaleDescriptor[];
export function deriveVersionsFromParsed(
  lifecycleToml: Record<string, unknown>,
  limitsToml: Record<string, unknown>,
  nowDateIso?: string,
): DocsVersionsManifest;
export function versionBaseUrl(version: string): string;
export function isSafeSameOriginPath(href: string): boolean;
