// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

declare module "virtual:grdr-docs-config" {
  import type { DocsVersionsManifest, LocaleDescriptor } from "@/lib/contracts.mjs";

  export interface DocsRuntimeConfig {
    version: string;
    basePath: string;
    includePseudoLocales: boolean;
    defaultLocale: string;
    locales: LocaleDescriptor[];
    versionsManifest: DocsVersionsManifest;
  }

  const config: DocsRuntimeConfig;
  export default config;
}
