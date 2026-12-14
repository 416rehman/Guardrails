// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

export interface DocsRulesContract {
  schema: string;
  required_front_matter_keys: string[];
  valid_doc_types: string[];
  required_runbook_headings: string[];
  design_id_rules: Array<{ prefix: string; min_digits?: number; max_digits?: number; min_value?: number; max_value?: number }>;
  design_path_substrings: string[];
  planning_label_rules: Array<Record<string, unknown>>;
  third_party_substrings: string[];
  banned_cdn_hosts: string[];
  pipe_to_shell: { kind: string; command: string; shells: string[]; message: string };
  hygiene_rules: Array<Record<string, unknown>>;
  nonexistent_cli_rules?: Array<Record<string, unknown>>;
  internal_identifiers?: { prefixes: string[]; words: string[] };
}

export function decodeHtmlEntities(value: string): string;
export function extractHtmlAuditableText(html: string): string;
export function loadDocsRules(repoRoot?: string): DocsRulesContract;
export function discoverDocsContentRoots(docsRoot?: string): string[];
export function checkBuiltHtmlLinksAndAnchors(
  distVersionDir: string,
  options: { basePath: string; rules: DocsRulesContract },
): string[];
export function checkSiteFrontMatter(
  contentRoots: string[],
  options: { repoRoot: string; rules: DocsRulesContract },
): string[];
export function checkSiteContentAndAssets(options: {
  docsRoot?: string;
  repoRoot?: string;
  contentRoots: string[];
  distVersionDir: string;
  rules: DocsRulesContract;
}): string[];
export function runDocsSiteCheck(options?: {
  docsRoot?: string;
  repoRoot?: string;
  version?: string;
  basePath?: string;
  outDir?: string;
  checkOnly?: boolean;
}): void;
