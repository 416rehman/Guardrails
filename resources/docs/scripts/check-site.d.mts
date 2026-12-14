// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

export interface DocsRulesContract {
  schema: string;
  required_front_matter_keys: string[];
  valid_doc_types: string[];
  required_runbook_headings: string[];
  design_id_patterns: string[];
  design_path_patterns: string[];
  planning_label_patterns: string[];
  third_party_host_patterns: string[];
  banned_cdn_hosts: string[];
  pipe_to_shell: { pattern: string; flags?: string; message: string };
  hygiene_rules: Array<{ pattern: string; flags?: string; message: string }>;
  nonexistent_cli_rules?: Array<{ pattern: string; flags?: string; message: string }>;
  internal_identifier_patterns?: string[];
}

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
