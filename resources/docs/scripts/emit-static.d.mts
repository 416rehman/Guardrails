// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ResolvedDocsRuntimeConfig } from "../src/lib/repo-contracts.server.mjs";

export interface DocCorpusEntry {
  locale: string;
  slugKey: string;
  routePath: string;
  publicUrl: string;
  markdownRelPath: string;
  sourceFullPath: string;
  frontmatter: Record<string, unknown>;
  title: string;
  description: string;
  body: string;
  isFallback: boolean;
}

export function discoverContentLocaleTags(contentDir: string, defaultLocale: string): Set<string>;

export interface SidebarFolderNode {
  type: "folder";
  name: string;
  title: string;
  children: SidebarTreeNode[];
}

export interface SidebarPageNode {
  type: "page";
  slugKey: string;
  title: string;
  locale: string;
  isFallback: boolean;
}

export type SidebarTreeNode = SidebarFolderNode | SidebarPageNode;

export function buildSidebarTreeFromContent(
  contentDir: string,
  locale: string,
  defaultLocale: string,
  knownLocaleTags: Set<string>,
): SidebarTreeNode[];

export function collectDocsCorpus(
  contentDir: string,
  config: ResolvedDocsRuntimeConfig,
): { entries: DocCorpusEntry[]; slugKeys: string[] };

export function emitStaticDocsArtifacts(options: {
  docsRoot: string;
  repoRoot: string;
  distRoot: string;
  distVersionDir: string;
  config: ResolvedDocsRuntimeConfig;
}): Promise<void>;

export function promoteAndVerifyPrerenderedClient(options: {
  stageClientDir: string;
  distVersionDir: string;
  entries: DocCorpusEntry[];
  config: ResolvedDocsRuntimeConfig;
}): void;
