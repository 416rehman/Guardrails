// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactNode } from "react";
import { Banner, GrdrIcon } from "@grdr/ui";
import type { TOCItemType } from "fumadocs-core/toc";
import {
  DocsBody,
  DocsDescription,
  DocsPage,
  DocsTitle,
} from "fumadocs-ui/page";
import { docsT, getDocsLocaleMeta } from "@/lib/i18n";
import {
  buildMarkdownHref,
  buildReportProblemUrl,
  buildRouterPath,
} from "@/lib/source";

export interface DocsPageViewProps {
  locale: string;
  slugs: readonly string[];
  title: string;
  description?: string;
  toc: TOCItemType[];
  isFallback: boolean;
  children: ReactNode;
}

/** Renders an MDX documentation page with fallback notice, Markdown twin link, and problem report link. */
export function DocsPageView({
  locale,
  slugs,
  title,
  description,
  toc,
  isFallback,
  children,
}: DocsPageViewProps) {
  const localeMeta = getDocsLocaleMeta(locale);
  const fallbackNotice = isFallback
    ? docsT(locale, "docs.fallback.notice", { locale: localeMeta.nativeName })
    : undefined;

  const mdHref = buildMarkdownHref(locale, slugs);
  const relPath = buildRouterPath(locale, slugs);
  const reportUrl = buildReportProblemUrl(title, relPath);
  const mdLabel = docsT(locale, "docs.page.view_markdown");
  const reportLabel = docsT(locale, "docs.page.report_problem");
  const externalHint = docsT(locale, "docs.page.external_label");

  return (
    <DocsPage toc={toc}>
      {fallbackNotice ? (
        <div data-testid="docs-fallback-banner" className="mb-4">
          <Banner status="info" title={fallbackNotice} collapsible={false} />
        </div>
      ) : null}
      <DocsTitle>{title}</DocsTitle>
      {description ? <DocsDescription>{description}</DocsDescription> : null}
      <DocsBody>
        {children}
        <div className="grdr-docs-page-actions border-t text-xs">
          <a
            href={mdHref}
            className="grdr-docs-control border text-xs font-medium no-underline"
          >
            <GrdrIcon name="file-text" size={14} />
            <span>{mdLabel}</span>
          </a>
          <a
            href={reportUrl}
            target="_blank"
            rel="noopener noreferrer"
            data-external="true"
            aria-label={`${reportLabel} (${externalHint})`}
            className="grdr-docs-control border text-xs font-medium no-underline"
          >
            <span>{reportLabel}</span>
            <GrdrIcon name="arrow-right" size={12} />
          </a>
        </div>
      </DocsBody>
    </DocsPage>
  );
}
