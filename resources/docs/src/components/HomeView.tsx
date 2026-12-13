// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { Link } from "@tanstack/react-router";
import { BRAND_NAME } from "@grdr/i18n";
import { GrdrIcon } from "@grdr/ui";
import docsConfig from "virtual:grdr-docs-config";
import { docsT } from "@/lib/i18n";
import { buildReportProblemUrl, type SectionCardSummary } from "@/lib/source";

export interface HomeViewProps {
  locale: string;
  sections: SectionCardSummary[];
}

/** Real landing view linking strictly to populated content sections derived from `content/`. */
export function HomeView({ locale, sections }: HomeViewProps) {
  const title = docsT(locale, "docs.home.hero_title", { brand: BRAND_NAME });
  const subtitle = docsT(locale, "docs.home.hero_subtitle");
  const primarySection = sections[0];
  const secondarySection = sections[1];
  const heading = docsT(locale, "docs.home.section_heading");
  const llmsLabel = docsT(locale, "docs.home.llms_label");
  const reportLabel = docsT(locale, "docs.page.report_problem");
  const externalHint = docsT(locale, "docs.page.external_label");
  const reportUrl = buildReportProblemUrl(title, "/");

  return (
    <main className="mx-auto w-full max-w-5xl px-6 py-10">
      <section className="grdr-docs-hero border">
        <h1 className="text-3xl font-bold tracking-tight">{title}</h1>
        <p className="mt-3 text-base text-[var(--ink-secondary)]">{subtitle}</p>
        <div className="mt-6 flex flex-wrap gap-3">
          {primarySection ? (
            <Link
              to={primarySection.href}
              className="grdr-docs-control grdr-docs-control--primary border text-sm font-medium"
            >
              <span>{docsT(locale, "docs.home.start_cta")}</span>
              <GrdrIcon name="arrow-right" size={14} />
            </Link>
          ) : null}
          {secondarySection ? (
            <Link
              to={secondarySection.href}
              className="grdr-docs-control border text-sm font-medium"
            >
              <span>{docsT(locale, "docs.home.concepts_cta")}</span>
              <GrdrIcon name="chevron-right" size={14} />
            </Link>
          ) : null}
        </div>
      </section>

      <section aria-labelledby="docs-sections-heading">
        <h2 id="docs-sections-heading" className="text-xl font-semibold tracking-tight">
          {heading}
        </h2>
        <div className="grdr-docs-sections">
          {sections.map((section) => (
            <Link
              key={section.href}
              to={section.href}
              className="grdr-docs-section-card border"
            >
              <div>
                <h3 className="text-base font-semibold">{section.title}</h3>
                {section.description ? (
                  <p className="mt-1 text-sm text-[var(--ink-secondary)]">
                    {section.description}
                  </p>
                ) : null}
              </div>
              <span className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent-primary)]">
                <span>{docsT(locale, "docs.nav.docs")}</span>
                <GrdrIcon name="chevron-right" size={14} />
              </span>
            </Link>
          ))}
        </div>
      </section>

      <footer className="grdr-docs-page-actions border-t text-xs text-[var(--ink-muted)]">
        <a
          href={`${docsConfig.basePath}/llms.txt`}
          className="grdr-docs-control border text-xs font-medium"
        >
          <GrdrIcon name="file-text" size={14} />
          <span>{llmsLabel}</span>
        </a>
        <a
          href={reportUrl}
          target="_blank"
          rel="noopener noreferrer"
          data-external="true"
          aria-label={`${reportLabel} (${externalHint})`}
          className="grdr-docs-control border text-xs font-medium"
        >
          <span>{reportLabel}</span>
          <GrdrIcon name="arrow-right" size={12} />
        </a>
      </footer>
    </main>
  );
}
