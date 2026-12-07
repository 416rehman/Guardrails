// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useEffect, useMemo, useState, type ComponentProps } from "react";
import { BRAND_NAME, BRAND_SOURCE_URL } from "@grdr/i18n";
import { GrdrIcon, GuardrailsMark } from "@grdr/ui";
import { useI18n } from "fumadocs-ui/contexts/i18n";
import DefaultSearchDialog, {
  type DefaultSearchDialogProps,
} from "fumadocs-ui/components/dialog/search-default";
import type { BaseLayoutProps } from "fumadocs-ui/layouts/shared";
import docsConfig from "virtual:grdr-docs-config";
import { isSafeSameOriginPath, type DocsVersionsManifest } from "@/lib/contracts.mjs";
import { docsT, getSiteTitle } from "@/lib/i18n";
import { buildDocsHref, buildRouterPath } from "@/lib/source";
import { useDocsTheme } from "./theme-context";

/** Brand title anchor rendered in Fumadocs Home and Docs headers. */
export function DocsNavTitle({
  locale,
}: {
  locale: string;
}) {
  return function NavBrand(_props: ComponentProps<"a">) {
    return (
      <span className="inline-flex items-center gap-2 font-semibold text-sm tracking-tight">
        <GuardrailsMark size={20} ariaLabel={BRAND_NAME} />
        <span>{getSiteTitle(locale)}</span>
      </span>
    );
  };
}

/** Light/dark toggle button mapped cleanly without cookies or localStorage writes. */
export function DocsThemeSwitch({ locale }: { locale: string }) {
  const { theme, toggleTheme } = useDocsTheme();
  const label = docsT(locale, "docs.theme.toggle");
  const modeLabel = docsT(
    locale,
    theme === "dark" ? "docs.theme.dark" : "docs.theme.light",
  );
  return (
    <button
      type="button"
      onClick={toggleTheme}
      className="grdr-docs-control border text-xs font-medium cursor-pointer"
      aria-label={`${label}: ${modeLabel}`}
      aria-pressed={theme === "dark"}
      data-testid="docs-theme-toggle"
    >
      <GrdrIcon name={theme === "dark" ? "sun" : "moon"} size={14} />
      <span>{modeLabel}</span>
    </button>
  );
}

/** Version switcher hydrated from build manifest and synchronized with `/docs/<version>/versions.json`. */
export function DocsVersionSwitch({
  locale,
  slugs,
}: {
  locale: string;
  slugs: readonly string[];
}) {
  const [manifest, setManifest] = useState<DocsVersionsManifest>(
    docsConfig.versionsManifest,
  );

  useEffect(() => {
    let cancelled = false;
    fetch(`${docsConfig.basePath}/versions.json`)
      .then((res) => (res.ok ? (res.json() as Promise<DocsVersionsManifest>) : null))
      .then((data) => {
        if (!cancelled && data && Array.isArray(data.versions)) {
          setManifest(data);
        }
      })
      .catch(() => {
        // Offline/build fallback stays seeded from embedded build manifest.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const label = docsT(locale, "docs.version.label");
  const nextLabel = docsT(locale, "docs.version.next_label");
  const relPath = buildRouterPath(locale, slugs);

  const handleVersionChange = (targetVersionId: string) => {
    const entry = manifest.versions.find((v) => v.id === targetVersionId);
    if (!entry) return;
    const base = entry.url.replace(/\/$/, "");
    const targetUrl = relPath === "/" ? `${base}/` : `${base}${relPath}`;
    if (isSafeSameOriginPath(targetUrl)) {
      window.location.assign(targetUrl);
    }
  };

  return (
    <label className="grdr-docs-control border text-xs font-medium">
      <span className="sr-only">{label}</span>
      <select
        aria-label={label}
        data-testid="docs-version-select"
        value={docsConfig.version}
        onChange={(event) => handleVersionChange(event.target.value)}
        className="bg-transparent text-xs outline-none cursor-pointer"
      >
        {manifest.versions.map((entry) => (
          <option key={entry.id} value={entry.id}>
            {entry.id === "next" ? nextLabel : entry.label}
          </option>
        ))}
      </select>
    </label>
  );
}

/** Language switcher driven strictly from `locales.toml` via runtime config. */
export function DocsLocaleSwitch({
  locale,
  slugs,
}: {
  locale: string;
  slugs: readonly string[];
}) {
  const label = docsT(locale, "docs.locale.label");
  const { onChange } = useI18n();
  const localeTargets = useMemo(
    () =>
      docsConfig.locales.map((entry) => ({
        tag: entry.tag,
        href: buildDocsHref(entry.tag, slugs),
      })),
    [slugs],
  );

  const handleChange = (nextLocale: string) => {
    const target = localeTargets.find((entry) => entry.tag === nextLocale);
    if (!target) return;
    if (onChange) {
      onChange(target.tag);
      return;
    }
    if (isSafeSameOriginPath(target.href)) {
      window.location.assign(target.href);
    }
  };

  return (
    <label className="grdr-docs-control border text-xs font-medium">
      <GrdrIcon name="globe" size={14} ariaLabel={label} />
      <span className="sr-only">{label}</span>
      <select
        aria-label={label}
        data-testid="docs-locale-select"
        value={locale}
        onChange={(event) => handleChange(event.target.value)}
        className="bg-transparent text-xs outline-none cursor-pointer"
      >
        {docsConfig.locales.map((entry) => (
          <option key={entry.tag} value={entry.tag} lang={entry.tag}>
            {entry.nativeName}
          </option>
        ))}
      </select>
    </label>
  );
}

/** Offline search dialog configured to fetch the active locale static index on the same origin. */
export function DocsSearchDialog(props: DefaultSearchDialogProps) {
  const { locale } = useI18n();
  const activeLocale = locale ?? docsConfig.defaultLocale;
  const apiUrl = `${docsConfig.basePath}/api/search/${activeLocale}.json`;
  return <DefaultSearchDialog {...props} type="static" api={apiUrl} />;
}

/** Shared header navigation items for Fumadocs Home and Docs layouts. */
export function useDocsLayoutOptions({
  locale,
  slugs,
}: {
  locale: string;
  slugs: readonly string[];
}): BaseLayoutProps {
  const homeUrl = buildRouterPath(locale, []);
  const externalText = docsT(locale, "docs.nav.github_label");
  const externalHint = docsT(locale, "docs.page.external_label");

  return useMemo(() => {
    const NavBrand = DocsNavTitle({ locale });
    return {
      nav: {
        url: homeUrl,
        title: <NavBrand />,
      },
      themeSwitch: {
        enabled: false,
      },
      i18n: false,
      links: [
        {
          type: "custom",
          on: "all",
          secondary: true,
          children: (
            <div className="flex flex-wrap items-center gap-2">
              <DocsVersionSwitch locale={locale} slugs={slugs} />
              <DocsLocaleSwitch locale={locale} slugs={slugs} />
              <DocsThemeSwitch locale={locale} />
              <a
                href={BRAND_SOURCE_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="grdr-docs-control border text-xs font-medium"
                aria-label={`${externalText} (${externalHint})`}
              >
                <span>{externalText}</span>
                <GrdrIcon name="arrow-right" size={12} />
              </a>
            </div>
          ),
        },
      ],
    };
  }, [locale, slugs, homeUrl, externalText, externalHint]);
}
