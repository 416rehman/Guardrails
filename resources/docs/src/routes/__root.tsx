// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { useEffect, type ReactNode } from "react";
import {
  HeadContent,
  Outlet,
  Scripts,
  createRootRoute,
  useRouter,
  useRouterState,
} from "@tanstack/react-router";
import { BRAND_NAME, type LocaleCode } from "@grdr/i18n";
import { GrdrThemeProvider } from "@grdr/ui";
import { RootProvider } from "fumadocs-ui/provider/tanstack";
import docsConfig from "virtual:grdr-docs-config";
import { DocsSearchDialog } from "@/components/DocsChrome";
import { DocsThemeProvider, useDocsTheme } from "@/components/theme-context";
import { getDocsLocaleMeta, getFumadocsTranslations, getSiteTitle } from "@/lib/i18n";
import { buildRouterPath, resolveLocaleAndSlugs } from "@/lib/source";
import docsCssUrl from "@/styles/docs-theme.css?url";

export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: `${BRAND_NAME} Documentation` },
    ],
    links: [{ rel: "stylesheet", href: docsCssUrl }],
  }),
  component: RootDocument,
  notFoundComponent: RootNotFound,
});

function RootDocument() {
  return (
    <DocsThemeProvider>
      <RootShell>
        <Outlet />
      </RootShell>
    </DocsThemeProvider>
  );
}

function RootShell({ children }: { children: ReactNode }) {
  const { theme } = useDocsTheme();
  const router = useRouter();
  const rawPathname = useRouterState({
    select: (state) => state.location.pathname,
  });

  const relPath =
    docsConfig.basePath && rawPathname.startsWith(docsConfig.basePath)
      ? rawPathname.slice(docsConfig.basePath.length)
      : rawPathname;
  const { locale, slugs } = resolveLocaleAndSlugs(relPath);
  const localeMeta = getDocsLocaleMeta(locale);

  useEffect(() => {
    const root = document.documentElement;
    root.setAttribute("lang", localeMeta.tag);
    root.setAttribute("dir", localeMeta.direction);
    root.setAttribute("data-script", localeMeta.script);
    root.setAttribute("data-theme", theme);
    root.classList.toggle("dark", theme === "dark");
  }, [localeMeta.tag, localeMeta.direction, localeMeta.script, theme]);

  const apiUrl = `${docsConfig.basePath}/api/search/${localeMeta.tag}.json`;

  return (
    <html
      lang={localeMeta.tag}
      dir={localeMeta.direction}
      data-script={localeMeta.script}
      data-theme={theme}
      className={theme === "dark" ? "dark" : undefined}
      suppressHydrationWarning
    >
      <head>
        <HeadContent />
      </head>
      <body className="min-h-screen flex flex-col">
        <GrdrThemeProvider mode={theme} locale={localeMeta.tag as LocaleCode}>
          <RootProvider
            dir={localeMeta.direction}
            theme={{ enabled: false }}
            search={{
              SearchDialog: DocsSearchDialog,
              options: {
                type: "static",
                api: apiUrl,
              },
            }}
            i18n={{
              locale: localeMeta.tag,
              defaultLanguage: docsConfig.defaultLocale,
              hideLocale: "default-locale",
              locales: docsConfig.locales.map((item) => ({
                locale: item.tag,
                name: item.nativeName,
              })),
              translations: getFumadocsTranslations(localeMeta.tag),
              onLocaleChange: (nextLocale) => {
                const entry = docsConfig.locales.find((item) => item.tag === nextLocale);
                if (!entry) return;
                const target = buildRouterPath(entry.tag, slugs);
                void router.navigate({ to: target });
              },
            }}
          >
            {children}
          </RootProvider>
        </GrdrThemeProvider>
        <Scripts />
      </body>
    </html>
  );
}

function RootNotFound() {
  return (
    <main className="mx-auto w-full max-w-3xl px-6 py-12">
      <h1 className="text-2xl font-semibold">{getSiteTitle(docsConfig.defaultLocale)}</h1>
      <p className="mt-2 text-sm text-[var(--ink-secondary)]">404</p>
    </main>
  );
}
