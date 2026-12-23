// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { createFileRoute } from "@tanstack/react-router";
import { HomeLayout } from "fumadocs-ui/layouts/home";
import docsConfig from "virtual:grdr-docs-config";
import { useDocsLayoutOptions } from "@/components/DocsChrome";
import { HomeView } from "@/components/HomeView";
import { getSiteTitle } from "@/lib/i18n";
import { getRealSections } from "@/lib/source";

export const Route = createFileRoute("/")({
  loader: () => ({
    locale: docsConfig.defaultLocale,
    sections: getRealSections(docsConfig.defaultLocale),
  }),
  head: ({ loaderData }) => ({
    meta: [
      {
        title: getSiteTitle(loaderData?.locale ?? docsConfig.defaultLocale),
      },
    ],
  }),
  component: DefaultHomeRoute,
});

function DefaultHomeRoute() {
  const { locale, sections } = Route.useLoaderData();
  const layoutOptions = useDocsLayoutOptions({ locale, slugs: [] });

  return (
    <HomeLayout {...layoutOptions}>
      <HomeView locale={locale} sections={sections} />
    </HomeLayout>
  );
}
