// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { createFileRoute, notFound } from "@tanstack/react-router";
import { useMemo } from "react";
import { useFumadocsLoader } from "fumadocs-core/source/client";
import { DocsLayout } from "fumadocs-ui/layouts/docs";
import { HomeLayout } from "fumadocs-ui/layouts/home";
import { useDocsLayoutOptions } from "@/components/DocsChrome";
import { DocsPageView } from "@/components/DocsPageView";
import { HomeView } from "@/components/HomeView";
import { buildDocsMdxComponents } from "@/components/mdx-components";
import { getSiteTitle } from "@/lib/i18n";
import {
  getRealSections,
  isTranslatedInLocale,
  resolveLocaleAndSlugs,
  source,
  type SectionCardSummary,
} from "@/lib/source";

type SplatLoaderData =
  | {
      kind: "home";
      locale: string;
      sections: SectionCardSummary[];
    }
  | {
      kind: "doc";
      locale: string;
      slugs: string[];
      title: string;
      description?: string;
      isFallback: boolean;
      tree: Awaited<ReturnType<typeof source.serializePageTree>>;
    };

export const Route = createFileRoute("/$")({
  loader: async ({ params }): Promise<SplatLoaderData> => {
    const { locale, slugs } = resolveLocaleAndSlugs(params._splat);
    if (slugs.length === 0) {
      return {
        kind: "home",
        locale,
        sections: getRealSections(locale),
      };
    }

    const page = source.getPage(slugs, locale);
    if (!page) {
      throw notFound();
    }

    const serializedTree = await source.serializePageTree(
      source.getPageTree(locale),
    );

    return {
      kind: "doc",
      locale,
      slugs,
      title: page.data.title ?? slugs[slugs.length - 1] ?? "",
      description: page.data.description,
      isFallback: !isTranslatedInLocale(page.data.info.path, locale),
      tree: serializedTree,
    };
  },
  head: ({ loaderData }) => {
    if (!loaderData) {
      return { meta: [] };
    }
    const siteTitle = getSiteTitle(loaderData.locale);
    if (loaderData.kind === "home") {
      return { meta: [{ title: siteTitle }] };
    }
    return {
      meta: [
        { title: `${loaderData.title} | ${siteTitle}` },
        ...(loaderData.description
          ? [{ name: "description", content: loaderData.description }]
          : []),
      ],
    };
  },
  component: DocsSplatRoute,
});

function DocsSplatRoute() {
  const data = Route.useLoaderData();
  const slugs = data.kind === "doc" ? data.slugs : [];
  const layoutOptions = useDocsLayoutOptions({ locale: data.locale, slugs });

  if (data.kind === "home") {
    return (
      <HomeLayout {...layoutOptions}>
        <HomeView locale={data.locale} sections={data.sections} />
      </HomeLayout>
    );
  }

  return (
    <DocsArticleView
      locale={data.locale}
      slugs={data.slugs}
      title={data.title}
      description={data.description}
      isFallback={data.isFallback}
      serializedTree={data.tree}
      layoutOptions={layoutOptions}
    />
  );
}

function DocsArticleView({
  locale,
  slugs,
  title,
  description,
  isFallback,
  serializedTree,
  layoutOptions,
}: {
  locale: string;
  slugs: string[];
  title: string;
  description?: string;
  isFallback: boolean;
  serializedTree: Awaited<ReturnType<typeof source.serializePageTree>>;
  layoutOptions: ReturnType<typeof useDocsLayoutOptions>;
}) {
  const { tree } = useFumadocsLoader({ tree: serializedTree });
  const page = source.getPage(slugs, locale);
  const mdxComponents = useMemo(
    () => (page ? buildDocsMdxComponents((href) => source.resolveHref(href, page)) : undefined),
    [page],
  );
  if (!page || !mdxComponents) {
    return null;
  }

  const MdxContent = page.data.body;
  return (
    <DocsLayout {...layoutOptions} tree={tree}>
      <DocsPageView
        locale={locale}
        slugs={slugs}
        title={title}
        description={description}
        toc={page.data.toc}
        isFallback={isFallback}
      >
        <MdxContent components={mdxComponents} />
      </DocsPageView>
    </DocsLayout>
  );
}
