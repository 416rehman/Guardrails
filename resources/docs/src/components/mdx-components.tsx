// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { AnchorHTMLAttributes, HTMLAttributes } from "react";
import { AssuranceBadge, ModeBadge, Quoted, VerdictBadge } from "@grdr/kit";
import { Badge, Banner, Card, GrdrIcon } from "@grdr/ui";
import { Callout } from "fumadocs-ui/components/callout";
import { CodeBlock, Pre } from "fumadocs-ui/components/codeblock";
import { Tab, Tabs, TabsContent, TabsList, TabsTrigger } from "fumadocs-ui/components/tabs";
import defaultMdxComponents from "fumadocs-ui/mdx";

type ResolveHref = (href: string) => string;

function createDocsAnchor(resolveHref: ResolveHref) {
  return function DocsAnchor({
    href,
    children,
    rel,
    target,
    ...props
  }: AnchorHTMLAttributes<HTMLAnchorElement>) {
    const BaseAnchor = defaultMdxComponents.a;
    const isExternal =
      typeof href === "string" &&
      (href.startsWith("http://") || href.startsWith("https://"));

    if (isExternal) {
      return (
        <a
          href={href}
          target={target ?? "_blank"}
          rel={rel ?? "noopener noreferrer"}
          data-external="true"
          className="inline-flex items-center gap-1 underline underline-offset-4"
          {...props}
        >
          <span>{children}</span>
          <GrdrIcon name="arrow-right" size={12} />
        </a>
      );
    }

    return (
      <BaseAnchor
        href={typeof href === "string" ? resolveHref(href) : href}
        rel={rel}
        target={target}
        {...props}
      >
        {children}
      </BaseAnchor>
    );
  };
}

function DocsPre(props: HTMLAttributes<HTMLPreElement>) {
  return (
    <CodeBlock dir="ltr" className="grdr-code-ltr">
      <Pre dir="ltr" className="grdr-code-ltr">
        {props.children}
      </Pre>
    </CodeBlock>
  );
}

/**
 * Builds the MDX component registry combining `@grdr/kit` / `@grdr/ui` widgets with safe Fumadocs defaults.
 * `resolveHref` turns relative page-file links such as `../guides/server-profiles.md` into site routes.
 */
export function buildDocsMdxComponents(resolveHref: ResolveHref) {
  return {
    ...defaultMdxComponents,
    a: createDocsAnchor(resolveHref),
    pre: DocsPre,
    Callout,
    Tabs,
    Tab,
    TabsList,
    TabsTrigger,
    TabsContent,
    Banner,
    Card,
    Badge,
    ModeBadge,
    VerdictBadge,
    AssuranceBadge,
    Quoted,
  };
}
