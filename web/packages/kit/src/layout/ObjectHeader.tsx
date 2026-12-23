// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactNode } from "react";
import { t } from "@grdr/i18n";
import {
  BreadcrumbItem,
  Breadcrumbs,
  MetadataList,
  MetadataListItem,
  VStack,
  useGrdrLocale,
} from "@grdr/ui";
import { PageHeader, type PageHeaderProps } from "./PageHeader";

export interface Crumb {
  id: string;
  label: string;
  href: string;
}

export interface Fact {
  id: string;
  label: string;
  value: ReactNode;
}

type ThreeToFive = readonly [Fact, Fact, Fact] | readonly [Fact, Fact, Fact, Fact] | readonly [Fact, Fact, Fact, Fact, Fact];

export interface ObjectHeaderProps extends PageHeaderProps {
  crumbs: readonly Crumb[];
  /** One sentence that says what needs attention now, never behind a tab. */
  status?: ReactNode;
  facts: ThreeToFive;
}

/** Identity, a status sentence, three to five facts and the one primary action. */
export function ObjectHeader({ crumbs, status, facts, ...header }: ObjectHeaderProps) {
  const { locale } = useGrdrLocale();
  return (
    <VStack gap={3}>
      <Breadcrumbs label={t("kit.nav.breadcrumbs", undefined, locale)}>
        {crumbs.map((crumb, index) => (
          <BreadcrumbItem key={crumb.id} href={crumb.href} isCurrent={index === crumbs.length - 1}>
            {crumb.label}
          </BreadcrumbItem>
        ))}
      </Breadcrumbs>
      <PageHeader {...header} />
      {status}
      <MetadataList orientation="horizontal">
        {facts.map((fact) => (
          <MetadataListItem key={fact.id} label={fact.label}>
            {fact.value}
          </MetadataListItem>
        ))}
      </MetadataList>
    </VStack>
  );
}
