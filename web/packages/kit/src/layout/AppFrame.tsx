// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactNode } from "react";
import { t } from "@grdr/i18n";
import { AppShell, SideNav, useGrdrLocale } from "@grdr/ui";
import type { OneTo } from "./bounded";
import { NavGroups, type NavGroup } from "./LinkNav";

export interface AppFrameProps {
  brand: ReactNode;
  /** The rail holds at most three labelled groups. */
  groups: OneTo<NavGroup, 3>;
  current: string;
  topBar?: ReactNode;
  footer?: ReactNode;
  children: ReactNode;
}

/** The conventional shell: brand top-left, a collapsible rail of areas, the page beside it. */
export function AppFrame({ brand, groups, current, topBar, footer, children }: AppFrameProps) {
  const { locale } = useGrdrLocale();
  const rail = (
    <SideNav
      aria-label={t("kit.nav.main", undefined, locale)}
      header={brand}
      footer={footer}
      collapsible
    >
      <NavGroups groups={groups} current={current} iconSize={16} />
    </SideNav>
  );
  return (
    <AppShell sideNav={rail} topNav={topBar}>
      {children}
    </AppShell>
  );
}
