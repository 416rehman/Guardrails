// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { t } from "@grdr/i18n";
import {
  Badge,
  GrdrIcon,
  SideNav,
  SideNavItem,
  SideNavSection,
  TopNav,
  TopNavItem,
  useGrdrLocale,
  type GrdrIconName,
} from "@grdr/ui";
import type { OneTo } from "./bounded";

/** One destination: a link with its own URL, so navigation is a list of links, never ARIA tabs. */
export interface NavLink {
  id: string;
  label: string;
  href: string;
  icon?: GrdrIconName;
  /** A count already formatted for the viewer, such as "3" or "99+". */
  count?: string;
}

export interface NavGroup {
  id: string;
  label: string;
  items: readonly NavLink[];
}

interface LinkRowProps {
  items: readonly NavLink[];
  current: string;
  label: string;
}

/** A row of links under a header. The current one carries `aria-current="page"`. */
function LinkRow({ items, current, label }: LinkRowProps) {
  return (
    <TopNav label={label}>
      {items.map((item) => (
        <TopNavItem
          key={item.id}
          label={item.label}
          href={item.href}
          isSelected={item.id === current}
          icon={item.icon ? <GrdrIcon name={item.icon} size={14} /> : undefined}
        >
          {item.label}
          {item.count ? <Badge label={item.count} /> : null}
        </TopNavItem>
      ))}
    </TopNav>
  );
}

/** Labelled groups of side-nav links. The item whose id is `current` is marked as the current page. */
export function NavGroups({ groups, current, iconSize }: { groups: readonly NavGroup[]; current: string; iconSize: number }) {
  return groups.map((group) => (
    <SideNavSection key={group.id} title={group.label}>
      {group.items.map((item) => (
        <SideNavItem
          key={item.id}
          label={item.label}
          href={item.href}
          icon={item.icon ? <GrdrIcon name={item.icon} size={iconSize} /> : undefined}
          isSelected={item.id === current}
          endContent={item.count ? <Badge label={item.count} /> : undefined}
        />
      ))}
    </SideNavSection>
  ));
}

/** The pages of one area, a horizontal row of links under the area header (L2). */
export function AreaNav(props: Omit<LinkRowProps, "label"> & { label?: string }) {
  const { locale } = useGrdrLocale();
  return <LinkRow {...props} label={props.label ?? t("kit.nav.area_pages", undefined, locale)} />;
}

/** The facets of one object (L4): at most seven links, each with its own URL. */
export function ObjectTabs(
  props: Omit<LinkRowProps, "label" | "items"> & { items: OneTo<NavLink, 7>; label?: string },
) {
  const { locale } = useGrdrLocale();
  return <LinkRow {...props} label={props.label ?? t("kit.nav.object_tabs", undefined, locale)} />;
}

/** Grouped vertical sub-navigation for settings pages. */
export function SettingsNav({
  groups,
  current,
  label,
}: {
  groups: OneTo<NavGroup, 5>;
  current: string;
  label?: string;
}) {
  const { locale } = useGrdrLocale();
  return (
    <SideNav aria-label={label ?? t("kit.nav.settings", undefined, locale)} collapsible={false}>
      <NavGroups groups={groups} current={current} iconSize={14} />
    </SideNav>
  );
}
