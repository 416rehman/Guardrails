// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { AppShell } from "@astryxdesign/core/AppShell";
import { BottomSheet } from "@astryxdesign/core/BottomSheet";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { Layout, LayoutContent, LayoutHeader, LayoutPanel } from "@astryxdesign/core/Layout";
import { pixel } from "@astryxdesign/core/Table/utils";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MobileNav } from "@astryxdesign/core/MobileNav";
import { ResizeHandle, percent, useResizable } from "@astryxdesign/core/Resizable";
import { SideNav, SideNavItem, SideNavSection } from "@astryxdesign/core/SideNav";
import { Tab, TabList, TabMenu } from "@astryxdesign/core/TabList";
import { DEFAULT_WIDTH_BREAKPOINTS, type WidthBreakpointName } from "@astryxdesign/core/theme";
import { TopNav, TopNavItem } from "@astryxdesign/core/TopNav";
import { Toolbar } from "@astryxdesign/core/Toolbar";

export {
  AppShell,
  BottomSheet,
  BreadcrumbItem,
  Breadcrumbs,
  Drawer,
  DrawerHeader,
  Layout,
  LayoutContent,
  LayoutHeader,
  LayoutPanel,
  MetadataList,
  MetadataListItem,
  MobileNav,
  ResizeHandle,
  percent,
  pixel,
  SideNav,
  SideNavItem,
  SideNavSection,
  Tab,
  TabList,
  TabMenu,
  Toolbar,
  TopNav,
  TopNavItem,
  useResizable,
};

/** True while the viewport is at least as wide as Astryx's named breakpoint. */
export function useViewportAtLeast(breakpoint: WidthBreakpointName): boolean {
  return useMediaQuery(`(min-width: ${DEFAULT_WIDTH_BREAKPOINTS[breakpoint]}px)`);
}
