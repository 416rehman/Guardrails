// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactNode } from "react";
import { t } from "@grdr/i18n";
import { Layout, LayoutContent, LayoutHeader, TileGrid, VStack, useGrdrLocale } from "@grdr/ui";
import { ViewStateFrame } from "../ViewStateFrame";
import type { OneTo } from "./bounded";
import { ObjectHeader, type ObjectHeaderProps } from "./ObjectHeader";
import { PageHeader, type PageHeaderProps } from "./PageHeader";
import { FlowLayout, QueueLayout, WorkspaceLayout, type FlowLayoutProps, type QueueLayoutProps, type WorkspaceLayoutProps } from "./panes";
import { PageSections, type Sections } from "./Section";
import { SidePanel, type SidePanelProps } from "./SidePanel";
import { viewStateFrame, type ViewState } from "./viewState";

function ViewStatePanel({ state, children }: { state: ViewState; children: ReactNode }) {
  const { locale } = useGrdrLocale();
  const frame = viewStateFrame(state);
  return (
    <ViewStateFrame state={frame.kind} title={frame.titleKey ? t(frame.titleKey, undefined, locale) : undefined}>
      {children}
    </ViewStateFrame>
  );
}

interface FrameProps {
  state: ViewState;
  header: ReactNode;
  /** Navigation that sits between the header and the page body. */
  nav?: ReactNode;
  side?: ReactNode;
  children: ReactNode;
}

/** The one place a page is laid out: header, then one ViewState frame holding the body. */
function PageFrame({ state, header, nav, side, children }: FrameProps) {
  return (
    <Layout
      height="auto"
      header={
        <LayoutHeader padding={4}>
          <VStack gap={3}>
            {header}
            {nav}
          </VStack>
        </LayoutHeader>
      }
      content={
        <LayoutContent padding={4}>
          <ViewStatePanel state={state}>{children}</ViewStatePanel>
        </LayoutContent>
      }
      end={side}
    />
  );
}

interface TemplateProps {
  state: ViewState;
}

export interface OverviewTemplateProps extends TemplateProps {
  header: PageHeaderProps;
  /** The sentence that says how things stand. */
  status: ReactNode;
  tiles: OneTo<ReactNode, 6>;
  sections?: Sections;
}

export function OverviewTemplate({ state, header, status, tiles, sections }: OverviewTemplateProps) {
  return (
    <PageFrame state={state} header={<PageHeader {...header} />}>
      <VStack gap={5}>
        {status}
        <TileGrid>{tiles}</TileGrid>
        {sections ? <PageSections sections={sections} /> : null}
      </VStack>
    </PageFrame>
  );
}

export interface CollectionTemplateProps extends TemplateProps {
  header: PageHeaderProps;
  filterBar?: ReactNode;
  metrics?: OneTo<ReactNode, 4>;
  sections: Sections;
  sidePanel?: SidePanelProps;
}

export function CollectionTemplate({ state, header, filterBar, metrics, sections, sidePanel }: CollectionTemplateProps) {
  return (
    <PageFrame
      state={state}
      header={<PageHeader {...header} />}
      nav={filterBar}
      side={sidePanel ? <SidePanel {...sidePanel} /> : undefined}
    >
      <VStack gap={4}>
        {metrics ? <TileGrid>{metrics}</TileGrid> : null}
        <PageSections sections={sections} />
      </VStack>
    </PageFrame>
  );
}

export interface QueueTemplateProps extends TemplateProps, QueueLayoutProps {
  header: PageHeaderProps;
}

export function QueueTemplate({ state, header, ...queue }: QueueTemplateProps) {
  return (
    <PageFrame state={state} header={<PageHeader {...header} />}>
      <QueueLayout {...queue} />
    </PageFrame>
  );
}

export interface ObjectTemplateProps extends TemplateProps {
  header: ObjectHeaderProps;
  /** An `ObjectTabs` row. The first tab is the default. */
  tabs: ReactNode;
  sections: Sections;
}

export function ObjectTemplate({ state, header, tabs, sections }: ObjectTemplateProps) {
  return (
    <PageFrame state={state} header={<ObjectHeader {...header} />} nav={tabs}>
      <PageSections sections={sections} />
    </PageFrame>
  );
}

export interface SettingsTemplateProps extends TemplateProps {
  header: PageHeaderProps;
  /** A `SettingsNav`. */
  nav: ReactNode;
  sections: Sections;
}

export function SettingsTemplate({ state, header, nav, sections }: SettingsTemplateProps) {
  return (
    <Layout
      height="auto"
      start={nav}
      content={
        <LayoutContent padding={4}>
          <VStack gap={4}>
            <PageHeader {...header} />
            <ViewStatePanel state={state}>
              <PageSections sections={sections} />
            </ViewStatePanel>
          </VStack>
        </LayoutContent>
      }
    />
  );
}

export interface WorkspaceTemplateProps extends TemplateProps, WorkspaceLayoutProps {
  header: PageHeaderProps;
}

export function WorkspaceTemplate({ state, header, ...workspace }: WorkspaceTemplateProps) {
  return (
    <Layout
      height="fill"
      header={
        <LayoutHeader padding={4}>
          <PageHeader {...header} />
        </LayoutHeader>
      }
      content={
        <ViewStatePanel state={state}>
          <WorkspaceLayout {...workspace} />
        </ViewStatePanel>
      }
    />
  );
}

export interface FlowTemplateProps extends TemplateProps, Omit<FlowLayoutProps, "children"> {
  header: PageHeaderProps;
  sections: Sections;
}

export function FlowTemplate({ state, header, sections, ...flow }: FlowTemplateProps) {
  return (
    <PageFrame state={state} header={<PageHeader {...header} />}>
      <FlowLayout {...flow}>
        <PageSections sections={sections} />
      </FlowLayout>
    </PageFrame>
  );
}
