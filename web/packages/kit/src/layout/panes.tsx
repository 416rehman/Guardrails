// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import type { ReactNode } from "react";
import { t } from "@grdr/i18n";
import {
  Heading,
  Layout,
  LayoutContent,
  LayoutHeader,
  LayoutPanel,
  ProgressBar,
  Text,
  VStack,
  percent,
  pixel,
  useGrdrLocale,
  useResizable,
  useViewportAtLeast,
} from "@grdr/ui";

/** The list takes 40% of a queue and never less than 360 px (design/27 section 3.5). */
const QUEUE_LIST = { defaultSize: percent(40, { min: pixel(360) }) } as const;

export interface QueueLayoutProps {
  listLabel: string;
  list: ReactNode;
  detailLabel: string;
  /** The selected item. With none, the list fills the width. */
  detail?: ReactNode;
}

/** List and detail side by side. On a narrow screen the detail replaces the list. */
export function QueueLayout({ listLabel, list, detailLabel, detail }: QueueLayoutProps) {
  const isWide = useViewportAtLeast("md");
  const region = useResizable(QUEUE_LIST);
  if (!isWide) {
    return detail ? <LayoutContent label={detailLabel}>{detail}</LayoutContent> : <LayoutContent label={listLabel}>{list}</LayoutContent>;
  }
  return (
    <Layout
      height="auto"
      start={
        <LayoutPanel label={listLabel} resizable={region} hasDivider isScrollable>
          {list}
        </LayoutPanel>
      }
      content={<LayoutContent label={detailLabel}>{detail}</LayoutContent>}
    />
  );
}

export interface FlowStep {
  id: string;
  title: string;
}

export interface FlowLayoutProps {
  steps: readonly [FlowStep, ...FlowStep[]];
  /** Index of the step being done. Every earlier step is done. */
  current: number;
  children: ReactNode;
}

/** One column under a progress line. The first step already counts, so a flow never starts at zero. */
export function FlowLayout({ steps, current, children }: FlowLayoutProps) {
  const { locale } = useGrdrLocale();
  const total = steps.length;
  const step = steps[Math.min(current, total - 1)] ?? steps[0];
  const label = t("kit.flow.progress", { current: current + 1, total }, locale);
  return (
    <VStack gap={4}>
      <VStack gap={2}>
        <Text type="supporting" color="secondary">
          {label}
        </Text>
        <ProgressBar value={current + 1} max={total} label={label} isLabelHidden />
        <Heading level={2}>{step.title}</Heading>
      </VStack>
      {children}
    </VStack>
  );
}

export interface WorkspaceLayoutProps {
  query: ReactNode;
  facets: ReactNode;
  centre: ReactNode;
  inspector?: ReactNode;
  queryLabel: string;
  facetsLabel: string;
  centreLabel: string;
  inspectorLabel: string;
}

/** Full width: the page never scrolls, each pane does. */
export function WorkspaceLayout(props: WorkspaceLayoutProps) {
  return (
    <Layout
      height="fill"
      header={<LayoutHeader label={props.queryLabel}>{props.query}</LayoutHeader>}
      start={
        <LayoutPanel label={props.facetsLabel} hasDivider isScrollable>
          {props.facets}
        </LayoutPanel>
      }
      content={
        <LayoutContent label={props.centreLabel} isScrollable>
          {props.centre}
        </LayoutContent>
      }
      end={
        props.inspector ? (
          <LayoutPanel label={props.inspectorLabel} hasDivider isScrollable>
            {props.inspector}
          </LayoutPanel>
        ) : undefined
      }
    />
  );
}
