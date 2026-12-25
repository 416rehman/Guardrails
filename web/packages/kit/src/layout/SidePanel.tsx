// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

import { Drawer, DrawerHeader, LayoutPanel, VStack, useResizable, useViewportAtLeast } from "@grdr/ui";
import type { ReactNode } from "react";

export interface SidePanelProps {
  isOpen: boolean;
  onClose: () => void;
  title: string;
  children: ReactNode;
}

function PanelBody({ title, onClose, children }: Omit<SidePanelProps, "isOpen">) {
  return (
    <VStack gap={3}>
      <DrawerHeader title={title} onOpenChange={(open) => !open && onClose()} />
      {children}
    </VStack>
  );
}

function ResizablePanel(props: Omit<SidePanelProps, "isOpen">) {
  const region = useResizable({});
  return (
    <LayoutPanel label={props.title} role="complementary" resizable={region} hasDivider isScrollable padding={3}>
      <PanelBody {...props} />
    </LayoutPanel>
  );
}

/** A glance at one item beside its list. A drawer where there is no room beside it. */
export function SidePanel({ isOpen, ...panel }: SidePanelProps) {
  const isWide = useViewportAtLeast("xl");
  if (isWide) return isOpen ? <ResizablePanel {...panel} /> : null;
  return (
    <Drawer isOpen={isOpen} onOpenChange={(open) => !open && panel.onClose()} side="end" label={panel.title} padding={3}>
      <PanelBody {...panel} />
    </Drawer>
  );
}
